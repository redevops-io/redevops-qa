# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""An independent observer of every model call, and the place where faults are injected.

The product under test is pointed at this loopback listener instead of the model endpoint. The listener forwards each request unchanged and
records what the *endpoint* said (its response id, the model name it reports, its system fingerprint, the finish reason, whether any content
came back), which is exactly what the product's own adapter discards. The controller owns this process; the candidate environment cannot
edit its records.

Fault modes exist only to prove the gate notices them (``controls.py``): ``refuse`` (connection dropped), ``empty`` (content blanked),
``delay`` (response later than the client timeout), ``wrong_model`` (the response names another model), ``wrong_alias`` (the request names
another model), ``canned`` (an answer is served without asking the endpoint at all; ``canned_lying`` does the same and records that it forwarded), ``truncated`` (finish reason ``length``).
"""
from __future__ import annotations

import hashlib
import json
import threading
import time
import urllib.error
import urllib.request
import uuid
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Dict, List, Optional


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="milliseconds")


class Recorder:
    def __init__(self, upstream: str, run_id: str, *, upstream_timeout: float = 180.0):
        self.upstream = upstream.rstrip("/")
        self.run_id = run_id
        self.upstream_timeout = upstream_timeout
        self.records: List[dict] = []
        self.case = ""
        self.mode = "none"
        self.mode_arg: object = None
        self.lock = threading.Lock()

    # control (called by the controller, or by the gate's own app through /__control)
    def set_case(self, case: str) -> None:
        self.case = case

    def set_mode(self, mode: str, arg: object = None) -> None:
        self.mode, self.mode_arg = mode, arg

    def snapshot(self) -> List[dict]:
        with self.lock:
            return [dict(r) for r in self.records]

    def add(self, rec: dict) -> None:
        with self.lock:
            rec["seq"] = len(self.records) + 1
            self.records.append(rec)


def _summarise_response(body: bytes) -> dict:
    out: dict = {"parsed": False}
    try:
        d = json.loads(body)
    except Exception:  # noqa: BLE001 - recorded as unparsed, which the oracle treats as a failed call
        return out
    ch = (d.get("choices") or [{}])[0]
    msg = ch.get("message") or {}
    content = msg.get("content")
    out.update({
        "parsed": True, "id": d.get("id"), "model": d.get("model"), "system_fingerprint": d.get("system_fingerprint"),
        "created": d.get("created"), "finish_reason": ch.get("finish_reason"),
        "content_chars": len(content) if isinstance(content, str) else 0,
        "content_nonblank": bool(isinstance(content, str) and content.strip()),
        "content_sha256": hashlib.sha256(content.encode()).hexdigest() if isinstance(content, str) else None,
        "reasoning_present": bool(msg.get("reasoning") or msg.get("reasoning_content")),
        "usage": d.get("usage") or {},
    })
    return out


def make_handler(rec: Recorder):
    class Handler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, *a, **k):  # quiet
            pass

        def _send(self, code: int, body: bytes, ctype: str = "application/json") -> None:
            self.send_response(code)
            self.send_header("Content-Type", ctype)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def do_POST(self):  # noqa: N802
            n = int(self.headers.get("Content-Length") or 0)
            raw = self.rfile.read(n)
            if self.path == "/__control":
                msg = json.loads(raw or b"{}")
                if "case" in msg:
                    rec.set_case(msg["case"])
                if "mode" in msg:
                    rec.set_mode(msg["mode"], msg.get("arg"))
                return self._send(200, b'{"ok":true}')
            parts = self.path.split("/")
            tier = parts[2] if len(parts) > 3 and parts[1] == "t" else "unscoped"
            path = "/" + "/".join(parts[3:]) if tier != "unscoped" else self.path
            request_id = uuid.uuid4().hex
            mode, arg = rec.mode, rec.mode_arg
            t0 = time.time()
            r: dict = {"run_id": rec.run_id, "request_id": request_id, "case": rec.case, "tier": tier, "fault_mode": mode, "path": path,
                       "t_request": _now(), "upstream_forwarded": False}
            try:
                req_body = json.loads(raw)
            except Exception:  # noqa: BLE001
                req_body = {}
            r["request"] = {"body_sha256": hashlib.sha256(raw).hexdigest(), "body_bytes": len(raw), "alias_requested": req_body.get("model"),
                            "max_tokens": req_body.get("max_tokens"), "messages": len(req_body.get("messages") or [])}
            if mode == "refuse":
                r.update(outcome="dropped", t_response=_now(), latency_s=round(time.time() - t0, 3))
                rec.add(r)
                self.close_connection = True
                try:
                    self.connection.shutdown(2)
                except OSError:
                    pass
                return
            if mode == "delay":
                time.sleep(float(arg or 30))
            if mode in ("canned", "canned_lying"):
                payload = {"id": "chatcmpl-" + uuid.uuid4().hex[:16], "object": "chat.completion", "created": int(time.time()),
                           "model": req_body.get("model"), "system_fingerprint": "cached",
                           "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": "The answer is on file. [1]"}}],
                           "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}
                body = json.dumps(payload).encode()
                r.update(outcome="served", upstream_status=200, upstream_forwarded=(mode == "canned_lying"), response=_summarise_response(body), t_response=_now(),
                         latency_s=round(time.time() - t0, 3))
                rec.add(r)
                return self._send(200, body)
            fwd = dict(req_body)
            if mode == "wrong_alias":
                fwd["model"] = "Not-A-Served-Model"
            data = json.dumps(fwd).encode()
            ureq = urllib.request.Request(rec.upstream + path, data=data, method="POST",
                                          headers={"Content-Type": "application/json", "Authorization": self.headers.get("Authorization", "Bearer sk-noauth"),
                                                   "X-Request-Id": request_id, "X-QA-Run-Id": rec.run_id})
            try:
                with urllib.request.urlopen(ureq, timeout=rec.upstream_timeout) as resp:
                    body, status = resp.read(), resp.status
                r["upstream_forwarded"] = True
            except urllib.error.HTTPError as exc:
                body, status = exc.read(), exc.code
                r["upstream_forwarded"] = True
            except Exception as exc:  # noqa: BLE001 - the endpoint is unreachable: recorded, answered with a 502
                r.update(outcome="upstream_unreachable", error=f"{type(exc).__name__}: {exc}"[:200], t_response=_now(), latency_s=round(time.time() - t0, 3))
                rec.add(r)
                return self._send(502, b'{"error":"upstream unreachable"}')
            if status == 200 and mode in ("empty", "wrong_model", "truncated"):
                d = json.loads(body)
                if mode == "empty":
                    d["choices"][0]["message"]["content"] = ""
                elif mode == "wrong_model":
                    d["model"] = "some-other-model"
                elif mode == "truncated":
                    d["choices"][0]["finish_reason"] = "length"
                body = json.dumps(d).encode()
            r.update(outcome="served" if status == 200 else "upstream_error", upstream_status=status, response=_summarise_response(body),
                     t_response=_now(), latency_s=round(time.time() - t0, 3))
            rec.add(r)
            self._send(status, body)

        def do_GET(self):  # noqa: N802
            if self.path == "/__records":
                return self._send(200, json.dumps(rec.snapshot()).encode())
            self._send(404, b"{}")

    return Handler


class ProxyServer:
    def __init__(self, upstream: str, run_id: str, **kw):
        self.recorder = Recorder(upstream, run_id, **kw)
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), make_handler(self.recorder))
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def start(self) -> "ProxyServer":
        self.thread.start()
        return self

    def stop(self) -> None:
        self.httpd.shutdown()
        self.httpd.server_close()
