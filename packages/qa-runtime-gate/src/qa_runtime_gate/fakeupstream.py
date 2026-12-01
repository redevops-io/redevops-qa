# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""A stand-in for the model endpoint, for the offline arm and the unit tests ONLY.

It answers from the context the product put in the prompt (the sentence that shares the most words with the question), or declines when no
sentence shares enough. It is a *fixture*: a run against it is labelled ``evidence_class: fixture`` and the evidence validator refuses to let
it stand in for real inference. It exists so that the controller, the oracle, the ledger and the negative controls can be exercised in CI
without a model, and so that those controls can be shown to fail for the reason they claim.
"""
from __future__ import annotations

import json
import re
import threading
import time
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

ALIAS = "fixture-model"
ROOT = "fixture/not-a-model"
FINGERPRINT = "fixture-upstream-1"
_WORD = re.compile(r"[a-z0-9]+")


def _stems(words):
    return {w[:5] for w in words}


def _answer(prompt: str) -> str:
    ctx, _, q = prompt.partition("Question:")
    q_words = {w for w in _WORD.findall(q.lower()) if len(w) > 3 and not w.isdigit()}
    q_digits = {w for w in _WORD.findall(q.lower()) if any(ch.isdigit() for ch in w)}
    if re.search(r"\b(total|sum|largest)\b", q.lower()):
        return "I am unable to compute that from the passages provided."   # a fixture cannot do arithmetic: it declines
    best, best_score, best_n, best_block = "", 0, 1, ""
    for block in re.split(r"\n\n(?=\[\d+\] )", ctx.replace("Context:\n", "", 1).strip()):
        m = re.match(r"\[(\d+)\] ", block)
        if not m:
            continue
        body = re.sub(r"\[source: [^\]]*\]", " ", block[m.end():])
        for sent in re.split(r"(?<=[.!?])\s+|\n+", body):
            if sent.lstrip().startswith("#") or len(sent.strip()) < 12:
                continue
            toks = set(_WORD.findall(sent.lower()))
            score = len(_stems(q_words) & _stems(toks)) + 3 * len(q_digits & toks)
            if score > best_score:
                best, best_score, best_n, best_block = sent.strip(), score, int(m.group(1)), body.lower()
    block_tokens = set(_WORD.findall(best_block))
    if best_score < 2 or any(d not in block_tokens for d in q_digits):
        return "The provided context does not contain enough information to answer this."
    return f"{best} [{best_n}]"


class FakeUpstream:
    def __init__(self):
        self.calls = 0
        outer = self

        class H(BaseHTTPRequestHandler):
            protocol_version = "HTTP/1.1"

            def log_message(self, *a, **k):
                pass

            def _send(self, code, body, ctype="application/json"):
                self.send_response(code)
                self.send_header("Content-Type", ctype)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self):  # noqa: N802
                if self.path == "/v1/models":
                    return self._send(200, json.dumps({"object": "list", "data": [{"id": ALIAS, "root": ROOT, "object": "model"}]}).encode())
                if self.path == "/metrics":
                    return self._send(200, (f'vllm:request_render_duration_seconds_count{{model_name="{ALIAS}",request_type="chat"}} {outer.calls}.0\n').encode(), "text/plain")
                self._send(404, b"{}")

            def do_POST(self):  # noqa: N802
                n = int(self.headers.get("Content-Length") or 0)
                body = json.loads(self.rfile.read(n) or b"{}")
                if body.get("model") != ALIAS:
                    return self._send(404, json.dumps({"error": {"message": "model not found"}}).encode())
                outer.calls += 1
                prompt = next((m["content"] for m in reversed(body.get("messages", [])) if m.get("role") == "user"), "")
                text = _answer(prompt)
                out = {"id": "chatcmpl-" + uuid.uuid4().hex[:16], "object": "chat.completion", "created": int(time.time()), "model": ALIAS,
                       "system_fingerprint": FINGERPRINT,
                       "choices": [{"index": 0, "finish_reason": "stop", "message": {"role": "assistant", "content": text}}],
                       "usage": {"prompt_tokens": len(prompt) // 4, "completion_tokens": len(text) // 4, "total_tokens": (len(prompt) + len(text)) // 4}}
                self._send(200, json.dumps(out).encode())

        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
        self.httpd.daemon_threads = True
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def base(self) -> str:
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def start(self):
        self.thread.start()
        return self

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()
