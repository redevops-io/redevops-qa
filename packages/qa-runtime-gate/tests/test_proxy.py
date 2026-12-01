# SPDX-License-Identifier: LicenseRef-AGPL-3.0-or-later-with-Commons-Clause
"""The observer records what the endpoint said, and each fault mode produces the defect it is named for. Loopback only."""
import json
import urllib.error
import urllib.request

import pytest

from qa_runtime_gate.fakeupstream import ALIAS, FakeUpstream
from qa_runtime_gate.proxy import ProxyServer


@pytest.fixture
def stack():
    up = FakeUpstream().start()
    px = ProxyServer(up.base, "run-1").start()
    yield up, px
    px.stop()
    up.stop()


def ask(px, model=ALIAS, tier="cheap", timeout=5):
    body = {"model": model, "messages": [{"role": "user", "content": "Context:\n[1] a.txt: The tenant gives sixty (60) days notice.\n\nQuestion: how many days notice does the tenant give?"}], "max_tokens": 50}
    req = urllib.request.Request(f"{px.base}/t/{tier}/v1/chat/completions", data=json.dumps(body).encode(), headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.load(r)
    except urllib.error.HTTPError as e:
        e.close()                                   # the error response holds the socket open until it is closed
        raise


def test_a_call_is_forwarded_and_recorded_with_what_the_endpoint_reported(stack):
    up, px = stack
    px.recorder.set_case("ANS.L1")
    out = ask(px)
    rec = px.recorder.snapshot()[0]
    assert out["choices"][0]["message"]["content"] and up.calls == 1
    assert rec["run_id"] == "run-1" and rec["case"] == "ANS.L1" and rec["tier"] == "cheap" and rec["upstream_forwarded"] is True
    assert rec["request"]["alias_requested"] == ALIAS and rec["response"]["model"] == ALIAS and rec["response"]["finish_reason"] == "stop"
    assert rec["response"]["content_nonblank"] is True and rec["response"]["system_fingerprint"] and rec["request_id"] and rec["t_request"] <= rec["t_response"]


def test_the_prompt_text_is_not_kept_only_its_digest(stack):
    _, px = stack
    ask(px)
    assert "sixty" not in json.dumps(px.recorder.snapshot()) and len(px.recorder.snapshot()[0]["request"]["body_sha256"]) == 64


def test_empty_mode_blanks_the_content_and_the_record_says_so(stack):
    _, px = stack
    px.recorder.set_mode("empty")
    assert ask(px)["choices"][0]["message"]["content"] == ""
    r = px.recorder.snapshot()[0]["response"]
    assert r["content_nonblank"] is False and r["content_chars"] == 0


def test_truncated_and_wrong_model_modes(stack):
    _, px = stack
    px.recorder.set_mode("truncated")
    ask(px)
    px.recorder.set_mode("wrong_model")
    ask(px)
    recs = px.recorder.snapshot()
    assert recs[0]["response"]["finish_reason"] == "length" and recs[1]["response"]["model"] == "some-other-model"


def test_refuse_mode_drops_the_connection_and_records_it(stack):
    _, px = stack
    px.recorder.set_mode("refuse")
    with pytest.raises(Exception):
        ask(px)
    assert px.recorder.snapshot()[0]["outcome"] == "dropped"


def test_canned_mode_never_reaches_the_endpoint_and_the_endpoint_counter_shows_it(stack):
    up, px = stack
    px.recorder.set_mode("canned")
    ask(px)
    r = px.recorder.snapshot()[0]
    assert up.calls == 0 and r["upstream_forwarded"] is False and r["response"]["system_fingerprint"] == "cached"
    px.recorder.set_mode("canned_lying")
    ask(px)
    assert px.recorder.snapshot()[1]["upstream_forwarded"] is True and up.calls == 0       # the flag lies; the endpoint's own counter does not


def test_wrong_alias_is_refused_by_the_endpoint_and_recorded_as_an_upstream_error(stack):
    _, px = stack
    px.recorder.set_mode("wrong_alias")
    with pytest.raises(urllib.error.HTTPError):
        ask(px)
    assert px.recorder.snapshot()[0]["outcome"] == "upstream_error"


def test_delay_mode_outlasts_a_short_client_timeout(stack):
    _, px = stack
    px.recorder.set_mode("delay", 3)
    with pytest.raises(Exception):
        ask(px, timeout=1)


def test_an_unreachable_endpoint_is_a_502_and_a_record(tmp_path):
    px = ProxyServer("http://127.0.0.1:9", "run-2").start()
    try:
        with pytest.raises(urllib.error.HTTPError) as e:
            ask(px)
        assert e.value.code == 502 and px.recorder.snapshot()[0]["outcome"] == "upstream_unreachable"
    finally:
        px.stop()
