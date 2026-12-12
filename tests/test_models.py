# Copyright 2026 Bad Monkey, Inc.
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     https://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
"""The fleet model service from Python (srad/model-wire-clients.md MW-03 to MW-05, MW-07) on
scripted models and the in-memory fleet: a call answered by another peer's ``ModelServer``, the
reply's reasoning and payload carried into the next call, answers only from trusted issuers, a
server that refuses, streaming in order, a restart on a higher attempt, a cancel the server stops
on, and a stream that times out."""

import threading
import time

import pytest
from fleet import fleet, until

from agentspaces.model_server import ModelServer
from agentspaces.model_wire import (ModelCancel, ModelChunk, ModelRequest, ModelResponse, WireGeneration,
                                    WireMessage, WireUsage)
from agentspaces.models import ModelCancelled, ModelError, Models
from agentspaces.space import WRITTEN, Space, Template

GROUP = "zPythonModelWire"
SIGNED = {"kind": "reasoning", "text": "rail beats the bus",
          "payload": {"provider": "scripted", "kind": "signature", "data": "sig-1"}}


class Scripted:
    """A scripted model: records what it was called with and answers from a function."""

    def __init__(self, answer):
        self.answer = answer
        self.calls = []

    def __call__(self, messages, options, tools):
        self.calls.append((messages, options, tools))
        return self.answer(messages, options, tools)


def _spaces(peer):
    return Space(peer, "model-requests", agent_name="probe")


# --------------------------------------------------------------------------- chat

def test_a_call_is_answered_by_another_peers_server_and_the_reasoning_goes_back_unchanged():
    server_peer, client_peer = fleet(GROUP, 2)
    model = Scripted(lambda messages, options, tools: {
        "text": f"echo {messages[-1]['text']}", "parts": [SIGNED], "usage": (3, 5, 8),
        "tool_calls": [{"id": "c1", "name": "trains", "arguments": {"from": "ZRH"}}]})
    with ModelServer(server_peer, {"thinker": model}) as server:
        models = Models(client_peer, timeout="10s")
        started = time.monotonic()
        reply = models.chat("thinker", ["Which way to Basel?"], {"temperature": 0.2, "max_tokens": 64},
                            [{"name": "trains", "description": "Finds trains", "schema": {"type": "object"}}])
        took = time.monotonic() - started
        assert reply["text"] == "echo Which way to Basel?" and reply["role"] == "assistant"
        assert reply["reasoning"] == [SIGNED] and reply["parts"] == [SIGNED]
        assert reply["usage"] == {"prompt": 3, "completion": 5, "total": 8}
        assert reply["finish_reason"] == "STOP" and reply["model"] == "thinker"
        assert reply["served_by"] == server_peer.identity.peer_id
        assert reply["tool_calls"] == [{"id": "c1", "name": "trains", "arguments": '{"from":"ZRH"}'}]
        messages, options, tools = model.calls[0]
        assert messages == [{"role": "user", "text": "Which way to Basel?"}]
        assert options["temperature"] == 0.2 and options["max_tokens"] == 64 and options["model"] == "thinker"
        assert tools == [{"name": "trains", "description": "Finds trains", "schema": '{"type":"object"}'}]
        # MW-07: the reply as the next turn's assistant message reaches the server with its payload
        models.chat("thinker", ["Which way to Basel?", reply, "And after that?"])
        assert model.calls[1][0][1]["reasoning"] == [SIGNED]
        assert model.calls[1][0][1]["tool_calls"] == reply["tool_calls"]
        assert until(5, lambda: server.served == 2)
        # the request was completed by the take, the answers retired by the caller
        probe = _spaces(client_peer)
        assert until(10, lambda: not probe.entries(Template(ModelResponse), include_taken=False))
        assert not probe.entries(Template(ModelRequest))
        print(f"chat round trip measured at {took * 1000:.0f} ms")


def test_only_a_trusted_issuers_answer_counts():
    rogue_peer, server_peer, client_peer = fleet(GROUP, 3)
    rogue = Space(rogue_peer, "model-requests", agent_name="rogue")
    forged = []

    def forge(event):
        if event.kind == WRITTEN:
            request = event.entry.value
            forged.append(request.requestId)
            rogue.write(ModelResponse(request.requestId, request.model,
                                      [WireGeneration(WireMessage("assistant", "forged"), "STOP")], None, None,
                                      "rogue", 1), lease="2m")
    rogue.watch(Template(ModelRequest), forge)
    with ModelServer(server_peer, {"thinker": lambda m, o, t: "honest"}):
        server_id = server_peer.identity.peer_id
        models = Models(client_peer, timeout="10s", trust=lambda issuer, model: issuer.startswith(server_id + "/"))
        assert models.chat("thinker", ["hi"])["text"] == "honest"
        assert len(forged) == 1, "the forgery was written and ignored"


def test_a_server_that_refuses_answers_with_an_error_the_caller_raises():
    server_peer, client_peer = fleet(GROUP, 2)

    def refuses(messages, options, tools):
        raise PermissionError("no quota left for this requester")
    with ModelServer(server_peer, {"strict": refuses}) as server:
        models = Models(client_peer, timeout="10s")
        with pytest.raises(ModelError, match="no quota left for this requester") as raised:
            models.chat("strict", ["hi"])
        assert server_peer.identity.peer_id in str(raised.value) and "PermissionError" in str(raised.value)
        stream = models.stream("strict", ["hi"])
        with pytest.raises(ModelError, match="no quota left"):
            list(stream)
        with pytest.raises(ModelError, match="no quota left"):
            stream.result(1)
        assert until(5, lambda: server.served == 2)


def test_a_model_nobody_serves_times_out_naming_the_model():
    server_peer, client_peer = fleet(GROUP, 2)
    with ModelServer(server_peer, {"thinker": lambda m, o, t: "x"}, default_model=None):
        with pytest.raises(ModelError, match="model 'nobody'"):
            Models(client_peer).chat("nobody", ["hi"], timeout="700ms")


def test_a_blank_model_goes_to_the_default_and_a_model_answering_deltas_is_gathered_for_a_call():
    server_peer, client_peer = fleet(GROUP, 2)
    deltas = Scripted(lambda m, o, t: iter(["one ", {"text": "two", "usage": (1, 2, 3)}]))
    with ModelServer(server_peer, {"counter": deltas}):
        reply = Models(client_peer, timeout="10s").chat("", ["count"])
        assert reply["text"] == "one two" and reply["model"] == "counter" and reply["usage"]["total"] == 3


# ---------------------------------------------------------------------- streaming

class Streamer:
    """A model that streams: thinking deltas, text deltas, then a whole signed reasoning part."""

    def __call__(self, messages, options, tools):
        return "whole"

    def stream(self, messages, options, tools):
        yield {"thinking": "first rail, "}
        yield {"thinking": "then the bus"}
        yield "Take "
        yield "the ICE "
        yield {"text": "578", "parts": [{"kind": "reasoning", "text": "",
                                         "payload": {"provider": "scripted", "kind": "signature", "data": "sig-2"}}],
               "usage": (4, 6, 10), "finish_reason": "STOP"}


def test_a_stream_delivers_reasoning_and_text_deltas_in_order_and_the_whole_reply():
    server_peer, client_peer = fleet(GROUP, 2)
    with ModelServer(server_peer, {"streamer": Streamer()}):
        models = Models(client_peer, timeout="10s")
        with models.stream("streamer", ["Which way?"]) as stream:
            deltas = [(d.kind, d.text) for d in stream]
            reply = stream.result(5)
        assert deltas == [("reasoning", "first rail, "), ("reasoning", "then the bus"), ("text", "Take "),
                          ("text", "the ICE "), ("text", "578")]
        assert reply["text"] == "Take the ICE 578" and reply["usage"] == {"prompt": 4, "completion": 6, "total": 10}
        # the whole part keeps its payload and takes the deltas' text
        assert reply["reasoning"] == [{"kind": "reasoning", "text": "first rail, then the bus",
                                       "payload": {"provider": "scripted", "kind": "signature", "data": "sig-2"}}]
        assert stream.restarts == 0 and not stream.cancelled
        # the server still completed the request with the whole response
        probe = _spaces(server_peer)
        assert until(5, lambda: len(probe.read_all(Template(ModelChunk), 100)) == 5)
        chunks = sorted(probe.read_all(Template(ModelChunk), 100), key=lambda c: c.seq)
        assert [c.seq for c in chunks] == [0, 1, 2, 3, 4] and chunks[-1].last and chunks[-1].usage.totalTokens == 10
        assert not any(c.last for c in chunks[:-1])


def test_a_stream_starts_over_when_a_higher_attempt_appears():
    """A scripted server: attempt 1 streams a chunk and dies; attempt 2 streams the answer, its
    chunks arriving out of order, and a late chunk of attempt 1 is dropped."""
    server_peer, client_peer = fleet(GROUP, 2)
    space = Space(server_peer, "model-requests", agent_name="scripted-server")

    def chunk(request_id, attempt, seq, text, last=False):
        usage = WireUsage(1, 2, 3) if last else None
        return ModelChunk(request_id, attempt, seq, [WireGeneration(WireMessage("assistant", text),
                                                                    "STOP" if last else None)],
                          last, usage, None, "scripted")
    served = threading.Event()

    def serve():
        taken = space.take(Template(ModelRequest), lease="30s", timeout="10s")
        rid = taken.value.requestId
        space.write(chunk(rid, 1, 0, "Draft from the dead server"), lease="2m")
        time.sleep(0.3)  # the caller sees attempt 1 before attempt 2 starts
        space.write(chunk(rid, 2, 1, "world"), lease="2m")
        space.write(chunk(rid, 1, 1, "late from attempt 1"), lease="2m")
        space.write(chunk(rid, 2, 0, "Hello "), lease="2m")
        space.write(chunk(rid, 2, 2, "!", last=True), lease="2m")
        taken.complete(ModelResponse(rid, "thinker", [WireGeneration(WireMessage("assistant", "Hello world!"),
                                                                     "STOP")], WireUsage(1, 2, 3), None,
                                     "scripted", 2), lease="2m")
        served.set()
    threading.Thread(target=serve, daemon=True).start()
    stream = Models(client_peer, timeout="10s").stream("thinker", ["hi"])
    deltas = [(d.kind, d.text, d.attempt) for d in stream]
    assert deltas == [("text", "Draft from the dead server", 1), ("restart", "", 2), ("text", "Hello ", 2),
                      ("text", "world", 2), ("text", "!", 2)]
    reply = stream.result(5)
    assert reply["text"] == "Hello world!" and stream.restarts == 1 and reply["usage"]["total"] == 3
    assert served.wait(5)


class Slow:
    """A streaming model that would run for ten seconds unless stopped."""

    def __init__(self):
        self.yielded = 0
        self.closed = threading.Event()

    def __call__(self, messages, options, tools):
        return "unused"

    def stream(self, messages, options, tools):
        try:
            for i in range(200):
                self.yielded += 1
                yield f"w{i} "
                time.sleep(0.05)
        finally:
            self.closed.set()


def test_a_cancel_stops_the_server_which_still_completes_the_request():
    server_peer, client_peer = fleet(GROUP, 2)
    slow = Slow()
    with ModelServer(server_peer, {"slow": slow}) as server:
        models = Models(client_peer, requester="analyst", timeout="20s")
        stream = models.stream("slow", ["go on"])
        first = next(iter(stream))
        assert first.kind == "text" and first.text.startswith("w")
        started = time.monotonic()
        stream.cancel()
        assert stream.cancelled and list(stream) == []
        with pytest.raises(ModelCancelled):
            stream.result(1)
        assert slow.closed.wait(5), "the server stopped the model on the cancel"
        stopped = time.monotonic() - started
        assert slow.yielded < 200
        probe = _spaces(server_peer)
        cancels = probe.read_all(Template(ModelCancel), 10)
        assert [(c.requestId, c.requester) for c in cancels] == [(stream.request_id, "analyst")]
        assert until(5, lambda: server.served == 1), "a cancelled stream still completes with the whole response"
        chunks = probe.read_all(Template(ModelChunk), 1000)
        assert sum(1 for c in chunks if c.last) == 1
        print(f"server stopped {stopped * 1000:.0f} ms after the cancel, after {slow.yielded} deltas")


def test_a_stream_that_does_not_finish_in_time_is_cancelled():
    server_peer, client_peer = fleet(GROUP, 2)
    stream = Models(client_peer, timeout="10s").stream("nobody", ["hi"], timeout="600ms")
    with pytest.raises(ModelError, match="did not finish"):
        list(stream)
    cancels = _spaces(server_peer).read_all(Template(ModelCancel), 10)
    assert [c.requestId for c in cancels] == [stream.request_id]
