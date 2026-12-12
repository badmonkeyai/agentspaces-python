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
"""Serve a model to the fleet from Python (srad/model-wire-clients.md MW-05): the protocol of
Java's ``ModelServer``, so a Spring AI or LangChain4j ``FleetChatModel``, or this client's
``Models``, calls a model this peer holds.

    def thinker(messages, options, tools):
        return {"text": "Take the ICE 578", "usage": (3, 5, 8),
                "parts": [{"kind": "reasoning", "text": "rail is faster",
                           "payload": {"provider": "local", "kind": "signature", "data": "..."}}]}

    server = ModelServer(peer, {"thinker": thinker})
    server.start()
    ...
    server.stop()

A model is a function ``(messages, options, tools)`` of message dicts (the shape of
``agentspaces.models``), an options dict and tool dicts. It answers a string (the text), an
answer dict (``text``, ``tool_calls``, ``parts`` or ``reasoning``, ``usage`` as ``(prompt,
completion, total)`` or a dict, ``finish_reason``), or an iterable of deltas, each a string (a
text delta) or a dict of the same keys plus ``thinking`` (a reasoning delta); a streamed request
calls the function's ``stream`` attribute when it has one. A server never runs tools: the tool
calls go back to the caller.

The server takes each ``ModelRequest`` whose ``model`` it serves (a blank model means
``default_model`` when one is set), renews the take at a third of its lease, writes a
``ModelAttempt`` with the next attempt number, and completes the take with the ``ModelResponse``,
or with an error response naming the failure. A streamed request writes ``ModelChunk``s from
``seq`` 0, the last with ``last`` and the usage, stops on a ``ModelCancel``, and still completes
with the whole response."""

from __future__ import annotations

import logging
import threading
from typing import Callable

from .model_wire import (REASONING, ModelAttempt, ModelCancel, ModelChunk, ModelRequest, ModelResponse,
                         WireGeneration, WireMessage, WirePart)
from .models import (DEFAULT_SPACE, _call_wire, from_wire, holder_lock, options_dict, part_wire, tool_dict,
                     usage_wire)
from .space import WRITTEN, Space, Template, duration_millis, eq, in_

LOG = logging.getLogger(__name__)


def _answer(answer) -> dict:
    """A model's answer, or one delta of it, as a dict."""
    if answer is None:
        return {}
    if isinstance(answer, str):
        return {"text": answer}
    if isinstance(answer, dict):
        return answer
    raise TypeError(f"a model answers text, a dict, or deltas; not {type(answer).__name__}")


def _generation(answer: dict) -> WireGeneration:
    parts = answer.get("parts")
    if parts is None:
        parts = answer.get("reasoning") or []
    parts = [part_wire(p) for p in parts]
    if answer.get("thinking"):
        parts.append(WirePart(REASONING, answer["thinking"], attributes={"partial": "true"}))
    message = WireMessage("assistant", answer.get("text") or "",
                          [_call_wire(c) for c in answer.get("tool_calls") or []], parts=parts)
    return WireGeneration(message, answer.get("finish_reason"))


def _is_stream(value) -> bool:
    return not isinstance(value, (str, dict)) and value is not None and hasattr(value, "__iter__")


class ModelServer:
    """Serves named models from this peer. ``models`` maps a model name to its function;
    ``default_model`` answers a request that names none (the first model by default; None takes
    no such request). ``lease`` is the take's lease, renewed at a third; ``chunk_lease`` and
    ``response_lease`` the leases of chunks and responses; ``concurrency`` the requests served
    at once."""

    def __init__(self, peer, models: dict[str, Callable], space: str = DEFAULT_SPACE,
                 served_by: str | None = None, default_model: str | None = "", lease="2m", chunk_lease="2m",
                 response_lease="2m", concurrency: int = 2, agent=None, agent_name: str = "model-server"):
        if not models:
            raise ValueError("a model server serves at least one model")
        if concurrency < 1:
            raise ValueError("concurrency must be positive")
        self.peer = peer
        self.models = dict(models)
        self.space = Space(peer, space, agent=agent, agent_name=agent_name)
        self.served_by = served_by or peer.identity.peer_id
        self.default_model = next(iter(self.models)) if default_model == "" else default_model
        self.lease_millis = duration_millis(lease)
        self.chunk_lease = chunk_lease
        self.response_lease = response_lease
        self.concurrency = concurrency
        self.served = 0
        self._running = False
        self._workers: list[threading.Thread] = []
        names = list(self.models) + ([""] if self.default_model else [])
        self.template = Template(ModelRequest, where={"model": in_(*names)})

    def start(self) -> "ModelServer":
        self._running = True
        for i in range(self.concurrency):
            worker = threading.Thread(target=self._loop, name=f"model-server-{i}", daemon=True)
            self._workers.append(worker)
            worker.start()
        return self

    def stop(self, timeout: float = 5.0) -> None:
        """Stops taking requests; a request in hand is left to its take's lapse for another server."""
        self._running = False
        for worker in self._workers:
            worker.join(timeout)
        self._workers.clear()

    @property
    def running(self) -> bool:
        return self._running

    def __enter__(self):
        return self.start()

    def __exit__(self, *exc):
        self.stop()

    # ------------------------------------------------------------------------- serving

    def _loop(self) -> None:
        while self._running:
            try:
                with holder_lock(self.space):  # the workers share a holder
                    taken = self.space.take(self.template, lease=self.lease_millis, timeout="1s")
            except Exception:
                if not self._running:
                    return
                LOG.warning("model-server: take failed", exc_info=True)
                continue
            if taken is not None:
                if not self._running:
                    return  # stopping: the take lapses for another server
                self._serve(taken)

    def _next_attempt(self, request_id: str) -> int:
        attempts = self.space.read_all(Template(ModelAttempt, where={"requestId": eq(request_id)}), 100)
        return max((a.attempt for a in attempts), default=0) + 1

    def _serve(self, taken) -> None:
        request: ModelRequest = taken.value
        attempt = self._next_attempt(request.requestId)
        self.space.write(ModelAttempt(request.requestId, attempt, self.served_by), lease="10m")
        model = request.model or self.default_model or ""
        stop_renewing = threading.Event()

        def renew():
            every = self.lease_millis / 3000
            while not stop_renewing.wait(every):
                try:
                    taken.renew(self.lease_millis)
                except Exception:
                    LOG.debug("model-server: renewal failed", exc_info=True)
        renewer = threading.Thread(target=renew, name="model-server-renew", daemon=True)
        renewer.start()
        try:
            function = self.models.get(model)
            if function is None:
                self._complete(taken, self._failure(request, model, attempt,
                                                    f"model '{model}' is not served by {self.served_by}"))
                return
            messages = [from_wire(m) for m in request.messages]
            options = options_dict(request.options)
            tools = [tool_dict(t) for t in request.tools]
            if request.stream:
                self._stream(taken, request, model, attempt, function, messages, options, tools)
            else:
                answer = function(messages, options, tools)
                if _is_stream(answer):
                    answer = _Writer(self, request, model, attempt, write=False).run(answer, threading.Event())
                    self._complete(taken, answer)
                    return
                answer = _answer(answer)
                generation = _generation(answer)
                if generation.finishReason is None:
                    generation.finishReason = "STOP"
                self._complete(taken, ModelResponse(request.requestId, model, [generation],
                                                    usage_wire(answer.get("usage")), None, self.served_by,
                                                    attempt))
        except Exception as e:  # the model failed: the caller hears why
            if not self._running:
                return
            LOG.debug("model-server: %s failed", model, exc_info=True)
            self._complete(taken, self._failure(request, model, attempt, f"{type(e).__name__}: {e}"))
        finally:
            stop_renewing.set()

    def _stream(self, taken, request, model, attempt, function, messages, options, tools) -> None:
        cancelled = threading.Event()

        def on_cancel(event):
            if event.kind == WRITTEN:
                cancelled.set()
        with self.space.notify(Template(ModelCancel, where={"requestId": eq(request.requestId)}), on_cancel,
                               lease=self.lease_millis + 60_000):
            writer = _Writer(self, request, model, attempt)
            try:
                deltas = (getattr(function, "stream", None) or function)(messages, options, tools)
                if not _is_stream(deltas):
                    deltas = [deltas]
            except Exception as e:  # the stream never started: its one chunk says why
                writer.error = f"{type(e).__name__}: {e}"
                deltas = []
            response = writer.run(deltas, cancelled)
        if self._running:
            self._complete(taken, response)

    def _complete(self, taken, response: ModelResponse) -> None:
        try:
            taken.complete(response, lease=self.response_lease)
            self.served += 1
        except ValueError:
            LOG.warning("model-server: request %s was no longer held; another server answers it", response.requestId)

    def _failure(self, request, model, attempt, error) -> ModelResponse:
        return ModelResponse(request.requestId, model, [], None, error, self.served_by, attempt)


class _Writer:
    """One stream: a chunk per delta, held one behind so the last delta goes out with ``last``
    and the usage; the whole message gathered for the response."""

    def __init__(self, server: ModelServer, request: ModelRequest, model: str, attempt: int, write: bool = True):
        self.server, self.request, self.model, self.attempt, self.write = server, request, model, attempt, write
        self.seq = 0
        self.text: list[str] = []
        self.calls = []
        self.thinking: list[str] = []
        self.parts: list[WirePart] = []
        self.usage = None
        self.finish = None
        self.error = None

    def _chunk(self, deltas: list, last: bool) -> None:
        if not self.write:
            return
        self.server.space.write(ModelChunk(self.request.requestId, self.attempt, self.seq, deltas, last,
                                           self.usage if last else None, self.error if last else None,
                                           self.server.served_by), lease=self.server.chunk_lease)
        self.seq += 1

    def _gather(self, answer: dict, generation: WireGeneration) -> None:
        output = generation.output
        if output.text:
            self.text.append(output.text)
        self.calls.extend(output.toolCalls)
        for part in output.parts:
            if part.kind == REASONING and part.attributes.get("partial") == "true":
                self.thinking.append(part.text)
            else:
                self.parts.append(part)
        if answer.get("usage") is not None:
            self.usage = usage_wire(answer["usage"])
        if generation.finishReason is not None:
            self.finish = generation.finishReason

    def run(self, deltas, cancelled: threading.Event) -> ModelResponse:
        held = None
        iterator = iter(deltas)
        try:
            for delta in iterator:
                if cancelled.is_set() or not self.server.running:
                    break
                answer = _answer(delta)
                generation = _generation(answer)
                self._gather(answer, generation)
                if held is not None:
                    self._chunk([held], False)
                held = generation
        except Exception as e:
            self.error = f"{type(e).__name__}: {e}"
        finally:
            close = getattr(iterator, "close", None)
            if close is not None:
                close()  # a cancelled generator stops here
        self._chunk([held] if held is not None else [], True)
        parts = list(self.parts)
        thought = "".join(self.thinking)
        if thought and not any(p.kind == REASONING for p in parts):
            parts.insert(0, WirePart(REASONING, thought))
        message = WireMessage("assistant", "".join(self.text), list(self.calls),
                              parts=[] if self.error or cancelled.is_set() else parts)
        return ModelResponse(self.request.requestId, self.model, [WireGeneration(message, self.finish or "STOP")],
                             self.usage, self.error, self.server.served_by, self.attempt)
