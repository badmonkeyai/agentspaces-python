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
"""The fleet model service from Python (srad/model-wire-clients.md MW-03, MW-04, MW-07): call a
model another peer serves, with no key and no model framework.

A call writes a ``ModelRequest`` into the model space and takes the ``ModelResponse`` a model
server writes: the records and protocol of the Spring AI and LangChain4j clients, so any of their
model servers answers, and so does this client's own ``ModelServer``.

    models = Models(peer)
    reply = models.chat("thinker", ["Which way to Basel?"])
    reply["text"]          # "Take the ICE 578"
    reply["reasoning"]     # [{"kind": "reasoning", "text": "...", "payload": {...}}]
    models.chat("thinker", ["Which way to Basel?", reply, "And after that?"])

    with models.stream("thinker", ["Tell me a story"]) as stream:
        for delta in stream:           # Delta("text", "Once"), Delta("reasoning", ...), Delta("restart", ...)
            print(delta.text, end="")
        reply = stream.result()

A message is a string (a user line) or a dict:

    {"role": "user" | "system" | "assistant" | "tool", "text": "..."}
    {"role": "tool", "id": "c1", "name": "trains", "text": "[]", "error": False}   # a tool's result

A reply is a message dict too, with ``tool_calls`` ([{"id", "name", "arguments"}]), ``parts``
(every part, in order), ``reasoning`` (the reasoning parts), ``usage`` ({"prompt", "completion",
"total"}), ``finish_reason``, ``model`` and ``served_by``; handed back as the next turn's
assistant message it carries every part, reasoning and its provider payload unchanged.

Only an answer from a trusted issuer is taken: ``trust(issuer, model)``, by default any member
of the group (every entry here passed the group's admission; the Java dev-profile Authorizer).
The caller runs the tools a reply asks for; a server never runs them."""

from __future__ import annotations

import json
import queue
import threading
import time
import uuid
import weakref
from dataclasses import dataclass
from typing import Callable, Iterable

from .capabilities.connect import _Answer
from .model_wire import (REASONING, TEXT, ModelCancel, ModelChunk, ModelRequest, ModelResponse, WireGeneration,
                         WireMedia, WireMessage, WireOptions, WirePart, WirePayload, WireToolCall,
                         WireToolDefinition, WireToolResponse, WireUsage)
from .space import WRITTEN, Space, Template, duration_millis, eq

DEFAULT_SPACE = "model-requests"
"""The model service's space unless told otherwise, as in the Spring and LangChain4j clients."""


class ModelError(RuntimeError):
    """A model call that failed: no trusted server answered in time, or the server's error."""


class ModelCancelled(ModelError):
    """A stream the caller cancelled."""


_HOLDER_LOCKS: "weakref.WeakKeyDictionary" = weakref.WeakKeyDictionary()
_HOLDER_LOCKS_GUARD = threading.Lock()


def holder_lock(space: Space) -> threading.Lock:
    """One take at a time per holder of a peer, across threads and objects: two takes by the same
    holder publish claims of one holder and epoch, and the claim lattice cannot tell them apart,
    so both would win (two server workers, two session logs over one peer)."""
    holder = space.agent.agent_id if space.agent is not None else space.agent_name
    with _HOLDER_LOCKS_GUARD:
        locks = _HOLDER_LOCKS.setdefault(space.peer, {})
        return locks.setdefault((space.name, holder), threading.Lock())


# ------------------------------------------------------------------ dicts <-> wire

def _drop_empty(d: dict) -> dict:
    return {k: v for k, v in d.items() if v not in (None, "", [], {})}


def payload_dict(payload: WirePayload | None) -> dict | None:
    return None if payload is None else {"provider": payload.provider, "kind": payload.kind, "data": payload.data}


def _call_dict(call: WireToolCall) -> dict:
    return {"id": call.id, "name": call.name, "arguments": call.arguments}


def _call_wire(call) -> WireToolCall:
    if isinstance(call, WireToolCall):
        return call
    arguments = call.get("arguments")
    if arguments is None:
        arguments = "{}"
    elif not isinstance(arguments, str):
        arguments = json.dumps(arguments, separators=(",", ":"))
    return WireToolCall(call.get("id"), call.get("type") or "function", call.get("name"), arguments)


def _media_dict(media: WireMedia | None) -> dict | None:
    if media is None:
        return None
    return {"mime_type": media.mimeType, "name": media.name, "data": media.data, "url": media.url}


def _media_wire(media) -> WireMedia | None:
    if media is None or isinstance(media, WireMedia):
        return media
    return WireMedia(media.get("mime_type"), media.get("name"), media.get("data"), media.get("url"))


def _result_dict(result: WireToolResponse | None) -> dict | None:
    if result is None:
        return None
    out = {"id": result.id, "name": result.name, "text": result.responseData, "error": result.isError}
    if result.content:
        out["content"] = [part_dict(p) for p in result.content]
    return out


def _result_wire(result) -> WireToolResponse | None:
    if result is None or isinstance(result, WireToolResponse):
        return result
    return WireToolResponse(result.get("id"), result.get("name"), result.get("text") or "",
                            bool(result.get("error")), [part_wire(p) for p in result.get("content") or []])


def part_dict(part: WirePart) -> dict:
    """A WirePart as a dict: ``kind`` and ``text`` always, the other fields when they hold something."""
    return {"kind": part.kind, "text": part.text, **_drop_empty({
        "summary": part.summary, "tool_call": None if part.toolCall is None else _call_dict(part.toolCall),
        "tool_result": _result_dict(part.toolResult), "media": _media_dict(part.media),
        "payload": payload_dict(part.payload), "attributes": dict(part.attributes),
        "origin": part.origin, "origin_kind": part.originKind})}


def part_wire(part) -> WirePart:
    """A part dict (or a WirePart) as a WirePart."""
    if isinstance(part, WirePart):
        return part
    payload = part.get("payload")
    return WirePart(part.get("kind") or TEXT, part.get("text") or "", part.get("summary") or "",
                    None if part.get("tool_call") is None else _call_wire(part["tool_call"]),
                    _result_wire(part.get("tool_result")), _media_wire(part.get("media")),
                    None if payload is None else (payload if isinstance(payload, WirePayload)
                                                  else WirePayload(payload.get("provider"), payload.get("kind"),
                                                                   payload.get("data"))),
                    part.get("attributes") or {}, part.get("origin") or "", part.get("origin_kind") or "")


def to_wire(message) -> WireMessage:
    """A message (a string is a user line; a dict as the module describes; a WireMessage as it
    is) as a WireMessage, every part kept."""
    if isinstance(message, WireMessage):
        return message
    if isinstance(message, str):
        return WireMessage("user", message)
    if not isinstance(message, dict):
        raise TypeError(f"not a message: {type(message).__name__}")
    role = str(message.get("role") or "user").lower()
    metadata = message.get("metadata") or {}
    if role == "tool":
        results = message.get("results") or [message]
        return WireMessage("tool", "", toolResponses=[_result_wire(r) for r in results], metadata=metadata)
    parts = message.get("parts")
    if parts is None:
        parts = message.get("reasoning") or []
    return WireMessage(role, message.get("text") or "", [_call_wire(c) for c in message.get("tool_calls") or []],
                       [], [_media_wire(m) for m in message.get("media") or []], metadata,
                       [part_wire(p) for p in parts])


def from_wire(message: WireMessage) -> dict:
    """A WireMessage as a message dict."""
    if message.role == "tool" and message.toolResponses:
        out = {"role": "tool", **_result_dict(message.toolResponses[0])}
        if len(message.toolResponses) > 1:
            out["results"] = [_result_dict(r) for r in message.toolResponses]
        if message.metadata:
            out["metadata"] = dict(message.metadata)
        return out
    out = {"role": message.role or "assistant", "text": message.text or ""}
    if message.toolCalls:
        out["tool_calls"] = [_call_dict(c) for c in message.toolCalls]
    if message.media:
        out["media"] = [_media_dict(m) for m in message.media]
    if message.metadata:
        out["metadata"] = dict(message.metadata)
    if message.parts:
        out["parts"] = [part_dict(p) for p in message.parts]
        out["reasoning"] = [p for p in out["parts"] if p["kind"] == REASONING]
    return out


def usage_dict(usage: WireUsage | None) -> dict | None:
    if usage is None:
        return None
    return {"prompt": usage.promptTokens, "completion": usage.completionTokens, "total": usage.totalTokens}


def usage_wire(usage) -> WireUsage | None:
    """Usage as given: a WireUsage, a ``(prompt, completion, total)`` triple, or a usage dict."""
    if usage is None or isinstance(usage, WireUsage):
        return usage
    if isinstance(usage, dict):
        return WireUsage(usage.get("prompt"), usage.get("completion"), usage.get("total"))
    prompt, completion, total = usage
    return WireUsage(prompt, completion, total)


def options_wire(model: str, options: dict | None) -> WireOptions:
    o = options or {}
    stop = o.get("stop")
    return WireOptions(model, o.get("temperature"), o.get("max_tokens"), o.get("top_p"), o.get("top_k"),
                       o.get("frequency_penalty"), o.get("presence_penalty"),
                       None if stop is None else ([stop] if isinstance(stop, str) else list(stop)),
                       o.get("extra") or {})


def options_dict(options: WireOptions | None) -> dict:
    if options is None:
        return {}
    return _drop_empty({"model": options.model, "temperature": options.temperature,
                        "max_tokens": options.maxTokens, "top_p": options.topP, "top_k": options.topK,
                        "frequency_penalty": options.frequencyPenalty, "presence_penalty": options.presencePenalty,
                        "stop": options.stopSequences, "extra": dict(options.extra)})


def tool_wire(tool) -> WireToolDefinition:
    """A tool the model may ask for: ``{"name", "description", "schema"}`` (a JSON schema, dict or text)."""
    if isinstance(tool, WireToolDefinition):
        return tool
    schema = tool.get("schema")
    if schema is None:
        schema = '{"type":"object"}'
    elif not isinstance(schema, str):
        schema = json.dumps(schema, separators=(",", ":"))
    return WireToolDefinition(tool.get("name"), tool.get("description") or "", schema)


def tool_dict(tool: WireToolDefinition) -> dict:
    return {"name": tool.name, "description": tool.description or "", "schema": tool.inputSchema}


def reply_of(generations: list, usage, model, served_by) -> dict:
    """The reply dict of a response: its first generation with output, its usage and who served it."""
    generation = next((g for g in generations if g.output is not None), None)
    reply = from_wire(generation.output) if generation else {"role": "assistant", "text": ""}
    reply["role"] = "assistant"
    reply.setdefault("reasoning", [])
    reply.update({"finish_reason": generation.finishReason if generation else None, "model": model,
                  "served_by": served_by, "usage": usage_dict(usage)})
    return reply


def thinking(reply: dict) -> str:
    """A reply's reasoning text, the parts joined by blank lines; empty when the model did not reason."""
    return "\n\n".join(p["text"] for p in reply.get("reasoning") or [] if p.get("text"))


# ------------------------------------------------------------------------- streaming

@dataclass(frozen=True)
class Delta:
    """What a stream delivers: ``text`` and ``reasoning`` deltas in order, and ``restart`` when a
    higher attempt replaced the one streaming (the server died and another took the request):
    whatever was shown of the earlier attempt is void, and the stream starts over."""
    kind: str
    text: str = ""
    attempt: int = 0


class StreamAssembler:
    """Orders a stream's chunks by ``seq`` within an attempt and starts over on a higher attempt,
    as Java's ``ModelStreamAssembler``: chunks of a lower attempt, of another request, or already
    delivered are dropped. ``on_chunk``, ``on_restart(from, to)`` and ``on_end(last)`` run under
    its lock, in order."""

    def __init__(self, request_id: str, on_chunk, on_restart, on_end):
        self.request_id = request_id
        self._on_chunk, self._on_restart, self._on_end = on_chunk, on_restart, on_end
        self._lock = threading.Lock()
        self._pending: dict[int, ModelChunk] = {}
        self.attempt = 0
        self._next = 0
        self.done = False

    def accept(self, chunk: ModelChunk) -> None:
        with self._lock:
            if self.done or chunk.requestId != self.request_id or chunk.attempt < self.attempt:
                return
            if chunk.attempt > self.attempt:
                if self.attempt != 0 and self._next > 0:
                    self._on_restart(self.attempt, chunk.attempt)
                self.attempt = chunk.attempt
                self._next = 0
                self._pending.clear()
            if chunk.seq < self._next:
                return
            self._pending.setdefault(chunk.seq, chunk)
            while not self.done and self._next in self._pending:
                ready = self._pending.pop(self._next)
                self._next += 1
                self._on_chunk(ready)
                if ready.last:
                    self.done = True
                    self._on_end(ready)

    def stop(self) -> bool:
        """Ends the assembly; whether it was still running."""
        with self._lock:
            running = not self.done
            self.done = True
            return running


_END = object()


class ModelStream:
    """One streamed call: iterate it for its deltas, ``result()`` for the whole reply, ``cancel()``
    to stop the server (a ``ModelCancel``). Chunks come from the notification, backed by a
    read-through poll; the timeout cancels too. Use it as a context manager to cancel an
    unfinished stream on the way out."""

    def __init__(self, models: "Models", request: ModelRequest, timeout_seconds: float):
        self._models = models
        self._space = models.space
        self.request = request
        self.request_id = request.requestId
        self._events: queue.Queue = queue.Queue()
        self._finished = threading.Event()
        self._closed = threading.Event()
        self._error: ModelError | None = None
        self._reply: dict | None = None
        self.cancelled = False
        self.restarts = 0
        self._text: list[str] = []
        self._calls: list[WireToolCall] = []
        self._thinking: list[str] = []
        self._reasoning: list[WirePart] = []
        self._assembler = StreamAssembler(self.request_id, self._chunk, self._restart, self._end)
        template = Template(ModelChunk, where={"requestId": eq(self.request_id)})
        self._template = template
        model = request.model

        def on_event(event):
            if event.kind == WRITTEN and models.trusted(event.entry.issuer, model):
                self._assembler.accept(event.entry.value)
        self._subscription = self._space.notify(template, on_event, lease=timeout_seconds + 60)
        self._deadline = time.monotonic() + timeout_seconds
        self._space.write(request, lease=timeout_seconds + 30)
        self._poller = threading.Thread(target=self._poll, name=f"model-stream-{self.request_id[:8]}",
                                        daemon=True)
        self._poller.start()

    # -------------------------------------------------- the assembler's callbacks (under its lock)

    def _chunk(self, chunk: ModelChunk) -> None:
        for delta in chunk.deltas:
            output = delta.output
            if output is None:
                continue
            if output.text:
                self._text.append(output.text)
                self._events.put(Delta("text", output.text, chunk.attempt))
            self._calls.extend(output.toolCalls)
            for part in output.parts:
                if part.kind != REASONING:
                    continue
                if part.attributes.get("partial") == "true":
                    if part.text:
                        self._thinking.append(part.text)
                        self._events.put(Delta("reasoning", part.text, chunk.attempt))
                else:
                    self._reasoning.append(part)

    def _restart(self, from_attempt: int, to_attempt: int) -> None:
        self.restarts += 1
        self._text.clear()
        self._calls.clear()
        self._thinking.clear()
        self._reasoning.clear()
        self._events.put(Delta("restart", "", to_attempt))

    def _end(self, last: ModelChunk) -> None:
        if last.error is not None:
            self._error = ModelError(f"model stream {self.request_id} failed: {last.error}")
        else:
            thought = "".join(self._thinking)
            parts = []
            if not self._reasoning and thought:
                parts.append(WirePart(REASONING, thought))
            for whole in self._reasoning:
                # a whole reasoning part: its text, or the deltas' when it carries none, with its payload
                parts.append(WirePart(whole.kind, thought, whole.summary, None, None, None, whole.payload,
                                      whole.attributes, whole.origin, whole.originKind)
                             if not whole.text and thought else whole)
            finish = next((d.finishReason for d in reversed(last.deltas) if d.finishReason is not None), "STOP")
            message = WireMessage("assistant", "".join(self._text), list(self._calls), parts=parts)
            self._reply = reply_of([WireGeneration(message, finish)], last.usage, self.request.model,
                                   last.servedBy)
        self._finish()

    # ---------------------------------------------------------------------- the rest

    def _finish(self) -> None:
        if self._finished.is_set():
            return
        self._finished.set()
        self._events.put(_END)
        self._subscription.close()
        self._models._retire_later(self.request_id)

    def _poll(self) -> None:
        peer = self._space.peer
        while not self._finished.wait(0.25):
            if time.monotonic() >= self._deadline:
                if self._assembler.stop():
                    self._write_cancel()
                    self._error = ModelError(f"model stream {self.request_id} did not finish within the timeout")
                    self._finish()
                return
            try:
                peer.pull_space_paced(self._space.name, 0.25)
                for e in self._space.entries(self._template, 1000):
                    if self._models.trusted(e.issuer, self.request.model):
                        self._assembler.accept(e.value)
            except Exception:  # a closing peer: the deadline still ends the stream
                pass

    def _write_cancel(self) -> None:
        try:
            self._space.write(ModelCancel(self.request_id, self._models.requester), lease="1m")
        except Exception:
            pass

    def cancel(self) -> None:
        """Stops the stream: writes a ``ModelCancel`` the serving peer stops on, and ends the
        iteration; ``result()`` raises ``ModelCancelled``. A finished stream stays as it is."""
        if self._assembler.stop():
            self.cancelled = True
            self._write_cancel()
            self._error = ModelCancelled(f"model stream {self.request_id} cancelled")
            self._finish()

    def __iter__(self):
        while True:
            item = self._events.get()
            if item is _END:
                if self._error is not None and not self.cancelled:
                    raise self._error
                return
            yield item

    def result(self, timeout: float | None = None) -> dict:
        """The whole reply once the stream ends; raises its error, ``ModelCancelled`` after a
        cancel."""
        if not self._finished.wait(timeout):
            raise ModelError(f"model stream {self.request_id} still running")
        if self._error is not None:
            raise self._error
        return self._reply

    @property
    def done(self) -> bool:
        return self._finished.is_set()

    def __enter__(self):
        return self

    def __exit__(self, *exc):
        self.cancel()


# ---------------------------------------------------------------------------- the client

class Models:
    """The fleet model service over a peer. ``space`` defaults to ``model-requests``;
    ``requester`` (written on every request and cancel) to this peer's id; ``trust(issuer,
    model)`` decides whose answers count, by default any member's; ``timeout`` (a duration) is a
    call's default wait."""

    def __init__(self, peer, space: str = DEFAULT_SPACE, requester: str | None = None,
                 trust: Callable[[str, str], bool] | None = None, timeout="60s", read_through="200ms",
                 agent=None, agent_name: str = "models", model: str = ""):
        self.peer = peer
        self.space = Space(peer, space, agent=agent, agent_name=agent_name)
        self.requester = requester or peer.identity.peer_id
        self._trust = trust or (lambda issuer, model: True)
        self.timeout = timeout
        self.read_through = read_through
        self.model = model

    def trusted(self, issuer, model) -> bool:
        return bool(issuer) and bool(self._trust(str(issuer), model or ""))

    def _request(self, model, messages, options, tools, stream: bool) -> ModelRequest:
        model = model if model is not None else self.model
        return ModelRequest(str(uuid.uuid4()), model or "", [to_wire(m) for m in messages],
                            options_wire(model or "", options), [tool_wire(t) for t in tools or []], stream,
                            self.requester)

    def chat(self, model: str | None, messages: Iterable, options: dict | None = None,
             tools: Iterable | None = None, timeout=None) -> dict:
        """Calls ``model`` with ``messages``; answers the reply dict. Raises ``ModelError`` when no
        trusted server answered within the timeout, or with the server's error. ``options``:
        ``temperature``, ``max_tokens``, ``top_p``, ``top_k``, ``frequency_penalty``,
        ``presence_penalty``, ``stop``, ``extra`` (provider extras, text values)."""
        request = self._request(model, messages, options, tools, False)
        wait = duration_millis(timeout if timeout is not None else self.timeout) / 1000
        template = Template(ModelResponse, where={"requestId": eq(request.requestId)})
        answer = _Answer()

        def on_event(event):
            if event.kind == WRITTEN and self.trusted(event.entry.issuer, event.entry.value.model):
                answer.accept(event.entry.value)

        def read():
            for e in self.space.entries(template, 16):
                if self.trusted(e.issuer, e.value.model):
                    return e.value
            return None
        # Subscribe before writing, so the answer cannot slip between the write and the wait.
        with self.space.notify(template, on_event, lease=wait + 60):
            self.space.write(request, lease=wait + 30)
            response = answer.wait(self.space, self.read_through, wait, read)
        if response is None:
            raise ModelError(f"no trusted model server answered request {request.requestId} "
                             f"(model '{request.model}') within {wait:g} s; a model server serves only "
                             f"the models it names")
        self._retire_later(request.requestId)
        if response.error is not None:
            raise ModelError(f"model server {response.servedBy} failed: {response.error}")
        return reply_of(response.generations, response.usage, response.model, response.servedBy)

    def stream(self, model: str | None, messages: Iterable, options: dict | None = None,
               tools: Iterable | None = None, timeout=None) -> ModelStream:
        """Calls ``model`` streaming: answers the running ``ModelStream`` at once."""
        request = self._request(model, messages, options, tools, True)
        wait = duration_millis(timeout if timeout is not None else self.timeout) / 1000
        return ModelStream(self, request, wait)

    def _retire_later(self, request_id: str) -> None:
        """Takes the answer out of the space once read, on a thread of its own (a take waits out
        its settle window); its own lease collects it otherwise."""
        def retire():
            try:
                with holder_lock(self.space):
                    taken = self.space.take(Template(ModelResponse, where={"requestId": eq(request_id)}),
                                            lease="30s", timeout="5s")
                if taken is not None:
                    taken.complete()
            except Exception:
                pass  # best effort
        threading.Thread(target=retire, name=f"model-retire-{request_id[:8]}", daemon=True).start()
