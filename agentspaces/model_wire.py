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
"""The model-wire records (srad/model-wire-clients.md MW-01): the fleet model service's
``ModelRequest``, ``ModelResponse``, ``ModelChunk``, ``ModelCancel`` and ``ModelAttempt``, the
usage records, and the session log's ``SessionRecord``, ``SessionEventRecord`` and ``SessionLock``,
with the nested ``Wire*`` records, as ``@entry`` dataclasses under the Java schema names of
``agentspaces-model-wire`` (binary class name plus ``#v1``).

Fields are the Java record components, in their order, under their Java names, so
``Space.write`` encodes the bytes Java's codec writes (``wire-golden.properties``). Each record
normalises as its Java constructor does: an absent list or map is empty, the texts Java
normalises to empty are empty, a map field is in canonical key order, a double is a float. A
nested record given as a map (what a decoded payload holds) becomes its dataclass, and a field
the payload leaves out takes its default, so a reader is lenient. Instants are Java's
``ISO_INSTANT`` text."""

from __future__ import annotations

import datetime
import re
import time
from dataclasses import dataclass, field, fields
from typing import Optional

from .cbor import canonical_map
from .space import entry

PACKAGE = "ai.badmonkey.agentspaces.springai.model.wire."


def _schema(name: str) -> str:
    return f"{PACKAGE}{name}#v1"


def _map(value) -> dict:
    """A ``Map<String, String>`` field: empty when absent, keys in canonical order."""
    return canonical_map({str(k): str(v) for k, v in (value or {}).items()})


def _of(cls, value):
    """A nested record from its dataclass or the map a payload holds; None stays None."""
    if value is None or isinstance(value, cls):
        return value
    if isinstance(value, dict):
        names = {f.name for f in fields(cls)}
        return cls(**{k: v for k, v in value.items() if k in names})
    raise TypeError(f"{cls.__name__} expected, got {type(value).__name__}")


def _list(cls, value) -> list:
    return [_of(cls, item) for item in (value or [])]


def _double(value) -> Optional[float]:
    return None if value is None else float(value)


def _int(value) -> Optional[int]:
    return None if value is None else int(value)


# ------------------------------------------------------------------ nested records

@entry(_schema("WireToolCall"))
@dataclass
class WireToolCall:
    id: Optional[str] = None
    type: Optional[str] = None
    name: Optional[str] = None
    arguments: Optional[str] = None


@entry(_schema("WireMedia"))
@dataclass
class WireMedia:
    mimeType: Optional[str] = None
    name: Optional[str] = None
    data: Optional[bytes] = None
    url: Optional[str] = None


@entry(_schema("WirePayload"))
@dataclass
class WirePayload:
    """A provider's opaque payload on a part (a reasoning signature, say), carried unchanged."""
    provider: Optional[str] = None
    kind: Optional[str] = None
    data: Optional[str] = None


@entry(_schema("WireToolResponse"))
@dataclass
class WireToolResponse:
    id: Optional[str] = None
    name: Optional[str] = None
    responseData: Optional[str] = None
    isError: bool = False
    content: list = field(default_factory=list)

    def __post_init__(self):
        self.isError = bool(self.isError)
        self.content = _list(WirePart, self.content)


@entry(_schema("WirePart"))
@dataclass
class WirePart:
    """One part of a message, in order: text, reasoning, a tool call or result, media."""
    kind: str = "unknown"
    text: str = ""
    summary: str = ""
    toolCall: Optional[WireToolCall] = None
    toolResult: Optional[WireToolResponse] = None
    media: Optional[WireMedia] = None
    payload: Optional[WirePayload] = None
    attributes: dict = field(default_factory=dict)
    origin: str = ""
    originKind: str = ""

    def __post_init__(self):
        self.kind = self.kind if self.kind is not None else UNKNOWN
        self.text = self.text or ""
        self.summary = self.summary or ""
        self.toolCall = _of(WireToolCall, self.toolCall)
        self.toolResult = _of(WireToolResponse, self.toolResult)
        self.media = _of(WireMedia, self.media)
        self.payload = _of(WirePayload, self.payload)
        self.attributes = _map(self.attributes)
        self.origin = self.origin or ""
        self.originKind = self.originKind or ""


# WirePart kinds, as WirePart.java names them.
TEXT, REASONING, TOOL_CALL, TOOL_RESULT, MEDIA, UNKNOWN = \
    "text", "reasoning", "tool-call", "tool-result", "media", "unknown"


@entry(_schema("WireMessage"))
@dataclass
class WireMessage:
    role: Optional[str] = None
    text: Optional[str] = None
    toolCalls: list = field(default_factory=list)
    toolResponses: list = field(default_factory=list)
    media: list = field(default_factory=list)
    metadata: dict = field(default_factory=dict)
    parts: list = field(default_factory=list)

    def __post_init__(self):
        self.toolCalls = _list(WireToolCall, self.toolCalls)
        self.toolResponses = _list(WireToolResponse, self.toolResponses)
        self.media = _list(WireMedia, self.media)
        self.metadata = _map(self.metadata)
        self.parts = _list(WirePart, self.parts)


@entry(_schema("WireToolDefinition"))
@dataclass
class WireToolDefinition:
    name: Optional[str] = None
    description: Optional[str] = None
    inputSchema: Optional[str] = None


@entry(_schema("WireOptions"))
@dataclass
class WireOptions:
    model: Optional[str] = None
    temperature: Optional[float] = None
    maxTokens: Optional[int] = None
    topP: Optional[float] = None
    topK: Optional[int] = None
    frequencyPenalty: Optional[float] = None
    presencePenalty: Optional[float] = None
    stopSequences: Optional[list] = None
    extra: dict = field(default_factory=dict)

    def __post_init__(self):
        self.temperature = _double(self.temperature)
        self.maxTokens = _int(self.maxTokens)
        self.topP = _double(self.topP)
        self.topK = _int(self.topK)
        self.frequencyPenalty = _double(self.frequencyPenalty)
        self.presencePenalty = _double(self.presencePenalty)
        self.stopSequences = None if self.stopSequences is None else [str(s) for s in self.stopSequences]
        self.extra = _map(self.extra)


@entry(_schema("WireGeneration"))
@dataclass
class WireGeneration:
    output: Optional[WireMessage] = None
    finishReason: Optional[str] = None

    def __post_init__(self):
        self.output = _of(WireMessage, self.output)


@entry(_schema("WireUsage"))
@dataclass
class WireUsage:
    promptTokens: Optional[int] = None
    completionTokens: Optional[int] = None
    totalTokens: Optional[int] = None

    def __post_init__(self):
        self.promptTokens = _int(self.promptTokens)
        self.completionTokens = _int(self.completionTokens)
        self.totalTokens = _int(self.totalTokens)


# ------------------------------------------------------------- the model service

@entry(_schema("ModelRequest"))
@dataclass
class ModelRequest:
    requestId: Optional[str] = None
    model: str = ""
    messages: list = field(default_factory=list)
    options: Optional[WireOptions] = None
    tools: list = field(default_factory=list)
    stream: bool = False
    requester: Optional[str] = None
    run: str = ""

    def __post_init__(self):
        self.model = self.model or ""
        self.run = self.run or ""
        self.messages = _list(WireMessage, self.messages)
        self.options = _of(WireOptions, self.options)
        self.tools = _list(WireToolDefinition, self.tools)
        self.stream = bool(self.stream)


@entry(_schema("ModelResponse"))
@dataclass
class ModelResponse:
    requestId: Optional[str] = None
    model: Optional[str] = None
    generations: list = field(default_factory=list)
    usage: Optional[WireUsage] = None
    error: Optional[str] = None
    servedBy: Optional[str] = None
    attempt: int = 0

    def __post_init__(self):
        self.generations = _list(WireGeneration, self.generations)
        self.usage = _of(WireUsage, self.usage)
        self.attempt = int(self.attempt)


@entry(_schema("ModelChunk"))
@dataclass
class ModelChunk:
    requestId: Optional[str] = None
    attempt: int = 0
    seq: int = 0
    deltas: list = field(default_factory=list)
    last: bool = False
    usage: Optional[WireUsage] = None
    error: Optional[str] = None
    servedBy: Optional[str] = None

    def __post_init__(self):
        self.attempt = int(self.attempt)
        self.seq = int(self.seq)
        self.deltas = _list(WireGeneration, self.deltas)
        self.last = bool(self.last)
        self.usage = _of(WireUsage, self.usage)


@entry(_schema("ModelCancel"))
@dataclass
class ModelCancel:
    requestId: Optional[str] = None
    requester: Optional[str] = None


@entry(_schema("ModelAttempt"))
@dataclass
class ModelAttempt:
    requestId: Optional[str] = None
    attempt: int = 0
    servedBy: Optional[str] = None

    def __post_init__(self):
        self.attempt = int(self.attempt)


@entry(_schema("ModelUsage"))
@dataclass
class ModelUsage:
    model: Optional[str] = None
    provider: Optional[str] = None
    promptTokens: int = 0
    completionTokens: int = 0
    totalTokens: int = 0
    agent: Optional[str] = None
    peer: Optional[str] = None
    requestedModel: str = ""
    cacheReadTokens: int = 0
    cacheWriteTokens: int = 0
    requester: str = ""
    run: str = ""  # the run the call belongs to, <agent>:<id>: a served agent's take, or a plan's root run
    durationMillis: int = 0
    responseId: str = ""

    def __post_init__(self):
        for name in ("requestedModel", "requester", "run", "responseId"):
            setattr(self, name, getattr(self, name) or "")


@entry(_schema("ModelUsageTotal"))
@dataclass
class ModelUsageTotal:
    model: Optional[str] = None
    peer: Optional[str] = None
    promptTokens: int = 0
    completionTokens: int = 0
    totalTokens: int = 0
    sinceMillis: int = 0
    cacheReadTokens: int = 0
    cacheWriteTokens: int = 0


# ------------------------------------------------------------------ the session log

@entry(_schema("ConversationSnapshot"))
@dataclass
class ConversationSnapshot:
    """The deprecated whole-conversation record a session log replaced; read as a fallback."""
    conversationId: Optional[str] = None
    version: int = 0
    messages: list = field(default_factory=list)

    def __post_init__(self):
        self.messages = _list(WireMessage, self.messages)


@entry(_schema("SessionRecord"))
@dataclass
class SessionRecord:
    sessionId: Optional[str] = None
    createdAt: Optional[str] = None
    expiresAt: Optional[str] = None
    metadata: dict = field(default_factory=dict)

    def __post_init__(self):
        self.metadata = _map(self.metadata)


@entry(_schema("SessionEventRecord"))
@dataclass
class SessionEventRecord:
    eventId: Optional[str] = None
    sessionId: Optional[str] = None
    seq: int = 0
    version: int = 0
    timestamp: Optional[str] = None
    type: Optional[str] = None
    messageType: str = ""
    text: str = ""
    message: Optional[WireMessage] = None
    payload: dict = field(default_factory=dict)
    metadata: dict = field(default_factory=dict)
    synthetic: bool = False

    def __post_init__(self):
        self.seq = int(self.seq)
        self.version = int(self.version)
        self.messageType = self.messageType or ""
        self.text = self.text or ""
        self.message = _of(WireMessage, self.message)
        self.payload = _map(self.payload)
        self.metadata = _map(self.metadata)
        self.synthetic = bool(self.synthetic)


@entry(_schema("SessionLock"))
@dataclass
class SessionLock:
    """The session's head and its lock: who holds it by take may append."""
    sessionId: Optional[str] = None
    seq: int = 0
    version: int = 0


# Every record by its simple Java name, as the golden vectors name them.
RECORDS = {cls.__name__: cls for cls in (
    ModelRequest, ModelResponse, ModelChunk, ModelCancel, ModelAttempt, ModelUsage, ModelUsageTotal,
    ConversationSnapshot, SessionRecord, SessionEventRecord, SessionLock, WireMessage, WirePart, WirePayload,
    WireToolCall, WireToolResponse, WireToolDefinition, WireOptions, WireGeneration, WireUsage, WireMedia)}


# ------------------------------------------------------------------------ instants

_INSTANT = re.compile(r"^(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{1,9}))?Z$")


def instant_text(epoch_nanos: int | None = None) -> str:
    """An instant as Java's ``ISO_INSTANT`` prints it: whole seconds bare, else the fewest of 3, 6
    or 9 fraction digits that hold it. Now, to the microsecond, when none is given (what
    ``Instant.now()`` gives on most JVMs)."""
    if epoch_nanos is None:
        epoch_nanos = time.time_ns() // 1000 * 1000
    seconds, nanos = divmod(int(epoch_nanos), 1_000_000_000)
    text = datetime.datetime.fromtimestamp(seconds, datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S")
    if nanos == 0:
        return text + "Z"
    if nanos % 1_000_000 == 0:
        return f"{text}.{nanos // 1_000_000:03d}Z"
    if nanos % 1000 == 0:
        return f"{text}.{nanos // 1000:06d}Z"
    return f"{text}.{nanos:09d}Z"


def instant_nanos(text) -> int | None:
    """Epoch nanoseconds of Java instant text; None for what is not one."""
    match = _INSTANT.match(text) if isinstance(text, str) else None
    if match is None:
        return None
    year, month, day, hour, minute, second, fraction = match.groups()
    moment = datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(second),
                               tzinfo=datetime.timezone.utc)
    return int(moment.timestamp()) * 1_000_000_000 + int((fraction or "0").ljust(9, "0"))
