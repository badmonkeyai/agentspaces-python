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
"""The open A2UI records and component builders of agentspaces-a2ui in the Python client (SPEC §6.1a.7).

The four records an application's agents write beside its surfaces, ``ChatMessage`` (versions 1 and 2),
``SharedFile`` (versions 1 and 2), ``WorkingOn`` and ``ChatProgress``, are ``@entry`` dataclasses whose
fields are in Java's declared order, so a record encodes to the bytes the Java vectors pin; a version 2 field
is left out of a version 1 record. Each factory refuses what the Java constructor refuses. The builders
shape the components of the open catalogs as ``Surfaces`` does in Java: ``title_bar``, ``menu``, ``split``,
``form``, ``visualize``, ``data_table``, ``stat`` and the chrome (``drawer``, ``filter_bar``, ``badge``, ``progress_bar``,
``breadcrumb``, ``empty_state``, ``diff_viewer``) of agentspaces-viz; ``stepper``, ``board``, ``calendar`` and
``rich_editor`` of agentspaces-work; and ``chat``, ``file_tree`` and ``file_preview`` of agentspaces-widgets. An action is an
``event`` for the agent, a ``function_call`` of the agent's own function, or a ``client_call`` of a client function the
renderer runs (``toggleFilter``, ``sequence``). They hold each component to A2UI 1.0 as Java does: a binding is
``{"@path": ...}``, an id is an identifier, and a component's kept keys carry their ``@``.
"""

import re
import unicodedata
from dataclasses import dataclass, field

from .cbor import utf16_units
from .space import entry

NAMESPACE = "https://badmonkey.ai/agentspaces/a2ui/v1/"
HINT = "a2ui.records"
HINT_VALUE = "4"   # the level of the records this client reads (4: ChatProgress version 2; 3 was the chat's confirm block)
# the six of A2A 0.2, which WorkingOn and ChatProgress version 1 take
TASK_STATES_V1 = ("submitted", "working", "input-required", "completed", "failed", "canceled")
# A2A 1.0's eight writable states (ChatProgress version 2): the six, then rejected and auth-required
TASK_STATES = TASK_STATES_V1 + ("rejected", "auth-required")
FINAL_STATES = ("completed", "failed", "canceled", "rejected")
INTERRUPTED_STATES = ("input-required", "auth-required")
MAX_PROGRESS_MESSAGE = 512
_PROGRESS_CODE = re.compile(r"[a-z][a-z0-9-]{0,63}")
PLAIN = "text/plain"
MARKDOWN = "text/markdown"
MAX_CITES = 16
MAX_STEPS = 20
MAX_TASK = 120
STEP_KINDS = ("read", "tool", "write")


def writes_v2(reader_hints) -> bool:
    """Whether a writer may write version 2: every reader's hints carry ``a2ui.records`` at 2 or later,
    written as 1 to 9 ASCII digits as Java's ``\\d{1,9}`` reads it."""
    for hints in reader_hints:
        v = hints.get(HINT)
        if v is None or not v.isascii() or not v.isdigit() or len(v) > 9 or int(v) < 2:
            return False
    return True


def version_for(reader_hints) -> int:
    """The version a writer writes for these readers: 2 when every one reads it, else 1."""
    return 2 if writes_v2(reader_hints) else 1


def latest(record_type: str) -> int:
    """The newest version of a record by its simple name or IRI: 3 for ChatMessage, 2 for SharedFile and
    ChatProgress, 1 for the rest."""
    simple = record_type[record_type.rfind("/") + 1:]
    return 3 if simple == "ChatMessage" else 2 if simple in ("SharedFile", "ChatProgress") else 1


def level(record_type: str, version: int) -> int:
    """The hint level a reader must advertise to be written a version of a record: 1 for every version 1, the
    version's own number for ChatMessage and SharedFile, and 4 for ChatProgress version 2 (its new states would
    break a reader at 3), as Java's ``A2uiRecords.level``."""
    if version <= 1:
        return 1
    return 4 if record_type[record_type.rfind("/") + 1:] == "ChatProgress" else version


def version_of(record_type: str, reader_hints) -> int:
    """The version a writer writes of a record for the members that read it: the newest whose ``level`` every
    reader advertises (a reader that names none, or a level that does not read, is at 1), as Java's
    ``A2uiRecords.versionFor(type, hints)``."""
    lowest = None
    for hints in reader_hints:
        h = hints.get(HINT)
        lv = max(1, int(h)) if h is not None and h.isascii() and h.isdigit() and len(h) <= 9 else 1
        lowest = lv if lowest is None else min(lowest, lv)
    for v in range(latest(record_type), 1, -1):
        if lowest is None or level(record_type, v) <= lowest:
            return v
    return 1


def version_at(reader_hints, newest: int) -> int:
    """The version a writer writes of a record whose newest is ``newest``: the lowest level its readers
    advertise (1 for none or a level that does not read), never above ``newest``."""
    v = newest
    for hints in reader_hints:
        h = hints.get(HINT)
        level = int(h) if h is not None and h.isascii() and h.isdigit() and len(h) <= 9 else 1
        v = min(v, max(1, level))
    return v


CONFIRM_KINDS = ("approval", "confirm", "review", "choice", "input")
CONFIRM_OPTIONS = ("approve", "reject", "amend")
CONFIRM_REASONS = ("none", "optional", "required")
CONFIRM_VERDICTS = ("approved", "rejected", "amended", "expired", "cancelled")
MAX_CONFIRM_TEXT = 2000


def confirm(invocationId, question, desk="", kind="", action="", arguments="", summary="", deadline=None, options=None, reasons="",
            code="", state="", verdict="", by=None, reason="", approvals=0, quorum=1) -> dict:
    """A desk's request as a chat shows it (ChatMessage version 3, SPEC §6.1a.7), checked as the Java record checks
    it, its keys in Java's declared order; a null deadline is left out, as Java leaves it out."""
    if not invocationId or not str(invocationId).strip():
        raise ValueError("a confirm names the request it is for")
    kind = kind or "approval"
    if kind not in CONFIRM_KINDS:
        raise ValueError(f"a confirm's kind is one of {', '.join(CONFIRM_KINDS)}: {kind}")
    question = question or ""
    if not question.strip():
        raise ValueError("a confirm carries the question a person answers")
    summary = summary or ""
    if utf16_units(question) > MAX_CONFIRM_TEXT or utf16_units(summary) > MAX_CONFIRM_TEXT:
        raise ValueError("a confirm's question and summary are at most 2000 characters each")
    options = list(options) if options else ["approve", "reject"]
    for o in options:
        if o not in CONFIRM_OPTIONS:
            raise ValueError(f"a confirm's options are approve, reject and amend: {o}")
    reasons = reasons or "optional"
    if reasons not in CONFIRM_REASONS:
        raise ValueError(f"a confirm's reasons is none, optional or required: {reasons}")
    state = state or "pending"
    if state not in ("pending", "decided"):
        raise ValueError(f"a confirm's state is pending or decided: {state}")
    verdict = verdict or ""
    if (state == "decided") != (verdict in CONFIRM_VERDICTS):
        raise ValueError(f"a decided confirm carries its verdict, a pending one none: {verdict}")
    if approvals < 0:
        raise ValueError("a confirm's approvals are not negative")
    c = {"invocationId": invocationId, "desk": desk or "", "kind": kind, "question": question, "action": action or "",
         "arguments": arguments if arguments and arguments.strip() else "{}", "summary": summary}
    if deadline is not None:
        c["deadline"] = deadline
    c.update({"options": options, "reasons": reasons, "code": code or "", "state": state, "verdict": verdict, "by": list(by or []),
              "reason": reason or "", "approvals": approvals, "quorum": max(1, quorum)})
    return c


def answer(invocationId, verdict, reason="", amendedArguments="") -> dict:
    """A person's answer to a confirm (ChatMessage version 3), checked as the Java record checks it."""
    if not invocationId or not str(invocationId).strip():
        raise ValueError("an answer names the request it answers")
    if verdict not in CONFIRM_OPTIONS:
        raise ValueError(f"an answer's verdict is approve, reject or amend: {verdict}")
    reason = reason or ""
    if utf16_units(reason) > MAX_CONFIRM_TEXT:
        raise ValueError("an answer's reason is at most 2000 characters")
    amendedArguments = amendedArguments or ""
    if amendedArguments and verdict != "amend":
        raise ValueError("only an amend carries amended arguments")
    return {"invocationId": invocationId, "verdict": verdict, "reason": reason, "amendedArguments": amendedArguments}


def valid_path(path: str) -> bool:
    """A path in a tree of files: relative, ``/``-separated, at most 512 bytes, no empty, ``.`` or ``..``
    segment, no backslash or control character."""
    if not path or len(path.encode("utf-8")) > 512 or path.startswith("/"):
        return False
    if any(c == "\\" or ord(c) < 0x20 or ord(c) == 0x7F for c in path):
        return False
    return all(s not in ("", ".", "..") for s in path.split("/"))


def _path(path: str, what: str) -> str:
    if not valid_path(path):
        raise ValueError(f"{what} path must be relative and /-separated, at most 512 bytes, with no empty, . or .. "
                         f"segment and no backslash or control character: {path}")
    return path


def _state(state: str, states=TASK_STATES_V1) -> str:
    if state not in states:
        raise ValueError(f"state must be one of the A2A task states {', '.join(states)}: {state}")
    return state


def _version(v: int, record: str) -> int:
    if v not in (1, 2):
        raise ValueError(f"a {record} has schemaVersion 1 or 2: {v}")
    return v


@entry(NAMESPACE + "ChatMessage")
@dataclass
class ChatMessage:
    """One line of a thread in ``conversations``; version 2 adds ``format`` and ``cites``, version 3 ``confirm`` and ``answer``."""
    __agentspaces_wire_names__ = {"from_": "from"}
    __agentspaces_omit_none__ = ("format", "cites", "confirm", "answer")
    schemaVersion: int = 1
    id: str = ""
    key: str = ""
    from_: dict = field(default_factory=lambda: {"kind": "person", "name": "", "peer": ""})
    text: str = ""
    attachments: list = field(default_factory=list)
    inReplyTo: str = ""
    at: str = ""
    format: str | None = None
    cites: list | None = None
    confirm: dict | None = None
    answer: dict | None = None


def chat_message(id, key, at, schemaVersion=1, text="", attachments=None, inReplyTo="", format=None, cites=None, confirm=None, answer=None, **kw) -> ChatMessage:
    """A line, checked as the Java record checks it; ``from`` (or ``from_``) is the author's kind, name and peer.
    A version 3 line may carry a ``confirm`` or an ``answer`` (dicts of their fields), never both."""
    if schemaVersion not in (1, 2, 3):
        raise ValueError(f"a ChatMessage has schemaVersion 1, 2 or 3: {schemaVersion}")
    v = schemaVersion
    if v < 3 and (confirm is not None or answer is not None):
        raise ValueError(f"a version {v} ChatMessage carries no confirm and no answer; write version 3 for them")
    if confirm is not None and answer is not None:
        raise ValueError("a ChatMessage carries a confirm or an answer, not both")
    who = kw.get("from", kw.get("from_")) or {}
    kind = who.get("kind") or "person"
    if kind not in ("person", "agent"):
        raise ValueError(f"a chat message is from a person or an agent: {kind}")
    m = ChatMessage(v, id, key, {"kind": kind, "name": who.get("name", ""), "peer": who.get("peer", "")}, text or "", list(attachments or []), inReplyTo or "", at)
    if v == 1:
        if format is not None or cites is not None:
            raise ValueError("a version 1 ChatMessage carries no format and no cites; write version 2 for them")
        return m
    m.format = format or PLAIN
    if m.format not in (PLAIN, MARKDOWN):
        raise ValueError(f"format must be text/plain or text/markdown: {m.format}")
    out = []
    for c in cites or []:
        if not c.get("file"):
            raise ValueError("a cite names its file")
        out.append({"file": c["file"], "path": _path(c["path"], "a cite's") if c.get("path") else "", "name": c.get("name", "")})
    if len(out) > MAX_CITES:
        raise ValueError(f"a ChatMessage cites at most 16 files: {len(out)}")
    m.cites = out
    if confirm is not None:
        m.confirm = globals()["confirm"](**confirm)
    if answer is not None:
        m.answer = globals()["answer"](**answer)
    return m


@entry(NAMESPACE + "SharedFile")
@dataclass
class SharedFile:
    """A file on the content swarm in ``shared``; version 2 adds ``path`` and ``replaces``."""
    __agentspaces_omit_none__ = ("path", "replaces")
    schemaVersion: int = 1
    id: str = ""
    name: str = ""
    mediaType: str = "application/octet-stream"
    bytes: int = 0
    root: str = ""
    sha256: str = ""
    by: str = ""
    sharedWith: list = field(default_factory=list)
    at: str = ""
    path: str | None = None
    replaces: str | None = None


def shared_file(id, name, at, schemaVersion=1, mediaType="", bytes=0, root="", sha256="", by="", sharedWith=None, path=None, replaces=None) -> SharedFile:
    v = _version(schemaVersion, "SharedFile")
    if not name or not name.strip():
        raise ValueError("a shared file has a name")
    if bytes < 0:
        raise ValueError("a file's size is not negative")
    f = SharedFile(v, id, name, mediaType.strip() or "application/octet-stream" if mediaType else "application/octet-stream", bytes, root, sha256, by, list(sharedWith or []), at)
    if v == 1:
        if path is not None or replaces is not None:
            raise ValueError("a version 1 SharedFile carries no path and no replaces; write version 2 for them")
        return f
    f.path = _path(path, "a shared file's") if path else ""
    f.replaces = replaces or ""
    return f


@entry(NAMESPACE + "WorkingOn")
@dataclass
class WorkingOn:
    """What an agent holds while it works, in ``views``: one per agent and key, leased 60 s and renewed every 20 s."""
    schemaVersion: int = 1
    id: str = ""
    agent: str = ""
    key: str = ""
    files: list = field(default_factory=list)
    task: str = ""
    state: str = "working"
    since: str = ""


def working_on_id(agent: str, key: str) -> str:
    return f"working-{agent}-{key}"


def working_on(agent, since, key="", files=None, task="", state="working", id=None, schemaVersion=1) -> WorkingOn:
    """What an agent holds; ``task`` is at most 120 characters counted as UTF-16 code units, as Java and
    TypeScript count them, so a character past U+FFFF counts two."""
    units = utf16_units(task)
    if units > MAX_TASK:
        raise ValueError(f"a task line is at most 120 characters: {units}")
    return WorkingOn(schemaVersion, id or working_on_id(agent, key), agent, key, [_path(p, "a held file's") for p in files or []], task, _state(state), since)


@entry(NAMESPACE + "ChatProgress")
@dataclass
class ChatProgress:
    """An agent's progress on one line of a chat, in ``views``: one per line, leased 30 s and renewed every 10 s while
    working, 5 minutes once it ended short of completed. Version 2 adds ``message`` (the sentence a person reads) and
    ``code`` (a short machine word), and the states rejected and auth-required."""
    __agentspaces_omit_none__ = ("message", "code")
    schemaVersion: int = 1
    id: str = ""
    key: str = ""
    inReplyTo: str = ""
    agent: str = ""
    state: str = "submitted"
    steps: list = field(default_factory=list)
    at: str = ""
    message: str | None = None
    code: str | None = None


def chat_progress_id(in_reply_to: str) -> str:
    return f"progress-{in_reply_to}"


def chat_progress(key, inReplyTo, agent, at, state="submitted", steps=None, id=None, schemaVersion=1, message=None, code=None) -> ChatProgress:
    """A line's progress, checked as the Java record checks it: version 1 takes the six states and no message or
    code; version 2 takes the eight, a message of at most 512 UTF-16 code units with no control character, and a
    code that is empty or ``[a-z][a-z0-9-]{0,63}``, each empty when absent."""
    if schemaVersion not in (1, 2):
        raise ValueError(f"a ChatProgress has schemaVersion 1 or 2: {schemaVersion}")
    if schemaVersion == 1:
        if state not in TASK_STATES_V1:
            raise ValueError(f"a version 1 ChatProgress takes the six A2A task states {', '.join(TASK_STATES_V1)}; write version 2 for {state}")
        if message is not None or code is not None:
            raise ValueError("a version 1 ChatProgress carries no message and no code; write version 2 for them")
    else:
        _state(state, TASK_STATES)
        message = message or ""
        if utf16_units(message) > MAX_PROGRESS_MESSAGE or any(ord(c) < 0x20 or 0x7F <= ord(c) <= 0x9F for c in message):
            raise ValueError("a progress message is at most 512 characters with no control character")
        code = code or ""
        if code and not _PROGRESS_CODE.fullmatch(code):
            raise ValueError(f"a progress code is empty or [a-z][a-z0-9-]{{0,63}}: {code}")
    out = []
    for s in steps or []:
        if s.get("kind") not in STEP_KINDS:
            raise ValueError(f"a step's kind is read, tool or write: {s.get('kind')}")
        if not s.get("at"):
            raise ValueError("a step has its time")
        out.append({"label": s.get("label", ""), "kind": s["kind"], "ref": s.get("ref", ""), "at": s["at"]})
    if len(out) > MAX_STEPS:
        raise ValueError(f"a progress entry keeps at most 20 steps: {len(out)}")
    return ChatProgress(schemaVersion, id or chat_progress_id(inReplyTo), key, inReplyTo, agent, state, out, at, message, code)


# ---- the component builders, each the shape Surfaces writes in Java, held to A2UI 1.0 as Java holds them

#: A2UI 1.0's component envelope keys (spec 2.9): the only ``@``-prefixed keys at a component's top level. ``id`` and
#: ``component`` stay bare. The open catalogs declare the first three on every component, so a builder takes them as options.
ENVELOPE_KEYS = ("@catalogId", "@accessibility", "@metadata", "@checks")
_OPTION_ENVELOPE_KEYS = ("@catalogId", "@accessibility", "@metadata")


def _id_char(c, first):
    return c == "_" or c.isalpha() or (not first and unicodedata.category(c) == "Nd")


def component_id(id):
    """Refuses a component id A2UI 1.0 refuses, naming a form it takes: an id is a Unicode identifier (UAX #31), so
    ``barMenu`` and ``bar_menu`` pass and ``bar-menu`` does not. Returns the id. Java's pen checks the same rule as it writes."""
    s = "" if id is None else str(id)
    if not s or not _id_char(s[0], True) or not all(_id_char(c, False) for c in s[1:]):
        words, word = [], ""
        for c in s:
            if _id_char(c, False):
                word += c
            elif word:
                words.append(word)
                word = ""
        if word:
            words.append(word)
        hint = words[0] + "".join(w[0].upper() + w[1:] for w in words[1:]) if words else "root"
        raise ValueError(f"component id '{s}' is not an A2UI 1.0 identifier (UAX #31): use letters, digits and _ only, such as {hint}")
    return s


def _reserved(key):
    """A key in 1.0's reserved single-``@`` namespace, ``^@([^@]|$)``; a doubled ``@@`` is a literal."""
    return key.startswith("@") and not key.startswith("@@")


def _binding(where, value, keys_are_names=False):
    """Walks a value to its leaves as Java's ``Surfaces.binding`` does: v0.9.1's ``{"path": ...}`` binding and
    ``{"call": ...}`` function call are refused, naming where they sit, as is a key in 1.0's reserved ``@`` namespace
    other than ``@path`` and ``@call`` (a literal one is written doubled, ``@@type``). An action's ``context`` is a record
    whose keys are names, so an entry called ``path`` there passes, and its values are walked like any other."""
    if isinstance(value, (list, tuple)):
        for i, v in enumerate(value):
            _binding(f"{where}[{i}]", v)
        return
    if not isinstance(value, dict):
        return
    if not keys_are_names and value.get("@call") == "sequence":
        _sequence_call(where, value)
        return
    if not keys_are_names and "path" in value and "@path" not in value:
        raise ValueError(f'{where} binds with A2UI 1.0\'s {{"@path": ...}}, not v0.9.1\'s {{"path": ...}}')
    if not keys_are_names and "call" in value and "@call" not in value:
        raise ValueError(f'{where} calls a function with A2UI 1.0\'s {{"@call": ...}}, not v0.9.1\'s {{"call": ...}}')
    for k, v in value.items():
        k = str(k)
        if _reserved(k) and k not in ("@path", "@call"):
            raise ValueError(f"{where}.{k} is a reserved A2UI 1.0 key; a literal key that starts with @ is written @{k}")
        _binding(f"{where}.{k}", v, k == "context" and not keys_are_names and "name" in value)


def _checked(m):
    """Holds one built component to A2UI 1.0, as Java's ``Surfaces.bindings`` does: its id is an identifier, its kept
    keys carry their ``@`` (a bare ``catalogId``, ``accessibility``, ``metadata`` or ``checks`` is refused, naming the
    ``@`` key), no other top-level key starts with a single ``@``, and every property is walked. Returns the component."""
    name = str(m["component"])
    component_id(m["id"])
    for k, v in m.items():
        if "@" + k in ENVELOPE_KEYS:
            raise ValueError(f"{name}.{k} is A2UI 1.0's @{k} envelope key, not {k}")
        if _reserved(k) and k not in ENVELOPE_KEYS:
            raise ValueError(f"{name}.{k} is a reserved A2UI 1.0 key; a component's top level takes only {', '.join(ENVELOPE_KEYS)}")
        if k not in ("id", "component"):
            _binding(f"{name}.{k}", v)
    return m


def _comp(id, component):
    return {"id": id, "component": component}


def _put(m, key, value):
    if value and str(value).strip():
        m[key] = value


def _check(component, options, known, maxima=None):
    """Refuses an option a component does not take, or a word outside its list, as the Java builders check the catalog.
    The envelope keys the open catalogs declare on every component are taken, and a bare one is refused naming its ``@`` key."""
    for k, v in options.items():
        if k in _OPTION_ENVELOPE_KEYS:
            continue
        if k not in known and "@" + k in ENVELOPE_KEYS:
            raise ValueError(f"{component}.{k} is A2UI 1.0's @{k} envelope key, not {k}")
        if k not in known:
            raise ValueError(f"{component} has no property {k}; it takes {', '.join(known)}")
        words = known[k]
        if words:
            for w in v if isinstance(v, list) else [v]:
                if str(w) not in words:
                    raise ValueError(f"{component}.{k} takes {', '.join(words)}, not {w}")
        if isinstance(v, (int, float)) and not isinstance(v, bool) and maxima and k in maxima and v > maxima[k]:
            raise ValueError(f"{component}.{k} is at most {maxima[k]}{' (16 MiB)' if maxima[k] == 16777216 else ''}: {v}")


def title_bar(id, title, subtitle="", icon="", status=None, actions=None, menu=""):
    """The page's one bar: a title (a literal or ``{"@path": ...}``), a subtitle, an icon, a status, buttons, a menu by id."""
    m = _comp(id, "TitleBar")
    m["title"] = title
    _put(m, "subtitle", subtitle)
    _put(m, "icon", icon)
    if status:
        m["status"] = status
    if actions:
        m["actions"] = list(actions)
    _put(m, "menu", menu)
    return _checked(m)


def title_status(source, working="", idle=""):
    """A title bar's status: the path of the WorkingOn rows, and the words for working and for idle."""
    labels = {}
    _put(labels, "working", working)
    _put(labels, "idle", idle)
    return {"from": source, "labels": labels} if labels else {"from": source}


def title_action(id, label, icon, action_name):
    """A button in a header: its id, its words, an icon name (blank for none), and the action it dispatches."""
    m = {"id": id, "label": label}
    _put(m, "icon", icon)
    m["action"] = {"name": action_name}
    return m


def menu(id, trigger, items):
    """A menu behind a trigger, over items or the data model path that holds them."""
    m = _comp(id, "Menu")
    m["trigger"] = trigger
    m["items"] = list(items) if isinstance(items, list) else items
    return _checked(m)


def trigger(kind, label=""):
    """What opens a menu: ``button``, ``overflow``, or ``context``, and its words."""
    m = {"kind": kind}
    _put(m, "label", label)
    return m


def menu_item(id, label, action_name, more=None):
    """A menu item, with ``shortcut``, ``group``, ``disabled``, ``checked`` or an action ``context`` in ``more``."""
    m = {"id": id, "label": label}
    action = {"name": action_name}
    for k, v in (more or {}).items():
        if k == "context":
            action["context"] = v
        elif v is not None and not (isinstance(v, str) and not v.strip()):
            m[k] = v
    m["action"] = action
    _binding("Menu.items[]", m)
    return m


def submenu(id, label, items):
    """A submenu: an item whose items open beside it, one level deep."""
    for i in items:
        if "items" in i:
            raise ValueError(f"a menu has one level of submenu: {i.get('id')} holds items of its own")
    m = {"id": id, "label": label, "items": list(items)}
    _binding("Menu.items[]", m)
    return m


def split(id, orientation="horizontal", persist="", stack_below=0, panes=()):
    """Two or three panes, side by side or one over another, kept under ``persist``, stacked below ``stack_below`` pixels."""
    if len(panes) < 2 or len(panes) > 3:
        raise ValueError(f"a split has two or three panes: {len(panes)}")
    o = orientation or "horizontal"
    if o not in ("horizontal", "vertical"):
        raise ValueError(f"a split's orientation is horizontal or vertical: {orientation}")
    m = _comp(id, "Split")
    m["orientation"] = o
    _put(m, "persist", persist)
    if stack_below > 0:
        m["stackBelow"] = stack_below
    m["panes"] = list(panes)
    return _checked(m)


def pane(id, child, size, min=0, collapsible=False, label=""):
    """One pane of a split: its id, its child (blank for an empty pane), its share, its minimum, whether it collapses, its name."""
    m = {"id": id}
    _put(m, "child", child)
    m["size"] = size
    if min > 0:
        m["min"] = min
    if collapsible:
        m["collapsible"] = True
    _put(m, "label", label)
    return m


_CHAT = {"reads": None, "progress": None, "files": None, "suggestions": None, "placeholder": None, "attach": None, "format": (PLAIN, MARKDOWN),
         "controls": ("copy", "retry", "stop", "feedback"), "max": None, "preview": None, "writeAction": None}
_TREE = {"reads": None, "working": None, "label": None, "upload": None, "preview": None, "chat": None, "actions": ("ask", "download", "share", "rename", "remove"),
         "badges": ("working", "new", "changed", "agent"), "agents": None, "flat": None, "accept": None, "maxBytes": None}
_PREVIEW = {"files": None, "maxBytes": None, "csvRows": None, "kinds": ("text/plain", "text/markdown", "text/csv", "image/png", "image/jpeg", "application/pdf")}


def chat(id, agent, key, options=None):
    """The one agentic chat of agentspaces-widgets: the agent named over the thread, its key, and its other options."""
    options = options or {}
    _check("Chat", options, _CHAT, {"max": 1000})
    _suggestions(options.get("suggestions"))
    m = _comp(id, "Chat")
    _put(m, "agent", agent)
    m["key"] = key or ""
    m.update(dict(sorted(options.items())))
    return _checked(m)


def _suggestions(value):
    """A Chat's ``suggestions`` is a list of strings, or one binding ``{"@path": "/..."}`` to the rows the agent writes,
    as the catalog's ``oneOf`` says; anything else is refused here, and an old form is named by the binding walk."""
    if value is None:
        return
    _binding("Chat.suggestions", value)
    if isinstance(value, list) and all(isinstance(v, str) for v in value):
        return
    if isinstance(value, dict) and len(value) == 1 and isinstance(value.get("@path"), str) and value["@path"].startswith("/"):
        return
    raise ValueError(f'Chat.suggestions is a list of strings or one binding {{"@path": "/..."}} to the agent\'s rows, not {value!r}')


def file_tree(id, reads="/files", options=None):
    """A tree of files over the SharedFile rows at ``reads``."""
    options = options or {}
    _check("FileTree", options, _TREE)
    m = _comp(id, "FileTree")
    m["reads"] = reads or "/files"
    m.update(dict(sorted(options.items())))
    return _checked(m)


def file_preview(id, file, options=None):
    """One file by its media type: a file id, or ``{"@path": ...}`` where a tree puts the person's choice."""
    options = options or {}
    _check("FilePreview", options, _PREVIEW, {"maxBytes": 16777216, "csvRows": 5000})
    m = _comp(id, "FilePreview")
    m["file"] = file
    m.update(dict(sorted(options.items())))
    return _checked(m)


# ---- actions: an event for the agent, the agent's own function, or a client function the renderer runs

def event(name, context=None):
    """An action that sends an event to the agent: its name, and a context whose keys are names and whose values may bind."""
    if not name or not str(name).strip():
        raise ValueError("an event names itself")
    e = {"name": name}
    if context:
        e["context"] = dict(context)
    a = {"event": e}
    _binding("event", a)
    return a


RENDERER_FUNCTIONS = ("required", "regex", "length", "numeric", "email", "formatString", "formatNumber", "formatCurrency", "formatDate",
                      "pluralize", "openUrl", "and", "or", "not")
"""The functions the basic catalog runs in the renderer itself; an agent function may not take one of these names."""
CLIENT_FUNCTIONS = ("setValue", "toggleFilter", "clearFilters", "openPage", "openOverlay", "closeOverlay", "copy", "export", "sequence")
"""The client functions of agentspaces-viz, in the catalog's order: the renderer runs each on a person's press."""
SEQUENCE_MAX = 16
_WRITABLE = re.compile(r"^/(_page|form)(/[^/]+)+$")
_FILTER_FIELD = re.compile(r"^[A-Za-z_][A-Za-z0-9_.-]{0,127}$")
_WIDTH = re.compile(r"^\d{1,4}(px|rem|%)$")
_CHART = re.compile(r"^[A-Za-z0-9_.:-]{1,128}$")
# each client function's arguments: the names it takes, the ones it needs, and whether its call always carries args
_CLIENT_ARGS = {
    "setValue": (("path", "value"), ("path",), True),
    "toggleFilter": (("field", "value"), ("field", "value"), True),
    "clearFilters": (("fields",), (), False),
    "openPage": (("page", "params"), ("page",), True),
    "openOverlay": (("surface", "as", "title", "width"), ("surface", "as"), True),
    "closeOverlay": ((), (), False),
    "copy": (("value",), ("value",), True),
    "export": (("binding", "format", "name", "chart", "filterBy"), ("binding", "format"), True),
    "sequence": (("calls",), ("calls",), True),
}


def _is_binding(v):
    return isinstance(v, dict) and "@path" in v


def _client_args(fn, args, where):
    """Refuses a client function's arguments as the catalog's schema does; returns them."""
    known, required, _ = _CLIENT_ARGS[fn]
    for k in args:
        if k not in known:
            raise ValueError(f"{where}: {fn} has no argument {k}; it takes {', '.join(known) if known else 'none'}")
    for k in required:
        if args.get(k) is None:
            raise ValueError(f"{where}: {fn} needs the argument {k}")
    if fn == "setValue" and (not isinstance(args.get("path"), str) or not _WRITABLE.match(args["path"])):
        raise ValueError(f"{where}: setValue writes under /_page/ or /form/ only: {args.get('path')}")
    if fn == "toggleFilter" and not _is_binding(args.get("field")) and (not isinstance(args.get("field"), str) or not _FILTER_FIELD.match(args["field"])):
        raise ValueError(f"{where}: a filter's field is a name, or a binding: {args.get('field')}")
    if fn == "clearFilters" and "fields" in args and (not isinstance(args["fields"], list) or len(args["fields"]) > 64
                                                      or any(not isinstance(f, str) for f in args["fields"])):
        raise ValueError(f"{where}: clearFilters takes at most 64 field names")
    if fn == "openPage" and "params" in args and (not isinstance(args["params"], dict) or len(args["params"]) > 32):
        raise ValueError(f"{where}: openPage's params is a record of at most 32 page values")
    if fn == "openOverlay":
        if args.get("as") not in ("drawer", "modal"):
            raise ValueError(f"{where}: an overlay opens as a drawer or a modal: {args.get('as')}")
        if "width" in args and (not isinstance(args["width"], str) or not _WIDTH.match(args["width"])):
            raise ValueError(f"{where}: an overlay's width is a size such as 480px, 30rem or 40%: {args['width']}")
    if fn == "export" and args.get("format") not in ("csv", "png"):
        raise ValueError(f"{where}: export saves csv or png: {args.get('format')}")
    if fn == "export" and "chart" in args and (not isinstance(args["chart"], str) or not _CHART.match(args["chart"])):
        raise ValueError(f"{where}: export's chart is a component id: {args['chart']}")
    if fn == "export" and "filterBy" in args and (not isinstance(args["filterBy"], list) or len(args["filterBy"]) > 16
                                                  or any(not isinstance(f, str) for f in args["filterBy"])):
        raise ValueError(f"{where}: export's filterBy names at most 16 page filters")
    if fn != "sequence":
        # the arguments' keys are names; each value is a literal or a 1.0 binding, never v0.9.1's
        for k, v in args.items():
            _binding(f"{where}.args.{k}", v, k == "params")
    return args


def _sequence_call(where, m):
    """A sequence's call, checked step by step: each step is ``{call, args}`` of a client function, or ``{event}`` for the agent."""
    for k in m:
        if k not in ("@call", "args"):
            raise ValueError(f"{where}.{k} is not part of a sequence's call")
    args = m.get("args")
    if not isinstance(args, dict):
        raise ValueError(f"{where}: a sequence needs its calls")
    _client_args("sequence", args, where)
    calls = args.get("calls")
    if not isinstance(calls, list) or not 1 <= len(calls) <= SEQUENCE_MAX:
        raise ValueError(f"{where}: a sequence runs 1 to {SEQUENCE_MAX} steps: {len(calls) if isinstance(calls, list) else calls}")
    for i, s in enumerate(calls):
        at = f"{where}.args.calls[{i}]"
        if not isinstance(s, dict):
            raise ValueError(f"{at} is {{call, args}} or {{event}}")
        if "event" in s:
            e = s["event"]
            if len(s) != 1:
                raise ValueError(f"{at}: an event step holds the event alone")
            if not isinstance(e, dict) or not isinstance(e.get("name"), str) or not e["name"]:
                raise ValueError(f"{at}: an event step names its event")
            for k in e:
                if k not in ("name", "context"):
                    raise ValueError(f"{at}.event takes name and context, not {k}")
            _binding(f"{at}.event", e)
            continue
        # a step is plain {call, args}: a nested @call would run when the surface draws, before the press
        if "@call" in s:
            raise ValueError(f'{at} is a plain {{call, args}} step, not a nested {{"@call": ...}}')
        for k in s:
            if k not in ("call", "args"):
                raise ValueError(f"{at} takes call and args, not {k}")
        fn = str(s.get("call"))
        if fn not in CLIENT_FUNCTIONS or fn == "sequence":
            raise ValueError(f"{at}: a step calls one of {', '.join(f for f in CLIENT_FUNCTIONS if f != 'sequence')}: {fn}")
        _client_args(fn, s.get("args") or {}, at)


def client_call(fn, args=None):
    """An action that calls a client function of agentspaces-viz (A2UI 1.0's ``functionCall``): the renderer runs it on a
    person's press, and it never reaches the agent. Build a ``sequence`` with :func:`sequence`."""
    args = dict(args or {})
    if fn not in CLIENT_FUNCTIONS:
        raise ValueError(f"{fn} is not a client function; they are {', '.join(CLIENT_FUNCTIONS)}")
    call = {"@call": fn}
    if fn == "sequence":
        call["args"] = args
        _sequence_call("functionCall", call)
        return {"functionCall": call}
    _client_args(fn, args, "functionCall")
    if _CLIENT_ARGS[fn][2] or args:
        call["args"] = args
    return {"functionCall": call}


def call_step(fn, args=None):
    """One step of a sequence: a client function and its arguments."""
    s = {"call": fn}
    if args:
        s["args"] = dict(args)
    return s


def event_step(name, context=None):
    """The step of a sequence that sends an event to the agent, usually the last."""
    return event(name, context)


def sequence(*steps):
    """An action that runs steps in order on one press; a step that fails stops the rest."""
    return client_call("sequence", {"calls": list(steps)})


def function_call(fn, args=None):
    """An action that calls one of the drawing agent's functions (A2UI 1.0's ``functionCall``): the name is an identifier and
    neither a function the renderer runs itself nor a client function; each argument is a literal or a 1.0 binding."""
    name = "" if fn is None else str(fn)
    if not name or len(name) > 64 or not _id_char(name[0], True) or not all(_id_char(c, False) for c in name[1:]):
        raise ValueError(f"an agent function's name is an identifier of at most 64 letters, digits and _: '{name}'")
    if name in RENDERER_FUNCTIONS:
        raise ValueError(f"'{name}' is a function the renderer runs itself (the basic catalog's); name the agent's function otherwise")
    if name in CLIENT_FUNCTIONS:
        raise ValueError(f"'{name}' is a client function the renderer runs itself (agentspaces-viz's); use client_call for it")
    call = {"@call": name}
    if args:
        for k, v in args.items():
            _binding(f"functionCall.args.{k}", v)
        call["args"] = dict(args)
    return {"functionCall": call}


# ---- agentspaces-viz: forms, figures, tables and the page's chrome

VIZ_CATALOG_ID = "agentspaces-viz"
_TONES = ("neutral", "info", "success", "warning", "danger")
FIELD_TYPES = ("text", "textarea", "number", "currency", "email", "url", "select", "multiselect", "radio", "checkbox", "switch", "date", "datetime",
               "time", "slider", "rating", "file", "geopoint")
_FIELD_KEYS = ("label", "help", "required", "placeholder", "options", "min", "max", "step", "pattern", "currency", "accept", "visibleWhen")


def field_spec(name, type="", more=None):
    """One field of a form or a step: its name, its type (text by default), and its label, help, options, bounds or visibleWhen in ``more``."""
    if not name or not str(name).strip():
        raise ValueError("a field names itself")
    f = {"name": name}
    if type:
        if type not in FIELD_TYPES:
            raise ValueError(f"a field's type is one of {', '.join(FIELD_TYPES)}: {type}")
        f["type"] = type
    for k, v in (more or {}).items():
        if k not in _FIELD_KEYS:
            raise ValueError(f"a field has no key {k}; it takes name, type, {', '.join(_FIELD_KEYS)}")
        if v is not None:
            f[k] = v
    if isinstance(f.get("options"), list) and len(f["options"]) > 200:
        raise ValueError(f"a field offers at most 200 options: {len(f['options'])}")
    if "currency" in f and not re.match(r"^[A-Z]{3}$", str(f["currency"])):
        raise ValueError(f"a currency is three capital letters: {f['currency']}")
    return f


_FORM = {"fragment": None, "fields": None, "schemaRef": None, "sections": None, "submitLabel": None, "cancelLabel": None, "cancelAction": None,
         "values": None, "errors": None}


def form(id, submit_action, options=None):
    """Form v2: a form over a schema (``schemaRef``) or named fields, in titled sections of one to three columns, its values
    from ``values`` and the server's field errors at ``errors``; a submit dispatches ``submit_action``."""
    options = options or {}
    _check("Form", options, _FORM)
    if not submit_action or not str(submit_action).strip():
        raise ValueError("a form names the action its submit dispatches")
    sections = options.get("sections")
    if isinstance(sections, list):
        if len(sections) > 20:
            raise ValueError(f"a form has at most 20 sections: {len(sections)}")
        for s in sections:
            if "columns" in s and s["columns"] not in (1, 2, 3):
                raise ValueError(f"a section has 1 to 3 columns: {s['columns']}")
    if isinstance(options.get("fields"), list) and len(options["fields"]) > 100:
        raise ValueError(f"a form has at most 100 fields: {len(options['fields'])}")
    m = _comp(id, "Form")
    m["submitAction"] = submit_action
    m.update(dict(sorted(options.items())))
    return _checked(m)


def form_section(fields, title="", columns=0, help=""):
    """One section of a form: its fields (names or field specs), a title, help, and one to three columns."""
    s = {}
    _put(s, "title", title)
    _put(s, "help", help)
    if columns:
        s["columns"] = columns
    s["fields"] = list(fields)
    return s


MARKS = ("bar", "column", "line", "area", "scatter", "table", "heatmap", "donut", "sparkline")
_EXPORTS = ("csv", "png")
_VISUALIZE = {"color": None, "aggregate": ("sum", "mean", "count", "none"), "sort": None, "title": None, "unit": None, "table": ("toggle", "below"), "row": None,
              "xOrder": None, "rowOrder": None, "facet": None, "pick": None, "map": None, "focus": None, "cellAction": None, "cellLabel": None,
              "cellOpen": None, "selected": None, "stack": None, "markAction": None, "filterBy": None, "export": _EXPORTS}


def _filter_list(component, value):
    if value is None:
        return
    if not isinstance(value, list) or len(value) > 16 or any(not isinstance(f, str) or not _FILTER_FIELD.match(f) for f in value):
        raise ValueError(f"{component}.filterBy names at most 16 filter fields")


def visualize(id, rows, mark, x, y="", options=None):
    """A chart over the rows at ``rows``: a mark, its x column and its y column or columns. ``markAction`` (often
    ``client_call("toggleFilter", ...)``) runs on a mark's press, ``filterBy`` names the page filters it follows (its
    marks dim), and ``export`` offers csv or png."""
    options = options or {}
    if mark not in MARKS:
        raise ValueError(f"Visualize.mark takes {', '.join(MARKS)}, not {mark}")
    _check("Visualize", options, _VISUALIZE)
    _filter_list("Visualize", options.get("filterBy"))
    m = _comp(id, "Visualize")
    m["rows"] = rows
    m["mark"] = mark
    m["x"] = x
    if y:
        m["y"] = list(y) if isinstance(y, (list, tuple)) else y
    m.update(dict(sorted(options.items())))
    return _checked(m)


_TABLE = {"sort": None, "filter": None, "pageSize": None, "rowAction": None, "rowActionLabel": None, "rowActions": None, "select": None, "emptyText": None,
          "rowFilter": None, "activateAction": None, "filterBy": None, "export": _EXPORTS, "bulk": None}


def data_table(id, columns, rows, options=None):
    """A table of the rows at ``rows``. ``activateAction`` runs when a person opens a row, ``filterBy`` leaves out the rows a
    page filter does not admit, ``export`` offers csv, and ``bulk`` adds row checkboxes with actions over the selected keys."""
    options = options or {}
    _check("DataTable", options, _TABLE)
    _filter_list("DataTable", options.get("filterBy"))
    m = _comp(id, "DataTable")
    m["columns"] = list(columns)
    m["rows"] = rows
    m.update(dict(sorted(options.items())))
    return _checked(m)


_STAT = {"value": None, "unit": None, "delta": None, "status": None, "rows": None, "op": ("count", "sum", "mean", "min", "max"), "field": None, "filterBy": None}


def stat(id, label, options=None):
    """A figure with its label: a ``value``, or ``op`` (count, sum, mean, min, max) of ``field`` over the rows at ``rows`` after the page's filters."""
    options = options or {}
    _check("Stat", options, _STAT)
    _filter_list("Stat", options.get("filterBy"))
    if "op" in options and options["op"] != "count" and not options.get("field"):
        raise ValueError(f"Stat.op {options['op']} needs the field it reads")
    if "op" in options and not options.get("rows"):
        raise ValueError("Stat.op reads the rows at Stat.rows")
    m = _comp(id, "Stat")
    m["label"] = label
    m.update(dict(sorted(options.items())))
    return _checked(m)


def drawer(id, title, child, open, options=None):
    """A panel over the surface holding ``child``, open while the value at ``open`` is true; ``side`` and ``width`` in ``options``."""
    options = options or {}
    _check("Drawer", options, {"side": ("right", "left"), "width": None})
    m = _comp(id, "Drawer")
    if not isinstance(title, str) or title.strip():
        m["title"] = title
    m["child"] = component_id(child)
    m["open"] = open
    m.update(dict(sorted(options.items())))
    return _checked(m)


def filter_bar(id, fields, rows="", title=""):
    """The page's filters as chips, one row per field (``{field, label?, options?}``), the options read from ``rows`` when given."""
    if not 1 <= len(fields) <= 12:
        raise ValueError(f"a filter bar has 1 to 12 fields: {len(fields)}")
    for f in fields:
        if not isinstance(f.get("field"), str) or not f["field"]:
            raise ValueError("each filter names its field")
    m = _comp(id, "FilterBar")
    m["fields"] = list(fields)
    _put(m, "rows", rows)
    _put(m, "title", title)
    return _checked(m)


def badge(id, text, tone=""):
    """A short status word and its tone (neutral, info, success, warning, danger; blank for neutral)."""
    if tone and tone not in _TONES:
        raise ValueError(f"Badge.tone takes {', '.join(_TONES)}, not {tone}")
    m = _comp(id, "Badge")
    m["text"] = text
    _put(m, "tone", tone)
    return _checked(m)


def progress_bar(id, label, value, max=0):
    """A value (a number, or a binding) toward ``max`` (0 for 100), with a label."""
    m = _comp(id, "ProgressBar")
    _put(m, "label", label)
    m["value"] = value
    if max > 0:
        m["max"] = max
    return _checked(m)


def breadcrumb(id, items):
    """A trail of ``{label, page?}``, the last the current page."""
    if not 1 <= len(items) <= 8:
        raise ValueError(f"a breadcrumb has 1 to 8 items: {len(items)}")
    m = _comp(id, "Breadcrumb")
    m["items"] = list(items)
    return _checked(m)


def empty_state(id, title, text="", action_label="", action=None):
    """What an empty view says, and the action to take with its label (none when ``action`` is None)."""
    m = _comp(id, "EmptyState")
    m["title"] = title
    _put(m, "text", text)
    if action is not None:
        m["actionLabel"] = action_label if action_label and action_label.strip() else title
        m["action"] = action
    return _checked(m)


def diff_viewer(id, before, after, format="", mode=""):
    """Two texts (or bindings) compared, as text or json, unified or split."""
    if format and format not in ("text", "json"):
        raise ValueError(f"DiffViewer.format takes text, json, not {format}")
    if mode and mode not in ("unified", "split"):
        raise ValueError(f"DiffViewer.mode takes unified, split, not {mode}")
    m = _comp(id, "DiffViewer")
    m["before"] = before
    m["after"] = after
    _put(m, "format", format)
    _put(m, "mode", mode)
    return _checked(m)


# ---- agentspaces-work: the components people work with, each carrying its @catalogId

WORK_CATALOG_ID = "agentspaces-work"
"""The open catalog of the work components; a page mixes them with agentspaces-viz through each one's ``@catalogId``."""
WORK_COMPONENTS = ("Stepper", "Board", "Calendar", "RichEditor")


def _work(id, component):
    return {"id": id, "component": component, "@catalogId": WORK_CATALOG_ID}


_STEPPER = {"title": None, "values": None, "submitLabel": None, "draft": None}
_STEP_KEYS = ("id", "title", "help", "fields", "child", "visibleWhen")


def stepper(id, steps, submit_action, options=None):
    """A guided intake: 1 to 12 steps of fields (or a child component each), shown one at a time; the last dispatches
    ``submit_action`` with ``{values}``. A step may show only when an earlier answer says so (``visibleWhen``)."""
    options = options or {}
    _check("Stepper", options, _STEPPER)
    if not 1 <= len(steps) <= 12:
        raise ValueError(f"a stepper has 1 to 12 steps: {len(steps)}")
    for s in steps:
        if not s.get("id") or not s.get("title"):
            raise ValueError("each step has an id and a title")
        for k in s:
            if k not in _STEP_KEYS:
                raise ValueError(f"a step has no key {k}; it takes {', '.join(_STEP_KEYS)}")
        if isinstance(s.get("fields"), list) and len(s["fields"]) > 40:
            raise ValueError(f"a step has at most 40 fields: {len(s['fields'])}")
    if not submit_action or not str(submit_action).strip():
        raise ValueError("a stepper names the action its last step dispatches")
    m = _work(id, "Stepper")
    m["steps"] = list(steps)
    m["submitAction"] = submit_action
    m.update(dict(sorted(options.items())))
    return _checked(m)


def step(id, title, fields=None, more=None):
    """One step of a stepper: its id, title, and fields (field specs), with ``help``, ``child`` or ``visibleWhen`` in ``more``."""
    s = {"id": id, "title": title}
    if fields:
        s["fields"] = list(fields)
    for k, v in (more or {}).items():
        if v is not None:
            s[k] = v
    return s


_BOARD = {"idField": None, "titleField": None, "subtitleField": None, "badgeFields": None, "assigneeField": None, "revField": None, "moveAction": None,
          "cardAction": None, "filterBy": None, "title": None}


def board(id, rows, lane_field, lanes, options=None):
    """Cards in lanes: the rows at ``rows``, laid out by ``lane_field`` over 1 to 12 lanes (``{value, label?, wip?}``). A move
    by keyboard, menu or drag dispatches ``moveAction``; opening a card dispatches ``cardAction``."""
    options = options or {}
    _check("Board", options, _BOARD)
    _filter_list("Board", options.get("filterBy"))
    if not 1 <= len(lanes) <= 12:
        raise ValueError(f"a board has 1 to 12 lanes: {len(lanes)}")
    for l in lanes:
        if not isinstance(l.get("value"), str) or not l["value"]:
            raise ValueError("each lane names its value")
        if "wip" in l and (not isinstance(l["wip"], int) or isinstance(l["wip"], bool) or l["wip"] < 1):
            raise ValueError(f"a lane's wip limit is a whole number of 1 or more: {l['wip']}")
    if isinstance(options.get("badgeFields"), list) and len(options["badgeFields"]) > 4:
        raise ValueError(f"a board's card shows at most 4 badges: {len(options['badgeFields'])}")
    m = _work(id, "Board")
    m["rows"] = rows
    m["laneField"] = lane_field
    m["lanes"] = list(lanes)
    m.update(dict(sorted(options.items())))
    return _checked(m)


def lane(value, label="", wip=0):
    """One lane of a board: the lane field's value, its label, and its work-in-progress limit (0 for none)."""
    l = {"value": value}
    _put(l, "label", label)
    if wip > 0:
        l["wip"] = wip
    return l


_CALENDAR = {"endField": None, "categoryField": None, "idField": None, "revField": None, "view": ("month", "week", "day", "agenda"), "date": None,
             "eventAction": None, "slotAction": None, "moveAction": None, "filterBy": None, "title": None}


def calendar(id, rows, start_field, title_field, options=None):
    """Dated work: the rows at ``rows`` placed by ``start_field`` (and ``endField``), titled by ``title_field``, in a month,
    week, day or agenda view. ``eventAction``, ``slotAction`` and ``moveAction`` run on opening an event, an empty slot, or moving one."""
    options = options or {}
    _check("Calendar", options, _CALENDAR)
    _filter_list("Calendar", options.get("filterBy"))
    m = _work(id, "Calendar")
    m["rows"] = rows
    m["startField"] = start_field
    m["titleField"] = title_field
    m.update(dict(sorted(options.items())))
    return _checked(m)


def rich_editor(id, value, label, options=None):
    """Notes as sanitized CommonMark, never HTML: the value's binding, its label, and ``placeholder``, ``maxLength`` or ``rows``."""
    options = options or {}
    _check("RichEditor", options, {"placeholder": None, "maxLength": None, "rows": None}, {"maxLength": 100000, "rows": 40})
    if not label or not str(label).strip():
        raise ValueError("a rich editor has a label")
    m = _work(id, "RichEditor")
    m["value"] = value
    m["label"] = label
    m.update(dict(sorted(options.items())))
    return _checked(m)
