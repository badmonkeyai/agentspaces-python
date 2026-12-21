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
"""The source gate of a desk of people (SPEC §6.1a conventions, v0.1.38), the twin of
agentspaces-connect-core's ``hitl.Hitl``, ``HitlClient.resolve``/``decided`` and ``ApprovalGate``:
an operation whose own card says ``hitl.<operation> = <desk>`` runs only with a person's approval,
whatever agent calls it. The caller passes ``approval=<invocationId>`` (the id of its ask at the
desk); the gate reads the desk's decision by that id from the desk's issuer and admits the call only
when it approves, its arguments' hash is this call's, it is still valid, and it was not used before.
A value of ``chat`` or ``alert`` names a step another part of the connector checks, not a desk, and
passes here.

    gate = ApprovalGate(lambda: asset_cards(peer), space_of=lambda desk: Space(peer, hitl.space_of(desk)))
    runtime = ConnectorRuntime(peer, provider, "py-claims", approval_gate=gate)
"""

from __future__ import annotations

import datetime
import hashlib
from dataclasses import dataclass, field
from typing import Callable

from ..space import Template, eq
from .connect import AssetInvocation, AssetInvocationResult, peer_of

SHAPE_PREFIX = "hitl:"
PARAM = "approval"          # ApprovalGate.PARAM
KEY = "hitl."               # ApprovalGate.KEY, the access key prefix of an operation's required approval
SPACE = "space"
DEFAULT_SPACE = "data"
ARGUMENTS = "arguments"
VERDICT = "verdict"
BY = "by"
REASON = "reason"
ARGS_HASH = "argsHash"
DECIDED_AT = "decidedAt"
VALID_UNTIL = "validUntil"
TICKET = "ticket"
APPROVED = "approved"
AMENDED = "amended"
DEFAULT_VALIDITY_MS = 3_600_000   # Hitl.DEFAULT_VALIDITY, one hour
USED_GRACE_MS = 300_000           # an approval is remembered five minutes past its validity


def is_desk(card: dict | None) -> bool:
    return bool(card) and str(card.get("shape") or "").startswith(SHAPE_PREFIX)


def space_of(desk: dict) -> str:
    """The space a desk takes its asks in: its ``access.space``, the group's ``data`` space when absent."""
    s = str((desk.get("access") or {}).get(SPACE) or "").strip()
    return s or DEFAULT_SPACE


def _utf16(text: str) -> bytes:
    return text.encode("utf-16-be", "surrogatepass")


def _quoted(s: str) -> str:
    out = ['"']
    for c in s or "":
        if c == '"':
            out.append('\\"')
        elif c == "\\":
            out.append("\\\\")
        elif c == "\n":
            out.append("\\n")
        elif c == "\r":
            out.append("\\r")
        elif c == "\t":
            out.append("\\t")
        elif ord(c) < 0x20:
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    out.append('"')
    return "".join(out)


def arguments_of(params: dict) -> str:
    """The arguments of a call as text (``Hitl.argumentsOf``): the ``arguments`` parameter when the call
    carries its arguments whole, else every other parameter as canonical JSON (keys sorted), without
    ``approval``."""
    if ARGUMENTS in params:
        return params[ARGUMENTS]
    rest = sorted(((k, v) for k, v in params.items() if k != PARAM), key=lambda kv: _utf16(kv[0]))
    return "{" + ",".join(f"{_quoted(k)}:{_quoted(v)}" for k, v in rest) + "}"


def args_hash(action: str, arguments: str) -> str:
    """The hash that binds a decision to one call: the hex SHA-256 of ``<action>#<arguments>``, where the action
    is ``<asset>#<operation>`` (``Hitl.argsHash``)."""
    return hashlib.sha256(f"{action}#{arguments}".encode("utf-8")).hexdigest()


def call_hash(invocation: AssetInvocation) -> str:
    """The hash of one call, as an approving decision must name it."""
    return args_hash(f"{invocation.asset}#{invocation.operation}", arguments_of(invocation.params))


def _instant_ms(text) -> int | None:
    if not text or not str(text).strip():
        return None
    try:
        value = datetime.datetime.fromisoformat(str(text).strip().replace("Z", "+00:00"))
    except ValueError:
        return None
    if value.tzinfo is None:
        return None
    return int(value.timestamp() * 1000)


@dataclass
class Decision:
    """A desk's decision on an ask (``Hitl.Decision``), read from the desk's ``AssetInvocationResult``."""
    invocation_id: str
    verdict: str
    by: list = field(default_factory=list)
    reason: str = ""
    args_hash: str = ""
    decided_at_ms: int | None = None
    valid_until_ms: int | None = None
    error: str | None = None
    ticketed: bool = False

    @staticmethod
    def of(result: AssetInvocationResult) -> "Decision":
        m = result.result or {}
        if not result.ok:
            return Decision(result.invocationId, "refused", [], m.get("detail", ""), "", None, None,
                            result.error or "refused")
        by = m.get(BY, "")
        decided = _instant_ms(m.get(DECIDED_AT))
        until = _instant_ms(m.get(VALID_UNTIL))
        if until is None and decided is not None:
            until = decided + DEFAULT_VALIDITY_MS
        return Decision(result.invocationId, m.get(VERDICT, ""), [b.strip() for b in by.split(",")] if by.strip() else [],
                        m.get(REASON, ""), m.get(ARGS_HASH, ""), decided, until, None,
                        str(m.get(TICKET, "")).lower() == "true")

    @property
    def approves(self) -> bool:
        return self.verdict in (APPROVED, AMENDED)


def required(card: dict, operation: str) -> str | None:
    """The desk an operation's card requires (``ApprovalGate.required``), or None when it requires none or names a
    step this gate does not check (``chat``, ``alert``)."""
    ref = str((card.get("access") or {}).get(KEY + operation) or "").strip()
    return ref if ref.startswith("#") or ref.startswith("aspace://") else None


@dataclass
class Trust:
    """The issuers a connector trusts for ``#name`` desks (``HitlClient.Trust``): pinned issuers, and optionally
    a predicate that proves an issuer is a deployment of the desk. Open core (the default) trusts none by name."""
    pinned: set = field(default_factory=set)
    proves_deployment: Callable[[str], bool] | None = None
    same_deployment: Callable[[str, str], bool] | None = None

    def trusts(self, issuer: str) -> bool:
        return peer_of(issuer) in self.pinned or (self.proves_deployment is not None and self.proves_deployment(issuer))

    @property
    def names(self) -> bool:
        return bool(self.pinned) or self.proves_deployment is not None


def resolve(reference: str, cards, policy: str = "OPEN", trust: Trust | None = None) -> tuple[dict | None, str | None]:
    """The desk a reference names (``HitlClient.resolve``): a full card id, or ``#name`` from a trusted issuer,
    or from the only issuer in a group that is not open. Returns ``(desk, None)`` or ``(None, why)``."""
    if not reference or not reference.strip():
        return None, "no desk named"
    ref = reference.strip()
    desks = [c for c in cards if is_desk(c)]
    if ref.startswith("aspace://"):
        found = next((c for c in desks if c.get("id") == ref), None)
        return (found, None) if found is not None else (None, f"no live desk card {ref}")
    if not ref.startswith("#") or len(ref) < 2:
        return None, f"a desk is named #name or by its full card id, not {ref}"
    name = ref[1:]
    named = [c for c in desks if c.get("asset") == name]
    if not named:
        return None, f"no live desk named {ref}"
    t = trust or Trust()
    if t.names:
        trusted = [c for c in named if t.trusts(c["issuer"])]
        if not trusted:
            return None, f"no trusted issuer offers {ref}; pin the desk's card id"
        first = trusted[0]
        one = all(peer_of(c["issuer"]) == peer_of(first["issuer"])
                  or (t.same_deployment is not None and t.same_deployment(first["issuer"], c["issuer"])) for c in trusted)
        return (first, None) if one else (None, f"two trusted issuers offer {ref} and are not one desk; pin the card id")
    issuers = {peer_of(c["issuer"]) for c in named}
    if len(issuers) != 1:
        return None, f"{len(issuers)} issuers offer {ref}; pin the desk's card id"
    if policy is None or str(policy).upper() == "OPEN":
        return None, f"the group is open, so anyone could offer {ref}; pin the desk's card id"
    return named[0], None


def decided(space, desk_issuer: str, invocation_id: str) -> Decision | None:
    """The desk's decision on an ask, as the desk's issuer wrote it (``HitlClient.decided``), or None."""
    for e in space.entries(Template(AssetInvocationResult, where={"invocationId": eq(invocation_id)}), 16):
        if peer_of(e.issuer) == peer_of(desk_issuer):
            return Decision.of(e.value)
    return None


class ApprovalGate:
    """The source gate (``ApprovalGate``): ``refusal(card, invocation)`` says why a call may not run, or None
    when it may; a call that passes uses its approval up, so one approval runs one call. Decisions are read
    from each desk's space (``space_of(desk)``); a ticketed decision is used up in this process, as Java's
    gate without ticket spaces does."""

    def __init__(self, cards: Callable[[], list], space_of: Callable[[dict], object],
                 policy: Callable[[], str] = lambda: "OPEN", trust: Trust | None = None,
                 clock: Callable[[], int] | None = None):
        import threading
        import time
        self.cards, self.space_of, self.policy, self.trust = cards, space_of, policy, trust or Trust()
        self.clock = clock or (lambda: int(time.time() * 1000))
        self._used: dict[str, int] = {}
        self._lock = threading.Lock()

    def refusal(self, card: dict, call: AssetInvocation) -> str | None:
        with self._lock:
            desk_ref = required(card, call.operation)
            if desk_ref is None:
                return None
            approval = str(call.params.get(PARAM) or "")
            if not approval.strip():
                return (f"approval-required: {call.asset}#{call.operation} runs only with an approval of {desk_ref}; "
                        "ask the desk and pass approval=<its invocation id>")
            now = self.clock()
            self._used = {k: t for k, t in self._used.items() if t >= now}
            if approval in self._used:
                return f"approval-used: the approval {approval} ran a call already; one approval runs one call"
            desk, why = resolve(desk_ref, self.cards(), self.policy(), self.trust)
            if desk is None:
                return f"approval-desk: {why}"
            d = decided(self.space_of(desk), desk["issuer"], approval)
            if d is None:
                return f"approval-pending: {desk_ref} has not decided {approval}"
            if not d.approves:
                return f"approval-refused: {desk_ref} decided {d.verdict}" + (f" ({d.reason})" if d.reason else "")
            if d.args_hash != call_hash(call):
                return "approval-mismatch: the approval was for other arguments"
            if d.valid_until_ms is not None and now >= d.valid_until_ms:
                until = datetime.datetime.fromtimestamp(d.valid_until_ms / 1000, datetime.timezone.utc)
                return f"approval-expired: the approval was valid until {until.isoformat().replace('+00:00', 'Z')}"
            self._used[approval] = (d.valid_until_ms if d.valid_until_ms is not None
                                    else now + DEFAULT_VALIDITY_MS) + USED_GRACE_MS
            return None


__all__ = ["ApprovalGate", "Decision", "Trust", "PARAM", "KEY", "args_hash", "arguments_of", "call_hash", "decided",
           "is_desk", "required", "resolve", "space_of"]
