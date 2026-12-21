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

"""The warrants of a warranted group (SPEC §7.5a, v0.1.39 draft; srad/authorization.md phase 2, AZ-G-07,
AZ-J-08): the four built-in roles, the three postures, the permission grammar and its CBOR form, the
reserved records ``RoleBook#v1`` and ``RoleGrant#v1`` read strictly and signed under ``aspace-warrants-v1``,
the signer rules by standing, the ``aspace:roles`` hint, and the replica's index and judge.

The image of Java's ``ai.badmonkey.agentspaces.api.warrants`` (Role, Posture, Permission, RoleBook, RoleGrant,
WarrantRules) and ``ai.badmonkey.agentspaces.space.warrants`` (WarrantsIndex, WarrantsAdmission,
WarrantsAuthorizer, Refusals, GroupWarrants): golden.json's ``warrants_*`` vectors pin the bytes, and the
index follows the reference's rules, D25 (delegation signer keys in the book), the delegation expiry, D27
(a space is closed until the role book arrives) and D28 (the ``warrants`` space keeps its own rule before
the book) included.

Four behaviours the owner accepted as built (srad/authorization.md D31, §10.8 items 1, 2, 4 and 5), the
same in Java and every client:

1. Only a forgery strikes. A book or grant in ``warrants`` that does not verify, names another group, or
   was written by a peer other than its signer can never count: it is dropped and counted ``forged`` (Java
   also strikes the writer; this client keeps no strikes). A record that verifies but whose signer has no
   standing yet, or that breaks a signer rule, is dropped and counted without a strike, because the grant
   giving the signer standing may still be on its way.
2. A signer writes its own records. A ``warrants`` entry counts only when the record's ``issuer`` is the
   writing agent's peer; any other writer's copy is a forgery. Grants that travel by other hands ride the
   ``aspace:roles`` hint.
3. Refusals are acknowledged until the warrants move. An entry refused on evidence that may be late is
   acknowledged in the digest, so partners stop re-offering it every round, and judged again when the
   index moves. A newer book is never fetched by entry id; it arrives by anti-entropy like any entry.
4. A delegation is proved through ``aspace:join``. A ``delegation:<hash>`` subject is proved by the delegated
   credential the peer presents to join (or a configured credential hint), never inside ``aspace:roles``,
   which stays the vector-pinned array of grants; the expiry and the book's trusted keys (D25) apply at
   each judgement.

A take heard before its entry waits (D50). A claim or completion on an entry this replica does not hold is not
judged yet, since only the record names the entry's writer: it is kept (at most 8,192 entries, four claims
each), acknowledged like other late evidence, and judged by the entry's real writer once the record arrives.

A group that does not opt in is untouched: nothing here runs, and its frames and advertisements are the
bytes they were before."""

from __future__ import annotations

import base64
import datetime
import hashlib
import logging
import re
import threading
import unicodedata
from dataclasses import dataclass
from typing import Callable

from . import cbor, social, wire
from .identity import Identity, derive_id

LOG = logging.getLogger(__name__)

# ------------------------------------------------------------------ names and bounds (WarrantRules)

#: The reserved space a warranted group keeps its role books and grants in.
SPACE = "warrants"
#: The self-advertisement hint a peer carries its own grants under.
ROLES_HINT = "aspace:roles"
#: The capability hint every member of a warranted group advertises, and its value.
AUTHZ_HINT = "wire.authz"
AUTHZ_HINT_VALUE = "1"
#: The label every book and grant signature is made under.
SIGNING_LABEL = b"aspace-warrants-v1"
#: The reserved type names (SPEC §7.1).
BOOK_TYPE = "ai.badmonkey.agentspaces.api.warrants.RoleBook#v1"
GRANT_TYPE = "ai.badmonkey.agentspaces.api.warrants.RoleGrant#v1"
#: The space credential, the third reserved kind a permission without a kind never covers.
CREDENTIAL_TYPE = "ai.badmonkey.agentspaces.space.replicated.SpaceCredential#v1"
#: The clock skew a grant's notBefore is judged with (the fabric's MAX_DRIFT).
MAX_DRIFT_MILLIS = 10 * 60 * 1000
DEFAULT_GRANT_LIFETIME_MILLIS = 7 * 24 * 3600 * 1000
MAX_GRANT_LIFETIME_MILLIS = 30 * 24 * 3600 * 1000
#: The write lease of a role book entry.
BOOK_LEASE_MILLIS = 365 * 24 * 3600 * 1000
MAX_CHAIN = 4
MAX_HINT_GRANTS = 4
MAX_HINT_BYTES = 2048
PEER_PREFIX = "peer:"
AGENT_PREFIX = "agent:"
DELEGATION_PREFIX = "delegation:"
#: A person subject (srad/person-subject.md; SPEC §7.5a draft, 2026-12-20): ``person:`` and the SHA-256, in
#: lower-case hex, of the UTF-8 text ``issuer|sub``. Looked up only: a person never acts on the fabric.
PERSON_PREFIX = "person:"
#: The local name a peer-wide question is judged under: its peer and delegation subjects, never an agent's.
PEER_ASKS = "*"

READ, WRITE, TAKE, OP = "read", "write", "take", "op"
OWN, ANY = "own", "any"
STAMP = "stamp"
EVERY_SPACE = "*"
MAX_SPACE, MAX_KIND, MAX_TAG, MAX_STAMP, MAX_SCOPE, MAX_TEXT = 128, 256, 64, 16, 256, 1024

#: The operations an ``op`` permission may name: Java's Authorizer.Operation and SPACE_READ.
OPERATIONS = frozenset({
    "RAFT_VOTER", "RAFT_CLIENT", "DIRECTIVE_ISSUER", "CONNECTOR_SERVE", "KEY_HOLDER", "SPACE_WRITE",
    "SPACE_TAKE", "VOTE", "MODEL_SERVE", "KEY_ROTATE", "CONNECTOR_INVOKE", "CONTENT_FETCH", "SPACE_READ"})

#: The four built-in roles (Role), in declaration order.
OFFICER, STEWARD, MEMBER, OBSERVER = "officer", "steward", "member", "observer"
BUILT_IN = (OFFICER, STEWARD, MEMBER, OBSERVER)
#: The postures (Posture).
OPEN, GUARDED, CLOSED = "open", "guarded", "closed"
POSTURES = (OPEN, GUARDED, CLOSED)
#: The standings a judge gives a signer (WarrantRules.Standing).
FOUNDER, NONE = "founder", "none"


class Serving:
    """How a replica serves a space's stream to one member (Java's ``ReconcilableState.Serving``; SPEC §7.5a *Read
    secrecy*, D29). Every stream of a legacy group, and every space that is not ``closed``, is ``FULL`` toward
    everyone, so nothing changes for them."""

    #: Both replicas read the stream: every path serves it, as before D29.
    FULL = "FULL"
    #: This replica reads and the member only writes its own entries (a drop box, D29b): this replica opens its
    #: rounds with the member carrying the acknowledgements of the member's own entries, and serves it nothing else.
    COLLECT = "COLLECT"
    #: This replica only writes and the member reads (the drop box's writer side): this replica pushes its own new
    #: entries to the member and answers its pulls with them, and offers the stream in nothing it opens.
    DELIVER = "DELIVER"
    #: Left out both ways: no rumor, digest, delta, fetch or payload.
    NONE = "NONE"

    @staticmethod
    def pushes(serving: str) -> bool:
        """Whether this replica pushes the stream's items (rumors) to the member."""
        return serving in (Serving.FULL, Serving.DELIVER)

    @staticmethod
    def answers(serving: str) -> bool:
        """Whether this replica answers the member's pulls of the stream (deltas for a digest, payloads)."""
        return serving in (Serving.FULL, Serving.DELIVER)


#: The kinds a peer counts what it withheld under (Java's ``GossipBus.WITHHELD_KINDS``): what a member asked of a
#: stream that was not served to it.
WITHHELD_KINDS = ("digest", "want", "pull", "fetch", "audit", "displaced", "graft", "probe", "relay", "payload")

MAX_OFFICERS, MAX_ROLES, MAX_PERMISSIONS, MAX_SPACES = 4, 32, 64, 128
MAX_ATTESTED, MAX_SAY, MAX_DELEGATION_KEYS, MAX_BOOK_BYTES = 16, 200, 8, 32 * 1024
MAX_GRANT_ROLES = 8

_LONG_MIN, _LONG_MAX = -(1 << 63), (1 << 63) - 1
_INT_MIN, _INT_MAX = -(1 << 31), (1 << 31) - 1
_CUSTOM_ROLE = re.compile(r"[a-z][a-z0-9._-]{0,63}")
_PEER_ID = re.compile(r"z[1-9A-HJ-NP-Za-km-z]{20,64}")
# Java's \s without UNICODE_CHARACTER_CLASS: [ \t\n\x0B\f\r]
_LOCAL_NAME = re.compile(r"[^ \t\n\x0b\f\r/:]{1,128}")
_SHA256_HEX = re.compile(r"[0-9a-f]{64}")
_KEY_HEX = _SHA256_HEX


class WarrantsError(ValueError):
    """A record, permission or hint that breaks a rule of SPEC §7.5a: undecodable, it counts as absent."""


class PermissionSyntaxError(WarrantsError):
    """A permission text the grammar refuses: ``position`` is the 0-based character (UTF-16 unit) of the
    first token it could not take, ``expected`` what it expected there (Java's PermissionSyntaxException)."""

    def __init__(self, text: str, position: int, expected: str):
        super().__init__(f"permission '{text}' at {position}: expected {expected}")
        self.text = text
        self.position = position
        self.expected = expected


class SpaceAdmissionError(ValueError):
    """A local write, take, completion or renewal the warrants refuse, naming the missing permission and
    the roles that hold it (AZ-E-01; Java's SpaceAdmissionException)."""


def _require(condition: bool, message: str) -> None:
    if not condition:
        raise WarrantsError(message)


def _java_whitespace(c: str) -> bool:
    """Java's Character.isWhitespace for one UTF-16 unit or BMP character."""
    if c in "\t\n\x0b\x0c\r\x1c\x1d\x1e\x1f":
        return True
    if c in "   ":
        return False
    return unicodedata.category(c) in ("Zs", "Zl", "Zp")


def _u16(text: str) -> int:
    return cbor.utf16_units(text)


def _key_order(key: str) -> tuple:
    encoded = key.encode("utf-8")
    return (len(encoded), encoded)


def is_built_in(name: str) -> bool:
    return name in BUILT_IN


def valid_role_name(name) -> bool:
    return isinstance(name, str) and _CUSTOM_ROLE.fullmatch(name) is not None


def valid_space(space) -> bool:
    """A space name: 1 to 128 characters with no white space, '/', ',' or '*'."""
    return (isinstance(space, str) and space != "" and _u16(space) <= MAX_SPACE
            and not any(_java_whitespace(c) or c in "/,*" for c in space))


def _valid_kind(kind) -> bool:
    """A kind: 1 to 256 characters with no white space or ','. It may hold '/' to name a namespaced schema
    name (D36, 2026-12-10); in the text form the first '/' still separates the space."""
    return (isinstance(kind, str) and kind != "" and _u16(kind) <= MAX_KIND
            and not any(_java_whitespace(c) or c == "," for c in kind))


def valid_tag(tag) -> bool:
    return (isinstance(tag, str) and tag != "" and _u16(tag) <= MAX_TAG
            and not any(_java_whitespace(c) or c == "," for c in tag))


def _valid_scope(scope) -> bool:
    return (isinstance(scope, str) and scope != "" and _u16(scope) <= MAX_SCOPE
            and not any(_java_whitespace(c) for c in scope))


def _canonical_tags(tags, field: str) -> tuple:
    _require(isinstance(tags, (list, tuple)), f"{field} is a list of tag keys")
    _require(len(tags) > 0, f"{field} is absent rather than empty")
    _require(len(tags) <= MAX_STAMP, f"{field} holds at most {MAX_STAMP} tags")
    for tag in tags:
        _require(isinstance(tag, str), f"{field} holds text")
    ordered = sorted(tags, key=_key_order)
    for i, tag in enumerate(ordered):
        _require(valid_tag(tag), f"{field} holds tag keys of 1 to {MAX_TAG} characters with no white space or ',': {tag}")
        _require(i == 0 or tag != ordered[i - 1], f"{field} names a tag twice: {tag}")
    return tuple(ordered)


# ------------------------------------------------------------------ subjects

def peer_subject(peer: str) -> str:
    return PEER_PREFIX + peer


def agent_subject(agent: str) -> str:
    return AGENT_PREFIX + agent


def delegation_subject(delegation_hash: bytes) -> str:
    _require(isinstance(delegation_hash, (bytes, bytearray)) and len(delegation_hash) == 32,
             "a delegation hash is 32 bytes")
    return DELEGATION_PREFIX + bytes(delegation_hash).hex()


def is_peer_subject(subject) -> bool:
    return (isinstance(subject, str) and subject.startswith(PEER_PREFIX)
            and _PEER_ID.fullmatch(subject[len(PEER_PREFIX):]) is not None)


def is_agent_subject(subject) -> bool:
    if not isinstance(subject, str) or not subject.startswith(AGENT_PREFIX):
        return False
    agent = subject[len(AGENT_PREFIX):]
    slash = agent.find("/")
    return (slash > 0 and _PEER_ID.fullmatch(agent[:slash]) is not None
            and _LOCAL_NAME.fullmatch(agent[slash + 1:]) is not None)


def is_delegation_subject(subject) -> bool:
    return (isinstance(subject, str) and subject.startswith(DELEGATION_PREFIX)
            and _SHA256_HEX.fullmatch(subject[len(DELEGATION_PREFIX):]) is not None)


def person_subject(issuer: str, sub: str) -> str:
    """The subject that names a person by the pair a trusted door proved (Java's ``WarrantRules.personSubject``):
    ``person:`` and the SHA-256 hex of the UTF-8 text ``issuer|sub``, so no name or email reaches ``warrants``."""
    _require(isinstance(issuer, str) and issuer != "", "a person subject needs an issuer")
    _require(isinstance(sub, str) and sub != "", "a person subject needs a sub")
    return PERSON_PREFIX + hashlib.sha256(f"{issuer}|{sub}".encode("utf-8")).hexdigest()


def is_person_subject(subject) -> bool:
    """Whether the text is ``person:<64 lower-case hex>``: looked up only, custom roles only, never an acting
    subject, a signer, an officer or a hint's grant."""
    return (isinstance(subject, str) and subject.startswith(PERSON_PREFIX)
            and _SHA256_HEX.fullmatch(subject[len(PERSON_PREFIX):]) is not None)


def is_subject(subject) -> bool:
    return (is_peer_subject(subject) or is_agent_subject(subject) or is_delegation_subject(subject)
            or is_person_subject(subject))


def person_role(role: str, book) -> bool:
    """Whether a person grant's role counts under the counted book (Java's ``WarrantRules.personRole``): the book
    defines it as a custom role that carries no permission. A built-in role never does."""
    if book is None or is_built_in(role):
        return False
    custom = book.roles.get(role)
    return custom is not None and not custom.grants


def names_signer(subject: str, peer: str) -> bool:
    """Whether a subject names the peer or one of its agents."""
    return subject == peer_subject(peer) or subject.startswith(AGENT_PREFIX + peer + "/")


def _split_agent(agent: str) -> tuple:
    peer, _, local = agent.partition("/")
    return peer, local


# ------------------------------------------------------------------ postures

def member_may(posture: str, verb: str, whose: str) -> bool:
    """Posture.memberMay: what a member with no grant may do in a space of this posture (SPEC §7.5a)."""
    if posture == CLOSED:
        return False
    if verb == READ:
        return True
    if verb == WRITE:
        return whose == OWN
    if verb == TAKE:
        return posture == OPEN or whose == OWN
    return False


# ------------------------------------------------------------------ instants (java.time.Instant text)

_INSTANT = re.compile(r"(\d{4})-(\d{2})-(\d{2})T(\d{2}):(\d{2}):(\d{2})(?:\.(\d{3}|\d{6}|\d{9}))?Z")
_EPOCH = datetime.datetime(1970, 1, 1, tzinfo=datetime.timezone.utc)


def _instant_nanos(text) -> int:
    """Nanoseconds since the epoch of an Instant in exactly the text Java prints (Instant.toString), years
    0000 to 9999: a fraction of 3, 6 or 9 digits, the shortest that holds it, and none when zero."""
    match = _INSTANT.fullmatch(text) if isinstance(text, str) else None
    _require(match is not None, f"not an instant as Java prints one: {text!r}")
    year, month, day, hour, minute, second, fraction = match.groups()
    try:
        moment = datetime.datetime(int(year), int(month), int(day), int(hour), int(minute), int(second),
                                   tzinfo=datetime.timezone.utc)
    except ValueError as e:
        raise WarrantsError(f"not an instant: {text!r}") from e
    nanos = int(fraction.ljust(9, "0")) if fraction else 0
    if fraction:
        _require(nanos != 0 and not fraction.endswith("000"), f"not an instant as Java prints one: {text!r}")
    delta = moment - _EPOCH
    seconds = delta.days * 86400 + delta.seconds
    return seconds * 1_000_000_000 + nanos


def instant_text(millis: int) -> str:
    """Epoch milliseconds as Java's Instant.toString prints them."""
    seconds, ms = divmod(int(millis), 1000)
    moment = _EPOCH + datetime.timedelta(seconds=seconds)
    text = f"{moment.year:04d}-{moment.month:02d}-{moment.day:02d}T{moment.hour:02d}:{moment.minute:02d}:{moment.second:02d}"
    return f"{text}.{ms:03d}Z" if ms else f"{text}Z"


def _hlc_key(stamp: str) -> tuple:
    parsed = wire.parse_hlc(stamp)
    return parsed[0], parsed[1], wire.utf16_order(parsed[2])


def _long(value, field: str, minimum: int = _LONG_MIN) -> int:
    _require(type(value) is int and _LONG_MIN <= value <= _LONG_MAX, f"{field} is an integer")
    _require(value >= minimum, f"{field} is at least {minimum}: {value}")
    return value


def _text(value, field: str) -> str:
    _require(type(value) is str, f"{field} is text")
    return value


def _fields(value, record: str, required: tuple, optional: tuple = ()) -> dict:
    """A decoded map that names exactly the record's fields: every required one, any optional one, and
    nothing else; the order is checked by the re-encoding."""
    _require(isinstance(value, dict), f"{record} is a map")
    for key in value:
        _require(key in required or key in optional, f"{record} has no field {key!r}")
    for key in required:
        _require(key in value, f"{record} lacks {key}")
    for key in optional:
        _require(key not in value or value[key] is not None, f"{record}.{key} is absent rather than null")
    return value


# ------------------------------------------------------------------ the permission

@dataclass(frozen=True)
class Permission:
    """One right (SPEC §7.5a): a verb on a space, optionally one kind, own or any, and the attested tags a write
    may set; or an Authorizer operation with its scope. The CBOR form is ``to_map``; ``text`` is canonical."""

    verb: str
    space: str | None = None
    kind: str | None = None
    whose: str | None = None
    stamp: tuple | None = None
    op: str | None = None
    scope: str | None = None

    def __post_init__(self):
        verb = self.verb
        _require(isinstance(verb, str), "permission.verb is text")
        if verb in (READ, WRITE, TAKE):
            _require(self.op is None and self.scope is None, f"a {verb} permission names no op and no scope")
            _require(valid_space(self.space) or self.space == EVERY_SPACE,
                     f"permission.space is * or 1 to {MAX_SPACE} characters with no white space, '/' or ',': {self.space}")
            _require(self.kind is None or _valid_kind(self.kind),
                     f"permission.kind is 1 to {MAX_KIND} characters with no white space or ',': {self.kind}")
            _require(self.whose in (OWN, ANY), f"permission.whose is own or any: {self.whose}")
            _require(verb != WRITE or self.whose == OWN, "a write is always own")
            if self.stamp is not None:
                _require(verb == WRITE, "only a write stamps attested tags")
                object.__setattr__(self, "stamp", _canonical_tags(list(self.stamp), "permission.stamp"))
        elif verb == OP:
            _require(self.space is None and self.kind is None and self.whose is None and self.stamp is None,
                     "an op permission names no space, kind, whose or stamp")
            _require(self.op in OPERATIONS, f"permission.op is one of {sorted(OPERATIONS)}: {self.op}")
            _require(self.scope is None or _valid_scope(self.scope),
                     f"permission.scope is 1 to {MAX_SCOPE} characters with no white space: {self.scope}")
        else:
            raise WarrantsError(f"permission.verb is read, write, take or op: {verb}")

    @staticmethod
    def of(verb: str, space: str, kind: str | None = None, whose: str | None = None, stamp=None) -> "Permission":
        if whose is None:
            whose = OWN if verb == WRITE else ANY
        return Permission(verb, space, kind, whose, tuple(stamp) if stamp is not None else None)

    @staticmethod
    def operation(op: str, scope: str | None = None) -> "Permission":
        return Permission(OP, op=op, scope=scope)

    @property
    def is_operation(self) -> bool:
        return self.verb == OP

    def text(self) -> str:
        if self.is_operation:
            return f"{OP} {self.op}" if self.scope is None else f"{OP} {self.op} {self.scope}"
        out = f"{self.verb} {self.space}"
        if self.kind is not None:
            out += "/" + self.kind
        out += " " + self.whose
        if self.stamp is not None:
            out += f" {STAMP} " + ",".join(self.stamp)
        return out

    def __str__(self) -> str:
        return self.text()

    def to_map(self) -> dict:
        out = {"v": 1, "verb": self.verb}
        for key in ("space", "kind", "whose"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        if self.stamp is not None:
            out["stamp"] = list(self.stamp)
        for key in ("op", "scope"):
            if getattr(self, key) is not None:
                out[key] = getattr(self, key)
        return out

    @staticmethod
    def from_map(value) -> "Permission":
        m = _fields(value, "permission", ("v", "verb"), ("space", "kind", "whose", "stamp", "op", "scope", "cond"))
        _require("cond" not in m, "permission.cond is reserved and must be absent")
        _require(type(m["v"]) is int and m["v"] == 1, f"permission.v is 1: {m['v']}")
        for key in ("verb", "space", "kind", "whose", "op", "scope"):
            if key in m:
                _text(m[key], "permission." + key)
        stamp = m.get("stamp")
        if stamp is not None:
            _require(isinstance(stamp, list) and all(type(t) is str for t in stamp), "permission.stamp lists text")
        return Permission(m["verb"], m.get("space"), m.get("kind"), m.get("whose"),
                          tuple(stamp) if stamp is not None else None, m.get("op"), m.get("scope"))

    def encode(self) -> bytes:
        return cbor.dumps(self.to_map())

    @staticmethod
    def read(data: bytes) -> "Permission":
        p = Permission.from_map(_loads(data))
        _require(p.encode() == bytes(data), "the bytes are not the wire encoding of the permission")
        return p

    @staticmethod
    def parse(text: str) -> "Permission":
        """Reads a permission text; tokens are separated by spaces or tabs; read and take default to any and
        write to own. Raises PermissionSyntaxError with the position (UTF-16 units) and the expected token."""
        if not isinstance(text, str):
            raise PermissionSyntaxError(str(text), 0, "read, write, take or op")
        if _u16(text) > MAX_TEXT:
            raise PermissionSyntaxError(text, MAX_TEXT, f"at most {MAX_TEXT} characters")
        tokens = _tokens(text)

        def fail(index: int, expected: str):
            raise PermissionSyntaxError(text, _u16(text[:index]), expected)

        def nxt(at: int, expected: str):
            if at >= len(tokens):
                fail(len(text), expected)
            return tokens[at]

        if not tokens:
            fail(len(text), "read, write, take or op")
        at = 0
        verb, verb_at = tokens[at]
        at += 1
        if verb == OP:
            name, name_at = nxt(at, "an operation name")
            at += 1
            if name not in OPERATIONS:
                fail(name_at, "an operation name")
            scope = None
            if at < len(tokens):
                s, s_at = tokens[at]
                at += 1
                if not _valid_scope(s):
                    fail(s_at, f"a scope of 1 to {MAX_SCOPE} characters")
                scope = s
            if at < len(tokens):
                fail(tokens[at][1], "the end of the permission")
            return Permission.operation(name, scope)
        if verb not in (READ, WRITE, TAKE):
            fail(verb_at, "read, write, take or op")
        target, target_at = nxt(at, "a space name or *")
        at += 1
        slash = target.find("/")
        space = target if slash < 0 else target[:slash]
        if space != EVERY_SPACE and not valid_space(space):
            fail(target_at, "a space name or *")
        kind = None
        if slash >= 0:
            kind = target[slash + 1:]
            if not _valid_kind(kind):
                fail(target_at + slash + 1, f"a kind of 1 to {MAX_KIND} characters")
        whose = OWN if verb == WRITE else ANY
        if at < len(tokens) and tokens[at][0] in (OWN, ANY):
            w, w_at = tokens[at]
            at += 1
            if verb == WRITE and w == ANY:
                fail(w_at, "own (a write is always own)")
            whose = w
        stamp = None
        if at < len(tokens) and tokens[at][0] == STAMP:
            _, keyword_at = tokens[at]
            at += 1
            if verb != WRITE:
                fail(keyword_at, "the end of the permission (only a write stamps)")
            tags, tags_at = nxt(at, "one or more tag keys separated by ','")
            at += 1
            stamp, seen, offset = [], set(), 0
            for tag in tags.split(","):
                if not valid_tag(tag) or tag in seen or len(seen) + 1 > MAX_STAMP:
                    raise PermissionSyntaxError(text, _u16(text[:tags_at]) + offset,
                                                f"a distinct tag key of 1 to {MAX_TAG} characters (at most {MAX_STAMP})")
                seen.add(tag)
                stamp.append(tag)
                offset += _u16(tag) + 1
        if at < len(tokens):
            expected = ("the end of the permission" if stamp is not None
                        else "own, stamp or the end of the permission" if verb == WRITE
                        else "own, any or the end of the permission")
            fail(tokens[at][1], expected)
        return Permission.of(verb, space, kind, whose, stamp)


def _tokens(text: str) -> list:
    out, i = [], 0
    while i < len(text):
        if text[i] in " \t":
            i += 1
            continue
        start = i
        while i < len(text) and text[i] not in " \t":
            i += 1
        out.append((text[start:i], start))
    return out


def _loads(data) -> object:
    _require(isinstance(data, (bytes, bytearray)), "the record is bytes")
    try:
        return cbor.loads(bytes(data))
    except (ValueError, TypeError) as e:
        raise WarrantsError(f"not in the wire encoding: {e}") from e


# ------------------------------------------------------------------ the records

@dataclass(frozen=True)
class CustomRole:
    say: str
    grants: tuple

    def __post_init__(self):
        _require(isinstance(self.say, str), "role.say is text")
        _require(_u16(self.say) <= MAX_SAY, f"role.say is at most {MAX_SAY} characters")
        grants = tuple(self.grants)
        _require(len(grants) <= MAX_PERMISSIONS, f"role.grants holds at most {MAX_PERMISSIONS} permissions")
        seen = set()
        for p in grants:
            _require(isinstance(p, Permission), "role.grants holds permissions")
            _require(p.text() not in seen, f"role.grants holds a permission twice: {p.text()}")
            seen.add(p.text())
            _require(p.space != SPACE, f"a custom role holds no right on {SPACE}: {p.text()}")
        object.__setattr__(self, "grants", grants)

    def to_map(self) -> dict:
        return {"say": self.say, "grants": [p.to_map() for p in self.grants]}

    @staticmethod
    def from_map(value) -> "CustomRole":
        m = _fields(value, "role", ("say", "grants"))
        _require(isinstance(m["grants"], list), "role.grants is a list")
        return CustomRole(_text(m["say"], "role.say"), tuple(Permission.from_map(p) for p in m["grants"]))


@dataclass(frozen=True)
class SpaceRule:
    posture: str
    attested: tuple | None = None

    def __post_init__(self):
        _require(self.posture in POSTURES, f"a posture is open, guarded or closed: {self.posture}")
        if self.attested is not None:
            object.__setattr__(self, "attested", _canonical_tags(list(self.attested), "space.attested"))

    def to_map(self) -> dict:
        out = {"posture": self.posture}
        if self.attested is not None:
            out["attested"] = list(self.attested)
        return out

    @staticmethod
    def from_map(value) -> "SpaceRule":
        m = _fields(value, "space", ("posture",), ("attested",))
        attested = m.get("attested")
        if attested is not None:
            _require(isinstance(attested, list) and all(type(t) is str for t in attested), "space.attested lists text")
        return SpaceRule(_text(m["posture"], "space.posture"), tuple(attested) if attested is not None else None)


def _check_key(issuer, issuer_key, sig, record: str) -> None:
    _require(isinstance(issuer, str) and issuer != "", f"{record}.issuer is a PeerID")
    _require(isinstance(issuer_key, (bytes, bytearray)) and len(issuer_key) == 32,
             f"{record}.issuerKey is a raw 32-byte Ed25519 key")
    _require(derive_id(bytes(issuer_key)) == issuer, f"{record}.issuerKey hashes to {record}.issuer")
    _require(sig is None or (isinstance(sig, (bytes, bytearray)) and len(sig) == 64), f"{record}.sig is 64 bytes")


class _Signed:
    """What a book and a grant share: the detached signature over the label and the encoding without sig."""

    def to_map(self, with_sig: bool = True) -> dict:  # pragma: no cover - overridden
        raise NotImplementedError

    def signing_bytes(self) -> bytes:
        return SIGNING_LABEL + cbor.dumps(self.to_map(with_sig=False))

    def verifies(self) -> bool:
        return self.sig is not None and Identity.verify(self.issuer_key, self.signing_bytes(), self.sig)

    def encode(self) -> bytes:
        return cbor.dumps(self.to_map())

    def __eq__(self, other):
        return type(other) is type(self) and self.encode() == other.encode()

    def __hash__(self):
        return hash(self.encode())


class RoleBook(_Signed):
    """The role book of a warranted group (SPEC §7.5a): officers, custom roles, the spaces' rules, the default
    posture and the delegation signer keys (D25), signed by its issuer peer."""

    __slots__ = ("group", "version", "issued_at", "default", "officers", "roles", "spaces", "delegation_keys",
                 "issuer", "issuer_key", "sig", "_wire")

    def __init__(self, group: str, version: int, issued_at: str, default: str, officers, roles: dict,
                 spaces: dict, issuer: str, issuer_key: bytes, sig: bytes | None = None, delegation_keys=None):
        _require(isinstance(group, str) and group != "", "book.group is a GroupID")
        _long(version, "book.version", 1)
        _require(wire.parse_hlc(issued_at) is not None, f"book.issuedAt is an HLC stamp: {issued_at!r}")
        _require(default in POSTURES, f"a posture is open, guarded or closed: {default}")
        officers = list(officers)
        _require(len(officers) <= MAX_OFFICERS, f"book.officers lists at most {MAX_OFFICERS} subjects: {len(officers)}")
        for o in officers:
            _require(isinstance(o, str), "book.officers lists text")
        officers.sort(key=_key_order)
        for i, officer in enumerate(officers):
            _require(is_peer_subject(officer) or is_agent_subject(officer),
                     f"book.officers names peer: or agent: subjects only: {officer}")
            _require(i == 0 or officer != officers[i - 1], f"book.officers names a subject twice: {officer}")
        _require(isinstance(roles, dict) and len(roles) <= MAX_ROLES, f"book.roles defines at most {MAX_ROLES} roles")
        for name, role in roles.items():
            _require(valid_role_name(name), f"book.roles has a malformed role name: {name}")
            _require(not is_built_in(name), f"book.roles cannot redefine the built-in role {name}")
            _require(isinstance(role, CustomRole), f"book.roles.{name} is a role")
        _require(isinstance(spaces, dict) and len(spaces) <= MAX_SPACES, f"book.spaces names at most {MAX_SPACES} spaces")
        for name, rule in spaces.items():
            _require(valid_space(name), f"book.spaces has a malformed space name: {name}")
            _require(name != SPACE, f"book.spaces cannot set the rules of {SPACE}")
            _require(isinstance(rule, SpaceRule), f"book.spaces.{name} is a rule")
        if delegation_keys is not None:
            keys = list(delegation_keys)
            _require(0 < len(keys) <= MAX_DELEGATION_KEYS,
                     f"book.delegationKeys lists 1 to {MAX_DELEGATION_KEYS} keys when present: {len(keys)}")
            for k in keys:
                _require(isinstance(k, str) and _KEY_HEX.fullmatch(k) is not None,
                         f"book.delegationKeys names raw Ed25519 keys as 64 lower-case hex characters: {k}")
            keys.sort(key=_key_order)
            for i, k in enumerate(keys):
                _require(i == 0 or k != keys[i - 1], f"book.delegationKeys names a key twice: {k}")
            delegation_keys = tuple(keys)
        _check_key(issuer, issuer_key, sig, "book")
        self.group, self.version, self.issued_at, self.default = group, version, issued_at, default
        self.officers = tuple(officers)
        self.roles = {k: roles[k] for k in sorted(roles, key=_key_order)}
        self.spaces = {k: spaces[k] for k in sorted(spaces, key=_key_order)}
        self.delegation_keys = delegation_keys
        self.issuer, self.issuer_key = issuer, bytes(issuer_key)
        self.sig = bytes(sig) if sig is not None else None
        self._wire = None

    def to_map(self, with_sig: bool = True) -> dict:
        out = {"v": 1, "group": self.group, "version": self.version, "issuedAt": self.issued_at,
               "default": self.default, "officers": list(self.officers),
               "roles": {k: r.to_map() for k, r in self.roles.items()},
               "spaces": {k: s.to_map() for k, s in self.spaces.items()}}
        if self.delegation_keys is not None:
            out["delegationKeys"] = list(self.delegation_keys)
        out["issuer"] = self.issuer
        out["issuerKey"] = self.issuer_key
        if with_sig and self.sig is not None:
            out["sig"] = self.sig
        return out

    def encode(self) -> bytes:
        if self._wire is None:
            data = cbor.dumps(self.to_map())
            _require(len(data) <= MAX_BOOK_BYTES, f"a role book encodes to at most {MAX_BOOK_BYTES} bytes: {len(data)}")
            self._wire = data
        return self._wire

    def with_sig(self, sig: bytes) -> "RoleBook":
        return RoleBook(self.group, self.version, self.issued_at, self.default, self.officers, self.roles,
                        self.spaces, self.issuer, self.issuer_key, sig, self.delegation_keys)

    def signed(self, identity: Identity) -> "RoleBook":
        return self.with_sig(identity.sign(self.signing_bytes()))

    @staticmethod
    def from_map(value) -> "RoleBook":
        m = _fields(value, "book", ("v", "group", "version", "issuedAt", "default", "officers", "roles", "spaces",
                                    "issuer", "issuerKey"), ("delegationKeys", "sig"))
        _require(type(m["v"]) is int and m["v"] == 1, f"book.v is 1: {m['v']}")
        _require(isinstance(m["officers"], list), "book.officers is a list")
        _require(isinstance(m["roles"], dict) and isinstance(m["spaces"], dict), "book.roles and book.spaces are maps")
        keys = m.get("delegationKeys")
        _require(keys is None or isinstance(keys, list), "book.delegationKeys is a list")
        _require(isinstance(m["issuerKey"], bytes) and (m.get("sig") is None or isinstance(m["sig"], bytes)),
                 "book.issuerKey and book.sig are byte strings")
        return RoleBook(_text(m["group"], "book.group"), _long(m["version"], "book.version", 1),
                        _text(m["issuedAt"], "book.issuedAt"), _text(m["default"], "book.default"),
                        m["officers"], {k: CustomRole.from_map(r) for k, r in m["roles"].items()},
                        {k: SpaceRule.from_map(s) for k, s in m["spaces"].items()},
                        _text(m["issuer"], "book.issuer"), m["issuerKey"], m.get("sig"), keys)

    @staticmethod
    def read(data) -> "RoleBook":
        """Reads a book strictly: at most 32 KiB, the wire encoding of a book that keeps every bound and rule."""
        _require(isinstance(data, (bytes, bytearray)) and len(data) <= MAX_BOOK_BYTES,
                 f"a role book encodes to at most {MAX_BOOK_BYTES} bytes")
        book = RoleBook.from_map(_loads(data))
        _require(book.encode() == bytes(data), "the bytes are not the wire encoding of the book they decode to")
        return book

    def posture_of(self, space) -> str:
        rule = None if isinstance(space, Unnamed) else self.spaces.get(space)
        return self.default if rule is None else rule.posture

    def attested_of(self, space) -> tuple:
        rule = None if isinstance(space, Unnamed) else self.spaces.get(space)
        return () if rule is None or rule.attested is None else rule.attested

    def trusts_delegation_key(self, key_hex) -> bool:
        return self.delegation_keys is not None and key_hex in self.delegation_keys

    def delegation_keys_or_empty(self) -> tuple:
        return self.delegation_keys or ()

    def lists(self, subject: str) -> bool:
        return subject in self.officers

    def newest_key(self) -> tuple:
        """RoleBook.NEWEST: version, issuedAt, issuer (UTF-8 bytewise), sig (bytewise); the newest sorts last."""
        return (self.version, _hlc_key(self.issued_at), self.issuer.encode("utf-8"), self.sig or b"")

    def __repr__(self):
        return (f"RoleBook[group={self.group}, version={self.version}, issuer={self.issuer}, "
                f"officers={list(self.officers)}, roles={list(self.roles)}, spaces={list(self.spaces)}]")


class RoleGrant(_Signed):
    """A role grant (SPEC §7.5a): a subject holds some roles from notBefore until notAfter, signed by its issuer."""

    __slots__ = ("group", "subject", "roles", "book", "version", "issued_at", "not_before", "not_after",
                 "issuer", "issuer_key", "sig", "_nb", "_na", "_wire")

    def __init__(self, group: str, subject: str, roles, book: int, version: int, issued_at: str,
                 not_before: str, not_after: str, issuer: str, issuer_key: bytes, sig: bytes | None = None):
        _require(isinstance(group, str) and group != "", "grant.group is a GroupID")
        _require(is_subject(subject),
                 "grant.subject is peer:<PeerID>, agent:<AgentID>, delegation:<sha-256 hex> or "
                 f"person:<sha-256 hex>: {subject}")
        roles = list(roles)
        _require(len(roles) <= MAX_GRANT_ROLES, f"grant.roles names at most {MAX_GRANT_ROLES} roles: {len(roles)}")
        for r in roles:
            _require(isinstance(r, str), "grant.roles lists text")
        roles.sort(key=_key_order)
        for i, r in enumerate(roles):
            _require(valid_role_name(r), f"grant.roles has a malformed role name: {r}")
            _require(i == 0 or r != roles[i - 1], f"grant.roles names a role twice: {r}")
        _require(OFFICER not in roles or not is_delegation_subject(subject),
                 "an officer is a peer: or agent: subject, never a delegation")
        if is_person_subject(subject):
            for r in roles:
                _require(not is_built_in(r), f"a person: subject names custom roles only, never {r}")
        _long(book, "grant.book", 0)
        _long(version, "grant.version", 1)
        _require(wire.parse_hlc(issued_at) is not None, f"grant.issuedAt is an HLC stamp: {issued_at!r}")
        nb, na = _instant_nanos(not_before), _instant_nanos(not_after)
        _require(na > nb, "grant.notAfter is after grant.notBefore")
        _require(na <= nb + MAX_GRANT_LIFETIME_MILLIS * 1_000_000, "grant.notAfter is at most 30 days after grant.notBefore")
        _check_key(issuer, issuer_key, sig, "grant")
        self.group, self.subject, self.roles = group, subject, tuple(roles)
        self.book, self.version, self.issued_at = book, version, issued_at
        self.not_before, self.not_after, self._nb, self._na = not_before, not_after, nb, na
        self.issuer, self.issuer_key = issuer, bytes(issuer_key)
        self.sig = bytes(sig) if sig is not None else None
        self._wire = None

    def to_map(self, with_sig: bool = True) -> dict:
        out = {"v": 1, "group": self.group, "subject": self.subject, "roles": list(self.roles), "book": self.book,
               "version": self.version, "issuedAt": self.issued_at, "notBefore": self.not_before,
               "notAfter": self.not_after, "issuer": self.issuer, "issuerKey": self.issuer_key}
        if with_sig and self.sig is not None:
            out["sig"] = self.sig
        return out

    def encode(self) -> bytes:
        if self._wire is None:
            self._wire = cbor.dumps(self.to_map())
        return self._wire

    def with_sig(self, sig: bytes) -> "RoleGrant":
        return RoleGrant(self.group, self.subject, self.roles, self.book, self.version, self.issued_at,
                         self.not_before, self.not_after, self.issuer, self.issuer_key, sig)

    def signed(self, identity: Identity) -> "RoleGrant":
        return self.with_sig(identity.sign(self.signing_bytes()))

    @staticmethod
    def from_map(value) -> "RoleGrant":
        m = _fields(value, "grant", ("v", "group", "subject", "roles", "book", "version", "issuedAt", "notBefore",
                                     "notAfter", "issuer", "issuerKey"), ("sig",))
        _require(type(m["v"]) is int and m["v"] == 1, f"grant.v is 1: {m['v']}")
        _require(isinstance(m["roles"], list), "grant.roles is a list")
        _require(isinstance(m["issuerKey"], bytes) and (m.get("sig") is None or isinstance(m["sig"], bytes)),
                 "grant.issuerKey and grant.sig are byte strings")
        return RoleGrant(_text(m["group"], "grant.group"), _text(m["subject"], "grant.subject"), m["roles"],
                         _long(m["book"], "grant.book", 0), _long(m["version"], "grant.version", 1),
                         _text(m["issuedAt"], "grant.issuedAt"), _text(m["notBefore"], "grant.notBefore"),
                         _text(m["notAfter"], "grant.notAfter"), _text(m["issuer"], "grant.issuer"),
                         m["issuerKey"], m.get("sig"))

    @staticmethod
    def read(data) -> "RoleGrant":
        grant = RoleGrant.from_map(_loads(data))
        _require(grant.encode() == bytes(data), "the bytes are not the wire encoding of the grant they decode to")
        return grant

    @property
    def revokes(self) -> bool:
        return not self.roles

    def names(self, role: str) -> bool:
        return role in self.roles

    def live_at(self, now_ms: int) -> bool:
        """From notBefore less MAX_DRIFT until notAfter exactly, on the judge's clock (fails closed)."""
        now = int(now_ms) * 1_000_000
        return now >= self._nb - MAX_DRIFT_MILLIS * 1_000_000 and now < self._na

    @property
    def not_before_ms(self) -> int:
        return self._nb // 1_000_000

    @property
    def not_after_ms(self) -> int:
        """notAfter in milliseconds, rounded up, so ``now_ms < not_after_ms`` holds exactly when live."""
        return -((-self._na) // 1_000_000)

    def newest_key(self) -> tuple:
        return (self.version, _hlc_key(self.issued_at), self.issuer.encode("utf-8"), self.sig or b"")

    def __repr__(self):
        return (f"RoleGrant[group={self.group}, subject={self.subject}, roles={list(self.roles)}, "
                f"version={self.version}, notAfter={self.not_after}, issuer={self.issuer}]")


def new_book(identity: Identity, group: str, version: int, now_ms: int, default: str = GUARDED, officers=(),
             roles: dict | None = None, spaces: dict | None = None, delegation_keys=None) -> RoleBook:
    """A book signed by ``identity``, issued at ``now_ms`` on its clock. ``roles`` maps a name to a
    CustomRole, or to ``(say, [permission text or Permission, ...])``; ``spaces`` maps a name to a SpaceRule,
    a posture name, or ``(posture, [attested tags])``."""
    custom = {}
    for name, role in (roles or {}).items():
        if not isinstance(role, CustomRole):
            say, grants = role
            role = CustomRole(say, tuple(g if isinstance(g, Permission) else Permission.parse(g) for g in grants))
        custom[name] = role
    rules = {}
    for name, rule in (spaces or {}).items():
        if isinstance(rule, str):
            rule = SpaceRule(rule)
        elif not isinstance(rule, SpaceRule):
            rule = SpaceRule(rule[0], tuple(rule[1]) if rule[1] else None)
        rules[name] = rule
    keys = list(delegation_keys) if delegation_keys else None
    book = RoleBook(group, version, f"{int(now_ms)}:0:{identity.peer_id}", default, officers, custom, rules,
                    identity.peer_id, identity.public_raw, None, keys)
    return book.signed(identity)


def new_grant(identity: Identity, group: str, subject: str, roles, now_ms: int, version: int = 1, book: int = 0,
              lifetime_ms: int = DEFAULT_GRANT_LIFETIME_MILLIS) -> RoleGrant:
    """A grant signed by ``identity``, from ``now_ms`` for ``lifetime_ms``."""
    grant = RoleGrant(group, subject, roles, book, version, f"{int(now_ms)}:0:{identity.peer_id}",
                      instant_text(now_ms), instant_text(int(now_ms) + int(lifetime_ms)), identity.peer_id,
                      identity.public_raw)
    return grant.signed(identity)


# ------------------------------------------------------------------ the signer rules (WarrantRules)

def grant_refusal(grant: RoleGrant, signer: str) -> str | None:
    """Why a valid grant does not count from a signer of the given standing, or None when it counts."""
    if signer == NONE:
        return "standing: the signer has no standing"
    if signer in (FOUNDER, OFFICER):
        return None
    if grant.names(OFFICER):
        return "officer: only the founder or an officer grants officer"
    if names_signer(grant.subject, grant.issuer):
        return "self: a steward never grants to itself"
    return None


def counts_for(grant: RoleGrant, now_ms: int, act_ms: int | None = None) -> bool:
    """Whether a counted grant counts for an act (srad/authorization.md D65; SPEC §7.5a, draft; Java's
    ``WarrantRules.countsFor``): when it is live on the judge's clock, or when it names at least one role and was live
    at the act's own time ``act_ms``, an instant strictly before ``now_ms``. A grant that names no role, a revocation,
    counts for no act whenever stamped; an act with no stamp of its own (``act_ms`` None or 0) is judged as it
    happens."""
    if grant.live_at(now_ms):
        return True
    return act_ms is not None and 0 < act_ms < now_ms and not grant.revokes and grant.live_at(act_ms)


def _stamp_physical(stamp) -> int:
    """The physical milliseconds of an HLC stamp, an act's own time (D65), or 0 when it has none that parses."""
    if stamp is None:
        return 0
    try:
        return max(0, wire.hlc_physical(stamp))
    except (TypeError, ValueError):
        return 0


_RANK = {FOUNDER: 3, OFFICER: 2, STEWARD: 1, NONE: 0}


def may_grant(signer: str, role: str) -> bool:
    """Whether a signer of this standing may grant the role (D46): the founder and an officer every role, a steward
    every role but ``officer``, a signer without standing none."""
    if signer in (FOUNDER, OFFICER):
        return True
    return signer == STEWARD and role != OFFICER


def replace_refusal(older_signer: str, older_roles, newer_signer: str, newer_roles) -> str | None:
    """Outrank to replace (D46, SPEC §7.5a; Java's ``WarrantRules.replaceRefusal``): why a newer grant for a subject does
    not replace the counted one, or None when it does. It replaces only when its signer stands at least as high as the
    counted grant's signer (founder over officer over steward) and may grant every role either grant names; otherwise
    the counted grant keeps counting and the newer one is dropped as ``outranked``, without a strike."""
    if _RANK[newer_signer] < _RANK[older_signer]:
        return f"outranked: a grant a {older_signer} signed is replaced only by a signer that stands as high"
    for role in list(older_roles) + list(newer_roles):
        if not may_grant(newer_signer, role):
            return f"outranked: a {newer_signer} may not grant {role}, which the grants name"
    return None


def sensitive(permission: Permission, book: RoleBook) -> bool:
    """Whether only the founder or an officer may sign a book that holds the permission: it stamps a tag,
    names an operation, or writes into a space the book makes closed (``*`` counts as every space)."""
    if permission.is_operation or permission.stamp is not None:
        return True
    if permission.verb != WRITE:
        return False
    if permission.space == EVERY_SPACE:
        return book.default == CLOSED or any(r.posture == CLOSED for r in book.spaces.values())
    return book.posture_of(permission.space) == CLOSED


def book_refusal(book: RoleBook, signer: str, superseded_officers=None, superseded_keys=None) -> str | None:
    """Why a valid book does not count from a signer of the given standing: a steward signs no sensitive
    permission and keeps the officers and the delegation keys of the book it supersedes (D23, D25).
    ``superseded_keys`` None means the book's own (WarrantRules.refusal's three-argument form)."""
    if signer == NONE:
        return "standing: the signer has no standing"
    if signer in (FOUNDER, OFFICER):
        return None
    for role in book.roles.values():
        for p in role.grants:
            if sensitive(p, book):
                return f"sensitive: a steward signs no book with the sensitive permission {p.text()}"
    before = sorted(superseded_officers or (), key=_key_order)
    if list(book.officers) != before:
        return "officers: a steward keeps the officers of the book it supersedes"
    keys = book.delegation_keys_or_empty() if superseded_keys is None else superseded_keys
    if list(book.delegation_keys_or_empty()) != sorted(keys, key=_key_order):
        return "delegation keys: a steward keeps the delegation keys of the book it supersedes"
    return None


def book_refusal_after(book: RoleBook, signer: str, superseded: RoleBook | None) -> str | None:
    """WarrantRules.refusalAfter: against the book the judge counted before this one."""
    return book_refusal(book, signer, superseded.officers if superseded else None,
                        superseded.delegation_keys_or_empty() if superseded else ())


# ------------------------------------------------------------------ the hint

def hint(grants) -> str:
    """The ``aspace:roles`` value: base64url without padding of the canonical CBOR array of 1 to 4 signed
    grants, at most 2 KiB."""
    grants = list(grants)
    _require(0 < len(grants) <= MAX_HINT_GRANTS, f"the roles hint carries 1 to {MAX_HINT_GRANTS} grants: {len(grants)}")
    for g in grants:
        _require(g.sig is not None, "the roles hint carries signed grants only")
        _require(not is_person_subject(g.subject), "the roles hint never carries a person: grant")
    data = cbor.dumps([g.to_map() for g in grants])
    _require(len(data) <= MAX_HINT_BYTES, f"the roles hint holds at most {MAX_HINT_BYTES} bytes: {len(data)}")
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


_B64URL = re.compile(r"[A-Za-z0-9_-]*")


def read_hint(value) -> list:
    """Reads an ``aspace:roles`` value strictly: unpadded base64url, a canonical array of 1 to 4 signed grants."""
    _require(isinstance(value, str), "the roles hint is text")
    _require("=" not in value, "the roles hint is unpadded base64url")
    _require(_B64URL.fullmatch(value) is not None and len(value) % 4 != 1, "the roles hint is base64url")
    try:
        data = base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))
    except (ValueError, TypeError) as e:
        raise WarrantsError("the roles hint is base64url") from e
    _require(len(data) <= MAX_HINT_BYTES, f"the roles hint holds at most {MAX_HINT_BYTES} bytes: {len(data)}")
    items = _loads(data)
    _require(isinstance(items, list), "the roles hint is an array of grants")
    grants = [RoleGrant.from_map(item) for item in items]
    _require(cbor.dumps([g.to_map() for g in grants]) == data, "the roles hint is not in the wire encoding")
    _require(0 < len(grants) <= MAX_HINT_GRANTS, f"the roles hint carries 1 to {MAX_HINT_GRANTS} grants: {len(grants)}")
    for g in grants:
        _require(g.sig is not None, "the roles hint carries signed grants only")
        _require(not is_person_subject(g.subject), "the roles hint never carries a person: grant")
    return grants


def configured_grants(value: str | None, env: Callable[[str], str | None] | None = None) -> list:
    """GrantSource.configured: the hint text itself, ``file:<path>`` (read now) or ``env:<NAME>``; blank is
    none. Raises WarrantsError when the value is set but holds no valid hint or a grant does not verify."""
    import os
    text = (value or "").strip()
    where = "the configured grant"
    if text.startswith("file:"):
        where = text
        path = text[len("file:"):]
        if not os.path.exists(path):
            return []
        with open(path, encoding="utf-8") as f:
            text = f.read().strip()
    elif text.startswith("env:"):
        where = "the environment variable " + text[len("env:"):]
        text = ((env or os.environ.get)(text[len("env:"):]) or "").strip()
    if not text:
        return []
    try:
        grants = read_hint(text)
    except WarrantsError as e:
        raise WarrantsError(f"{where} is not a roles hint (base64url canonical CBOR of 1 to {MAX_HINT_GRANTS} "
                            f"signed role grants): {e}") from e
    for g in grants:
        if not g.verifies():
            raise WarrantsError(f"{where} holds a role grant whose signature does not verify: {g!r}")
    return grants


def fit_hint(grants) -> list:
    """The first grants that fit the hint's bounds: four, 2 KiB."""
    carried = list(grants)[:MAX_HINT_GRANTS]
    while carried:
        try:
            hint(carried)
            return carried
        except WarrantsError:
            carried.pop()
    return carried


# ------------------------------------------------------------------ matching

class Unnamed(str):
    """A space this replica knows only by its id: no book rule and no named permission covers it, only ``*``."""


def covers_space(p: Permission, space) -> bool:
    if p.space == EVERY_SPACE:
        return space != SPACE
    return not isinstance(space, Unnamed) and p.space == space


def kind_matches(named: str, kind) -> bool:
    """Whether a permission's kind covers an entry's schema name (D36): the two are equal, or the kind is the
    name's tail after a '.', '$' or '/' boundary (``ChatMessage`` covers ``https://example.org/a2ui/v1/ChatMessage``)."""
    if kind is None or not kind.endswith(named):
        return False
    at = len(kind) - len(named)
    return at == 0 or kind[at - 1] in ".$/"


def reserved(kind) -> bool:
    return kind is not None and kind in (BOOK_TYPE, GRANT_TYPE, CREDENTIAL_TYPE)


def covers_kind(p: Permission, kind) -> bool:
    if p.kind is None:
        return not reserved(kind)
    return kind_matches(p.kind, kind)


def short_kind(kind):
    """The kind a refusal names a schema name by (D36): its tail after the last '.', '$' or '/' when that tail
    is a valid kind, else the full name when it is one, else None."""
    if kind is None:
        return None
    cut = max(kind.rfind("."), kind.rfind("$"), kind.rfind("/"))
    tail = kind[cut + 1:]
    if _valid_kind(tail):
        return tail
    return kind if _valid_kind(kind) else None


def posture_of(book: RoleBook | None, space) -> str:
    """D27: before any book counts every space is closed."""
    return CLOSED if book is None else book.posture_of(space)


# ------------------------------------------------------------------ refusals (AZ-E-07, E-08, E-14)

class Refusals:
    """Refusal counts by space, verb and reason, logged at most once a minute per writer, space and reason,
    and officer writes per officer with the time of the last."""

    LOG_INTERVAL_MILLIS = 60_000
    MAX_LOG_KEYS = 4096

    def __init__(self, group: str):
        self.group = group
        self._counts: dict[str, int] = {}
        self._last_logged: dict[str, int] = {}
        self.officers: dict[str, tuple] = {}
        self.logged = 0
        self.suppressed = 0
        self._lock = threading.Lock()

    def refused(self, writer, space, verb: str, reason: str, explain: str, now_ms: int) -> None:
        with self._lock:
            key = f"{space}|{verb}|{reason}"
            self._counts[key] = self._counts.get(key, 0) + 1
            log_key = f"{writer or '?'}|{space}|{reason}"
            last = self._last_logged.get(log_key)
            if last is not None and 0 <= now_ms - last < self.LOG_INTERVAL_MILLIS:
                self.suppressed += 1
                return
            if len(self._last_logged) >= self.MAX_LOG_KEYS and last is None:
                self._last_logged.clear()
            self._last_logged[log_key] = now_ms
            self.logged += 1
        LOG.info("warrants refused %s by %s on space '%s' of group %s (%s): %s", verb,
                 writer or "an unknown writer", space, self.group, reason, explain)

    def officer_wrote(self, officer: str, now_ms: int) -> None:
        with self._lock:
            count, last = self.officers.get(officer, (0, now_ms))
            self.officers[officer] = (count + 1, max(last, now_ms))

    def counts(self) -> dict:
        with self._lock:
            return dict(sorted(self._counts.items()))

    def count(self, space: str, verb: str, reason: str) -> int:
        with self._lock:
            return self._counts.get(f"{space}|{verb}|{reason}", 0)


# ------------------------------------------------------------------ the index (WarrantsIndex)

@dataclass(frozen=True)
class Decision:
    permitted: bool
    reason: str | None
    explain: str
    officer: bool = False


@dataclass(frozen=True)
class RecordVerdict:
    counts: bool
    reason: str | None
    strikes: bool
    explain: str


@dataclass(frozen=True)
class ProvedDelegation:
    """One delegation a peer proved (AZ-J-09, D25): the subject, its expiry (ms), and the signer's key as
    hex, or None when the founder signed it."""
    subject: str
    not_after_ms: int
    signer_key_hex: str | None = None

    def proves_at(self, now_ms: int, book: RoleBook | None) -> bool:
        return now_ms < self.not_after_ms and (
            self.signer_key_hex is None or (book is not None and book.trusts_delegation_key(self.signer_key_hex)))


@dataclass(frozen=True)
class _View:
    book: RoleBook | None
    standing: dict          # peer -> (standing, depth)
    newest: dict            # subject -> RoleGrant
    lapsed_newer: dict      # subject -> RoleGrant
    officers: frozenset
    role_permissions: dict  # role -> tuple of Permission
    live_delegations: dict  # peer -> frozenset of subjects
    valid_from: int
    valid_until: int
    generation: int
    contested: bool


class WarrantsIndex:
    """The warrants one replica holds for one warranted group (Java's WarrantsIndex): every verified book and
    grant, from the ``warrants`` space and from hints, compiled into one view, with standing rooted at the
    founder (chains of at most 4), the newest counted book and grant per subject, the officers, and the
    delegations peers proved. Thread-safe; listeners run outside the lock."""

    MAX_SUBJECTS = 4096
    MAX_PER_ISSUER = 4
    MAX_BOOKS_PER_ISSUER = 4
    MAX_BOOK_ISSUERS = 64
    MAX_ROUNDS = 2 * MAX_CHAIN + 4

    def __init__(self, group: str, founder: str, signer_revoked: Callable[[str], bool] | None = None):
        self.group = group
        self.founder = founder
        self._signer_revoked = signer_revoked or (lambda peer: False)
        self.refusals = Refusals(group)
        self._books: dict[str, list] = {}
        self._grants: dict[str, dict[str, list]] = {}
        self._delegations: dict[str, dict[str, ProvedDelegation]] = {}
        self._space_held: set = set()
        self._listeners: list = []
        self._lock = threading.RLock()
        self.bound_hits = 0
        self.compiles = 0
        self._generation = 0
        self._dirty = True
        self._view = _View(None, {founder: (FOUNDER, 0)}, {}, {}, frozenset(), {}, {},
                           _LONG_MIN, _LONG_MIN, 0, False)

    # ---------------------------------------------------------------- offers

    def offer_book(self, book: RoleBook, now_ms: int) -> str:
        if book.group != self.group or not book.verifies():
            return "INVALID"
        with self._lock:
            held = self._books.get(book.issuer)
            if held is None and len(self._books) >= self.MAX_BOOK_ISSUERS:
                self.bound_hits += 1
                return "BOUND"
            if held is None:
                held = self._books[book.issuer] = []
            if book in held:
                return "KNOWN"
            held.append(book)
            held.sort(key=RoleBook.newest_key)
            if len(held) > self.MAX_BOOKS_PER_ISSUER:
                held.pop(0)
            result = "ADDED" if book in held else "KNOWN"
            self._dirty = True
        self._refresh(now_ms)
        return result

    def offer_grant(self, grant: RoleGrant, now_ms: int, in_space: bool = True) -> str:
        result = self._add(grant)
        if result in ("ADDED", "KNOWN") and in_space:
            newly = self._in_space(grant)
            if newly and result == "KNOWN":
                self._fire()  # a hinted grant now read from the space: its grantee may drop it from the hint
        if result == "ADDED":
            self._refresh(now_ms)
        return result

    def _in_space(self, grant: RoleGrant) -> bool:
        with self._lock:
            if len(self._space_held) >= self.MAX_SUBJECTS * self.MAX_PER_ISSUER:
                self._space_held.clear()
            if grant in self._space_held:
                return False
            self._space_held.add(grant)
            return True

    def held_in_space(self, grant: RoleGrant) -> bool:
        with self._lock:
            return grant in self._space_held

    def offer_hint(self, grants, now_ms: int) -> int:
        added = sum(1 for g in grants if self._add(g) == "ADDED")
        if added:
            self._refresh(now_ms)
        return added

    def _add(self, grant: RoleGrant) -> str:
        if grant.group != self.group or not grant.verifies():
            return "INVALID"
        with self._lock:
            by_signer = self._grants.get(grant.subject)
            if by_signer is None and len(self._grants) >= self.MAX_SUBJECTS and not self._forget_one_unstood():
                self.bound_hits += 1
                return "BOUND"
            if by_signer is None:
                by_signer = self._grants[grant.subject] = {}
            held = by_signer.setdefault(grant.issuer, [])
            if grant in held:
                return "KNOWN"
            held.append(grant)
            held.sort(key=RoleGrant.newest_key)
            if len(held) > self.MAX_PER_ISSUER:
                held.pop(0)
            if grant not in held:
                return "KNOWN"
            self._dirty = True
            return "ADDED"

    def _forget_one_unstood(self) -> bool:
        standing = self._view.standing
        for subject, by_signer in list(self._grants.items()):
            if not any(signer in standing for signer in by_signer):
                del self._grants[subject]
                return True
        return False

    def prove_delegations(self, peer: str, proofs, now_ms: int) -> None:
        """Records the delegations a peer proved; replaces what it proved before (AZ-J-09, D25)."""
        nxt: dict[str, ProvedDelegation] = {}
        for p in proofs or ():
            held = nxt.get(p.subject)
            if (held is None or (held.signer_key_hex is not None and p.signer_key_hex is None)
                    or (held.signer_key_hex == p.signer_key_hex and p.not_after_ms > held.not_after_ms)):
                nxt[p.subject] = p
        with self._lock:
            before = self._delegations.pop(peer, None) if not nxt else self._delegations.get(peer)
            if nxt:
                self._delegations[peer] = dict(sorted(nxt.items()))
            if (before or {}) == nxt:
                return
            self._dirty = True
        self._refresh(now_ms)

    def on_change(self, listener: Callable[[], None]) -> Callable[[], None]:
        self._listeners.append(listener)
        return lambda: self._listeners.remove(listener) if listener in self._listeners else None

    def grant_count(self) -> int:
        with self._lock:
            return sum(len(lst) for by in self._grants.values() for lst in by.values())

    def subject_count(self) -> int:
        with self._lock:
            return len(self._grants)

    # ---------------------------------------------------------------- the view

    def _view_at(self, now_ms: int) -> _View:
        v = self._view
        if v.valid_from <= now_ms < v.valid_until:
            return v
        return self._refresh(now_ms)

    def _refresh(self, now_ms: int) -> _View:
        with self._lock:
            before = self._view
            if not self._dirty and before.valid_from <= now_ms < before.valid_until:
                return before
            after = self._compile(now_ms)
            self._view = after
            self._dirty = False
        if self._moved(before, after):
            self._fire()
        return after

    @staticmethod
    def _moved(a: _View, b: _View) -> bool:
        return (a.book is not b.book or a.standing != b.standing or a.newest != b.newest
                or a.officers != b.officers or a.live_delegations != b.live_delegations)

    def _fire(self) -> None:
        for listener in list(self._listeners):
            try:
                listener()
            except Exception:  # noqa: BLE001 - a listener's failure never stops the index
                LOG.warning("a warrants listener raised", exc_info=True)

    def _compile(self, now: int) -> _View:
        self.compiles += 1
        standing = {self.founder: (FOUNDER, 0)}
        previous = None
        book, newest, converged = None, {}, False
        for _ in range(self.MAX_ROUNDS):
            book = self._select_book(standing)
            newest = self._newest_grants(standing)
            nxt = self._derive_standing(book, newest, now)
            if nxt == standing:
                converged = True
                break
            previous, standing = standing, nxt
        contested = False
        if not converged:
            agreed = {p: s for p, s in standing.items() if previous is not None and previous.get(p) == s}
            agreed[self.founder] = (FOUNDER, 0)
            standing = agreed
            book = self._select_book(standing)
            newest = self._newest_grants(standing)
            contested = True
        if len(newest) > self.MAX_SUBJECTS and self._view.generation > 0:
            self.bound_hits += 1
            return self._view
        officers = set()
        for subject, g in newest.items():
            if g.names(OFFICER) and g.live_at(now) and book is not None and book.lists(subject):
                signer = standing.get(g.issuer)
                if signer is not None and signer[0] in (FOUNDER, OFFICER) and signer[1] < MAX_CHAIN:
                    officers.add(subject)
        lapsed = self._lapsed_newer(newest, standing)
        role_permissions = {name: role.grants for name, role in book.roles.items()} if book else {}
        live = {}
        for peer in self._delegations:
            subjects = self._live_delegations(peer, now, book)
            if subjects:
                live[peer] = frozenset(subjects)
        valid_from, valid_until = self._bounds(now)
        self._generation += 1
        return _View(book, dict(standing), dict(newest), lapsed, frozenset(officers), role_permissions, live,
                     valid_from, valid_until, self._generation, contested)

    def _select_book(self, standing: dict) -> RoleBook | None:
        candidates = [b for issuer, books in self._books.items() if issuer in standing for b in books]
        candidates.sort(key=RoleBook.newest_key)
        counted = None
        for b in candidates:
            if book_refusal_after(b, standing[b.issuer][0], counted) is None:
                counted = b
        return counted

    def _newest_grants(self, standing: dict) -> dict:
        """Per subject, the grant that counts: each signer's newest allowed grant, folded oldest first, each replacing
        the counted one only when it outranks it (D46, ``replace_refusal``)."""
        out = {}
        for subject, by_signer in self._grants.items():
            candidates = []
            for signer, lst in by_signer.items():
                s = standing.get(signer)
                if s is None:
                    continue
                for g in reversed(lst):
                    if grant_refusal(g, s[0]) is None:
                        candidates.append(g)
                        break
            candidates.sort(key=lambda g: g.newest_key())
            counted = None
            for g in candidates:
                if counted is None or replace_refusal(standing[counted.issuer][0], counted.roles,
                                                      standing[g.issuer][0], g.roles) is None:
                    counted = g
            if counted is not None:
                out[subject] = counted
        return out

    def _derive_standing(self, book, newest: dict, now: int) -> dict:
        out = {self.founder: (FOUNDER, 0)}
        for depth in range(1, MAX_CHAIN + 1):
            grew = False
            for subject, g in newest.items():
                if not is_peer_subject(subject):
                    continue  # D21: only peers sign
                peer = subject[len(PEER_PREFIX):]
                if peer in out or self._signer_revoked(peer):
                    continue
                if not g.live_at(now):
                    continue
                signer = out.get(g.issuer)
                if signer is None or signer[1] != depth - 1:
                    continue
                signer_is_officer = signer[0] in (FOUNDER, OFFICER)
                if g.names(OFFICER) and signer_is_officer and book is not None and book.lists(subject):
                    out[peer] = (OFFICER, depth)
                    grew = True
                elif g.names(STEWARD):
                    out[peer] = (STEWARD, depth)
                    grew = True
            if not grew:
                break
        return out

    def _lapsed_newer(self, newest: dict, standing: dict) -> dict:
        out = {}
        for subject, by_signer in self._grants.items():
            counted = newest.get(subject)
            for signer, lst in by_signer.items():
                if signer in standing or not lst:
                    continue
                g = lst[-1]
                if ((counted is None or g.newest_key() > counted.newest_key())
                        and (out.get(subject) is None or g.newest_key() > out[subject].newest_key())):
                    out[subject] = g
        return out

    def _bounds(self, now: int) -> tuple:
        lo, hi = _LONG_MIN, _LONG_MAX
        edges = []
        for by_signer in self._grants.values():
            for lst in by_signer.values():
                for g in lst:
                    # the instants at which live_at changes, in milliseconds
                    edges.append(-((-(g._nb - MAX_DRIFT_MILLIS * 1_000_000)) // 1_000_000))
                    edges.append(g.not_after_ms)
        for proved in self._delegations.values():
            for p in proved.values():
                edges.append(p.not_after_ms)
        for edge in edges:
            if edge > now:
                hi = min(hi, edge)
            else:
                lo = max(lo, edge)
        return lo, hi

    def _live_delegations(self, peer: str, now: int, book) -> set:
        proved = self._delegations.get(peer)
        return {s for s, p in proved.items() if p.proves_at(now, book)} if proved else set()

    def _expired_delegations(self, peer: str, now: int) -> set:
        proved = self._delegations.get(peer)
        return {s for s, p in proved.items() if now >= p.not_after_ms} if proved else set()

    def _untrusted_delegations(self, peer: str, now: int, book) -> set:
        proved = self._delegations.get(peer)
        return ({s for s, p in proved.items() if now < p.not_after_ms and not p.proves_at(now, book)}
                if proved else set())

    # ---------------------------------------------------------------- reading the view

    def book(self, now_ms: int) -> RoleBook | None:
        return self._view_at(now_ms).book

    def book_version(self, now_ms: int) -> int:
        b = self._view_at(now_ms).book
        return 0 if b is None else b.version

    def standing(self, signer: str, now_ms: int) -> str:
        s = self._view_at(now_ms).standing.get(signer)
        return NONE if s is None else s[0]

    def signers(self, now_ms: int) -> dict:
        return dict(self._view_at(now_ms).standing)

    def grant(self, subject: str, now_ms: int) -> RoleGrant | None:
        return self._view_at(now_ms).newest.get(subject)

    def grants(self, now_ms: int) -> dict:
        return dict(self._view_at(now_ms).newest)

    def contested(self, now_ms: int) -> bool:
        return self._view_at(now_ms).contested

    def officers(self, now_ms: int) -> list:
        return [peer_subject(self.founder)] + sorted(self._view_at(now_ms).officers)

    def delegations_of(self, peer: str, now_ms: int) -> set:
        return self._live_delegations(peer, now_ms, self._view_at(now_ms).book)

    def subjects_of(self, agent: str, now_ms: int, view: _View | None = None) -> list:
        v = view or self._view_at(now_ms)
        peer, local = _split_agent(agent)
        out = [peer_subject(peer)]
        if local != PEER_ASKS:
            out.append(agent_subject(agent))
        out.extend(sorted(self._live_delegations(peer, now_ms, v.book)))
        return out

    def is_officer(self, agent: str, now_ms: int, view: _View | None = None) -> bool:
        v = view or self._view_at(now_ms)
        peer, local = _split_agent(agent)
        if peer == self.founder:
            return True
        if not v.officers:
            return False
        return peer_subject(peer) in v.officers or (local != PEER_ASKS and agent_subject(agent) in v.officers)

    def roles(self, agent: str, now_ms: int) -> set:
        v = self._view_at(now_ms)
        granted = self._granted(agent, v, now_ms)
        out = set(granted)
        if self.is_officer(agent, now_ms, v):
            out.add(OFFICER)
        else:
            out.discard(OFFICER)
        if not _observer_only(granted):
            out.add(MEMBER)
        return out

    def person_roles(self, subject: str, now_ms: int) -> set:
        """The roles a person holds now (Java's ``WarrantsIndex.personRoles``; srad/person-subject.md decisions 1 to
        4): of the counted grant of its ``person:`` subject, when it is live, each role the counted book defines as a
        custom role carrying no permission. A lookup only: no agent, peer or delegation is judged under a person
        subject (``subjects_of``). Empty with no live grant or no counted book; ValueError for another subject."""
        if not is_person_subject(subject):
            raise ValueError(f"not a person: subject: {subject}")
        v = self._view_at(now_ms)
        g = v.newest.get(subject)
        if g is None or g.revokes or v.book is None or not g.live_at(now_ms):
            return set()
        return {role for role in g.roles if person_role(role, v.book)}

    def held_until(self, subject: str) -> int | None:
        """The latest notAfter, in milliseconds, of every grant this index holds for the subject, from any signer,
        counted or not: how long a revocation of the subject is kept (task 3fd3cc49; Java's ``heldUntil``). None when
        the index holds no grant for it."""
        with self._lock:
            by_signer = self._grants.get(subject)
            if not by_signer:
                return None
            return max((g.not_after_ms for held in by_signer.values() for g in held), default=None)

    def _granted(self, agent: str, v: _View, now_ms: int, act_ms: int = 0) -> set:
        """The roles an agent holds for an act (D65): of each of its subjects' counted grants, one live on the judge's
        clock, or one that names roles and was live at the act's own time ``act_ms`` (0 for an act judged as it
        happens). A grant that names no role, a revocation, counts for no act."""
        roles = set()
        for subject in self.subjects_of(agent, now_ms, v):
            g = v.newest.get(subject)
            if g is not None and counts_for(g, now_ms, act_ms or None):
                roles.update(g.roles)
        return roles

    # ---------------------------------------------------------------- judging

    def judge(self, agent: str, verb: str, space, kind, own: bool, tags: dict | None, now_ms: int,
              act_ms: int = 0) -> Decision:
        """One act of one agent on one entry (AZ-E-01 to E-03, E-14): an officer may do anything; a reserved
        kind needs a permission naming it; an attested tag needs stamp; otherwise the posture gives a member
        what §3.2 says and the agent's roles add their permissions. ``act_ms`` is the act's own time (D65: a
        merged entry's write, renewal or completion, or a merged take claim), the physical part of its stamp, or 0
        to judge the act as it happens: a grant that names roles and was live then counts for it even after it
        ended; a revocation counts for no act."""
        tags = tags or {}
        v = self._view_at(now_ms)
        whose = OWN if own else ANY
        if self.is_officer(agent, now_ms, v):
            return Decision(True, None, "officer: every right", True)
        granted = self._granted(agent, v, now_ms, act_ms)
        member = not _observer_only(granted)
        book = v.book
        posture = posture_of(book, space)
        is_reserved = reserved(kind)
        attested = () if book is None else book.attested_of(space)
        claimed = sorted(k for k in tags if k in attested) if verb == WRITE and attested else []
        by_posture = not is_reserved and (member_may(posture, verb, whose) if member
                                          else verb == READ and posture != CLOSED)
        covering, space_named, own_only = None, False, False
        for role in sorted(granted):
            for p in v.role_permissions.get(role, ()):
                if p.is_operation or p.verb != verb or not covers_space(p, space):
                    continue
                space_named = True
                if not covers_kind(p, kind):
                    continue
                if p.whose != ANY and not own:
                    own_only = True
                    continue
                covering = p
                break
            if covering is not None:
                break
        acts = by_posture or covering is not None
        stamps = not claimed or self._stamps_all(v, granted, space, kind, claimed)
        needed = _needed_text(verb, space, kind, OWN if verb == WRITE else whose, claimed)
        if acts and stamps:
            if covering is not None:
                explain = f"allowed by {covering.text()} (roles {','.join(sorted(granted))})"
            else:
                explain = f"allowed by posture {posture}" + ("" if member else " (observer)")
            return Decision(True, None, explain, False)
        holders = self._holders(v, verb, space, kind, own, claimed)
        reason = "stamp" if acts else self._refusal_reason(agent, v, now_ms, is_reserved, space_named, own_only,
                                                           granted)
        explain = (f"{needed} needs {holders}; posture {posture}" + ("" if member else ", observer only")
                   + "; roles " + (",".join(sorted(granted)) if granted else "none") + "; book "
                   + ("none" if book is None else f"v{book.version}") + self._reason_detail(reason, agent, v, now_ms))
        return Decision(False, reason, explain, False)

    def _stamps_all(self, v: _View, granted, space, kind, claimed) -> bool:
        covered = set()
        for role in granted:
            for p in v.role_permissions.get(role, ()):
                if p.verb == WRITE and p.stamp is not None and covers_space(p, space) and covers_kind(p, kind):
                    covered.update(p.stamp)
        return set(claimed) <= covered

    def _refusal_reason(self, agent, v, now, is_reserved, space_named, own_only, granted) -> str:
        subjects = self.subjects_of(agent, now, v)
        peer, _ = _split_agent(agent)
        for subject in subjects:
            if subject in v.lapsed_newer:
                return "standing"
        for subject in subjects:
            g = v.newest.get(subject)
            if g is not None and not g.revokes and not g.live_at(now) and now * 1_000_000 >= g._na:
                return "expired"
        for subject in self._expired_delegations(peer, now):
            g = v.newest.get(subject)
            if g is not None and not g.revokes:
                return "expired"
        for subject in self._untrusted_delegations(peer, now, v.book):
            g = v.newest.get(subject)
            if g is not None and not g.revokes:
                return "standing"
        if v.book is None:
            return "no-book"
        for subject in subjects:
            g = v.newest.get(subject)
            if g is not None and g.book > v.book.version:
                return "late-book"
        if own_only:
            return "others"
        if space_named or is_reserved:
            return "kind"
        if not granted:
            return "no-grant"
        return "posture"

    def _reason_detail(self, reason: str, agent: str, v: _View, now: int) -> str:
        peer, _ = _split_agent(agent)
        if reason == "standing":
            for subject in self.subjects_of(agent, now, v):
                lapsed = v.lapsed_newer.get(subject)
                if lapsed is not None:
                    return (f"; the newest grant for {subject} (v{lapsed.version}) is from {lapsed.issuer}, "
                            "which has no standing")
            untrusted = self._untrusted_delegations(peer, now, v.book)
            return ("" if not untrusted else "; the delegation that proves " + ",".join(sorted(untrusted))
                    + " was signed by a key the book does not trust (delegationKeys)")
        if reason == "expired":
            if any(d in v.newest for d in self._expired_delegations(peer, now)):
                return "; the delegation that proves the granted subject has expired"
            return "; the newest grant has passed notAfter"
        if reason == "late-book":
            return "; a grant names a newer book than this replica holds"
        if reason == "no-book":
            return ("; this replica holds no counted role book yet, so every space is closed until it"
                    " arrives (D27)")
        return ""

    def _holders(self, v: _View, verb, space, kind, own, claimed) -> str:
        names = set()
        for name, perms in v.role_permissions.items():
            for p in perms:
                if (not p.is_operation and p.verb == verb and covers_space(p, space) and covers_kind(p, kind)
                        and (own or p.whose == ANY)
                        and (not claimed or (p.stamp is not None and set(claimed) <= set(p.stamp)))):
                    names.add(name)
        names.add(OFFICER)
        return "role " + " or ".join(sorted(names))

    def judge_operation(self, agent: str, operation: str, scope: str, now_ms: int) -> bool | None:
        """None when the book names no ``op`` permission for the operation; else whether the agent holds one."""
        v = self._view_at(now_ms)
        named = any(p.is_operation and p.op == operation for perms in v.role_permissions.values() for p in perms)
        if not named:
            return None
        if self.is_officer(agent, now_ms, v):
            return True
        for role in self._granted(agent, v, now_ms):
            for p in v.role_permissions.get(role, ()):
                if p.is_operation and p.op == operation and (p.scope is None or p.scope == scope):
                    return True
        return False

    def judge_record(self, value, writer: str, now_ms: int) -> RecordVerdict:
        """A book or grant written into ``warrants`` by an agent: it must verify, name this group, be signed by
        the writer's own peer, and come from a signer whose standing allows it. A forgery strikes."""
        writer_peer, _ = _split_agent(writer)
        if isinstance(value, RoleBook):
            if value.group != self.group or not value.verifies() or value.issuer != writer_peer:
                return RecordVerdict(False, "forged", True, "a role book that does not verify, names another group"
                                     " or was written by a peer other than its signer")
            v = self._view_at(now_ms)
            s = v.standing.get(value.issuer, (NONE, 0))[0]
            r = book_refusal_after(value, s, v.book)
            return (RecordVerdict(False, _reason_of(r), False, r) if r is not None
                    else RecordVerdict(True, None, False, f"book v{value.version} from a {s}"))
        if isinstance(value, RoleGrant):
            if value.group != self.group or not value.verifies() or value.issuer != writer_peer:
                return RecordVerdict(False, "forged", True, "a role grant that does not verify, names another group"
                                     " or was written by a peer other than its signer")
            v = self._view_at(now_ms)
            s = v.standing.get(value.issuer, (NONE, 0))[0]
            r = grant_refusal(value, s)
            counted = v.newest.get(value.subject)
            if r is None and counted is not None and value.newest_key() > counted.newest_key():
                # D46: a newer grant that does not outrank the counted one never counts; it verifies, so no strike
                r = replace_refusal(v.standing.get(counted.issuer, (NONE, 0))[0], counted.roles, s, value.roles)
            return (RecordVerdict(False, _reason_of(r), False, r) if r is not None
                    else RecordVerdict(True, None, False, f"grant v{value.version} for {value.subject} from a {s}"))
        return RecordVerdict(False, "forged", True, "an entry of a reserved warrants kind that does not decode")

    # ---------------------------------------------------------------- read secrecy (D29)

    #: The most per-peer answers kept for one view; past it an answer is computed afresh each time.
    PEER_ANSWERS_MAX = 65_536

    def peer_reads(self, peer: str, space, now_ms: int) -> bool:
        """Whether a peer reads a space now, as a holder judges whom it serves (SPEC §7.5a *Read secrecy*, D29a;
        Java's ``peerReads``): the founder and every officer peer do (an officer listed by its peer subject or by
        any of its agents); in a space that is not ``closed`` every peer does; in a ``closed`` space a peer does
        when its peer subject, a delegation it proved that proves now, or the subject of any of its agents holds a
        live counted grant of a role with ``read`` on the space for every kind (``read <space>`` or ``read *``), or
        with ``take`` on it of any kind, own or any (D29g: take implies serving). A ``read`` limited to one kind
        serves no stream. ``warrants`` is read by every peer. Before any book counts every space is ``closed``
        (D27), so only the founder reads."""
        return self._peer_may(peer, READ, space, now_ms)

    def peer_writes(self, peer: str, space, now_ms: int) -> bool:
        """Whether a peer may write into a space now by its roles (D29b), as ``peer_reads`` judges, with ``write``
        of any kind, own or any. A ``closed`` space's writer without ``read`` is a drop box."""
        return self._peer_may(peer, WRITE, space, now_ms)

    def _peer_may(self, peer: str, verb: str, space, now_ms: int) -> bool:
        v = self._view_at(now_ms)
        cache = getattr(self, "_peer_answers", None)
        if cache is None or cache[0] is not v:
            cache = (v, {})
            self._peer_answers = cache
        key = (verb, str(space), peer)
        known = cache[1].get(key)
        if known is not None:
            return known
        may = self._compute_peer_may(v, peer, verb, space, now_ms)
        if len(cache[1]) < self.PEER_ANSWERS_MAX:
            cache[1][key] = may
        return may

    def _compute_peer_may(self, v: _View, peer: str, verb: str, space, now_ms: int) -> bool:
        if space == SPACE:
            return verb == READ or peer == self.founder  # every member reads warrants
        if peer == self.founder:
            return True
        if any(names_signer(officer, peer) for officer in v.officers):
            return True
        if posture_of(v.book, space) != CLOSED:
            return True
        subjects = [subject for subject in v.newest if names_signer(subject, peer)]
        subjects.extend(sorted(self._live_delegations(peer, now_ms, v.book)))
        for subject in subjects:
            g = v.newest.get(subject)
            if g is None or not g.live_at(now_ms):
                continue
            for role in g.roles:
                for p in v.role_permissions.get(role, ()):
                    if not p.is_operation and covers_space(p, space) and _grants_serving(verb, p):
                        return True
        return False

    def digest(self, now_ms: int) -> str:
        """A stable digest of the view, to compare replicas in a test."""
        v = self._view_at(now_ms)
        out = {"book": "none" if v.book is None else f"{v.book.version}/{v.book.issuer}"}
        for p, s in v.standing.items():
            out["s:" + p] = f"{s[0]}@{s[1]}"
        for subject, g in v.newest.items():
            out["g:" + subject] = f"{g.version}/{g.issuer}/{list(g.roles)}"
        out["officers"] = ",".join(sorted(v.officers))
        return str(sorted(out.items()))


def _grants_serving(verb: str, p: Permission) -> bool:
    """Whether a permission counts toward a peer's ``verb`` on a closed space for serving (D29a, D29g): for
    ``read``, a ``read`` without a kind, or a ``take`` of any kind, own or any; for ``write``, a ``write`` of any
    kind."""
    if verb == READ:
        return (p.verb == READ and p.kind is None) or p.verb == TAKE
    return p.verb == verb


def _observer_only(granted) -> bool:
    rest = set(granted) - {MEMBER}
    return rest == {OBSERVER}


def _reason_of(refusal: str) -> str:
    colon = refusal.find(":")
    return refusal if colon < 0 else refusal[:colon]


def _needed_text(verb, space, kind, whose, claimed) -> str:
    out = f"{verb} {space}"
    k = short_kind(kind)
    if k is not None:
        out += "/" + k
    out += " " + whose
    if claimed:
        out += f" {STAMP} " + ",".join(sorted(claimed, key=_key_order))
    return out


# ------------------------------------------------------------------ admission (WarrantsAdmission)

class Admission:
    """The per-entry judgement of one replica of a warranted group (Java's WarrantsAdmission over its index),
    for every space at once: ``scope`` is ``"WRITE"`` for a record or a renewal, ``"TAKE"`` for a claim or a
    completion. ``owner`` is the writer of the entry the act touches (None when unknown)."""

    def __init__(self, index: WarrantsIndex):
        self.index = index

    def admits(self, agent: str, scope: str, space, now_ms: int) -> bool:
        """The coarse question: whether the agent may perform the scope on some entry of the space."""
        index = self.index
        if index.is_officer(agent, now_ms):
            return True
        if space == SPACE:
            return scope == "WRITE"
        verb = TAKE if scope == "TAKE" else WRITE
        return (index.judge(agent, verb, space, None, True, {}, now_ms).permitted
                or index.judge(agent, verb, space, None, False, {}, now_ms).permitted
                or self._any_kind(agent, verb, space, now_ms))

    def _any_kind(self, agent, verb, space, now_ms) -> bool:
        book = self.index.book(now_ms)
        if book is None:
            return False
        for role in self.index.roles(agent, now_ms):
            custom = book.roles.get(role)
            if custom is None:
                continue
            if any(not p.is_operation and p.verb == verb and covers_space(p, space) for p in custom.grants):
                return True
        return False

    def admits_entry(self, agent: str, scope: str, space, kind, owner, tags: dict | None, value_of: Callable,
                     now_ms: int, act_ms: int = 0) -> tuple:
        """``(admitted, strikes, explain)`` for one entry; ``value_of()`` decodes a ``warrants`` record. ``act_ms``
        is the act's own time (D65; Java's ``EntryFacts.actMillis``), or 0 for an act judged as it happens."""
        verb = TAKE if scope == "TAKE" else WRITE
        index = self.index
        if space == SPACE:
            return self._admits_warrants(agent, scope, verb, kind, value_of, now_ms)
        own = scope == "WRITE" or (owner is not None and owner == agent)
        decision = index.judge(agent, verb, space, kind, own, tags or {}, now_ms, act_ms)
        if not decision.permitted:
            index.refusals.refused(agent, str(space), verb, decision.reason, decision.explain, now_ms)
            return False, False, decision.explain
        if decision.officer and scope == "WRITE":
            index.refusals.officer_wrote(self._officer_subject(agent, now_ms), now_ms)
        return True, False, decision.explain

    def _admits_warrants(self, agent, scope, verb, kind, value_of, now_ms) -> tuple:
        index = self.index
        if scope == "WRITE" and kind in (BOOK_TYPE, GRANT_TYPE):
            value = value_of()
            verdict = index.judge_record(value, agent, now_ms)
            if not verdict.counts:
                index.refusals.refused(agent, SPACE, verb, verdict.reason, verdict.explain, now_ms)
                return False, verdict.strikes, verdict.explain
            if isinstance(value, RoleBook):
                index.offer_book(value, now_ms)
            else:
                index.offer_grant(value, now_ms)
            if index.is_officer(agent, now_ms):
                index.refusals.officer_wrote(self._officer_subject(agent, now_ms), now_ms)
            return True, False, verdict.explain
        if index.is_officer(agent, now_ms):
            if scope == "WRITE":
                index.refusals.officer_wrote(self._officer_subject(agent, now_ms), now_ms)
            return True, False, "officer: every right"
        explain = f"{verb} {SPACE} needs officer: only books and grants from signers with standing are written there"
        index.refusals.refused(agent, SPACE, verb, "posture", explain, now_ms)
        return False, False, explain

    def explain(self, agent: str, scope: str, space, now_ms: int) -> str:
        verb = TAKE if scope == "TAKE" else WRITE
        if space == SPACE:
            return f"{verb} {SPACE} needs officer"
        any_ = self.index.judge(agent, verb, space, None, False, {}, now_ms)
        own = self.index.judge(agent, verb, space, None, True, {}, now_ms)
        return (any_ if own.permitted else own).explain

    def admits_read(self, agent: str, space, now_ms: int) -> bool:
        """SPACE_READ (AZ-E-04, E-06): whether the agent may read the space now."""
        if space == SPACE:
            return True
        return self.index.judge(agent, READ, space, None, False, {}, now_ms).permitted

    def posture(self, space, now_ms: int) -> str:
        if space == SPACE:
            return GUARDED
        return posture_of(self.index.book(now_ms), space)

    # ---------------------------------------------------------------- read secrecy (D29)

    def serving(self, space, self_peer: str, peer: str, now_ms: int) -> str:
        """Read secrecy (SPEC §7.5a, D29, AZ-E-04; Java's ``WarrantsAdmission.serving``): how this replica serves
        the space to a member, judged by this replica's own counted book for both peers. Only a ``closed`` space is
        ever withheld: both peers read, ``FULL``; this peer reads and the member writes without reading,
        ``COLLECT``; this peer writes without reading and the member reads, ``DELIVER``; anything else ``NONE``,
        both ways, so the two sides' digests never disagree over the space."""
        if space == SPACE or self.posture(space, now_ms) != CLOSED:
            return Serving.FULL
        index = self.index
        self_reads = index.peer_reads(self_peer, space, now_ms)
        peer_reads = index.peer_reads(peer, space, now_ms) if peer else False
        if self_reads and peer_reads:
            return Serving.FULL
        if self_reads and peer and index.peer_writes(peer, space, now_ms):
            return Serving.COLLECT
        if peer_reads and index.peer_writes(self_peer, space, now_ms):
            return Serving.DELIVER
        return Serving.NONE

    def drop_box(self, space, self_peer: str, now_ms: int) -> bool:
        """D29b: a replica of a ``closed`` space whose peer may write into it and may not read it."""
        return (space != SPACE and self.posture(space, now_ms) == CLOSED
                and not self.index.peer_reads(self_peer, space, now_ms)
                and self.index.peer_writes(self_peer, space, now_ms))

    def refuses_attach(self, space, self_peer: str, now_ms: int) -> str | None:
        """AZ-E-04: a peer that may neither read nor write a ``closed`` space under a counted book attaches no
        replica of it; the refusal is counted (verb ``read``, reason ``no-read``). Before the book counts (D27) the
        answer waits: the space attaches, and holders serve it nothing until their books say this peer reads it."""
        index = self.index
        if (space == SPACE or index.book(now_ms) is None or self.posture(space, now_ms) != CLOSED
                or index.peer_reads(self_peer, space, now_ms) or index.peer_writes(self_peer, space, now_ms)):
            return None
        index.refusals.refused(f"{self_peer}/{PEER_ASKS}", str(space), READ, "no-read",
                               f"attach {space} needs read {space}: the space is closed (SPEC §7.5a, AZ-E-04)",
                               now_ms)
        return (f"cannot attach the closed space '{space}': peer {self_peer} holds no read on it (SPEC §7.5a, "
                f"AZ-E-04); a steward or an officer may grant read {space}, or write {space} to use it as a drop box")

    def reads_all(self, agent: str, space, now_ms: int) -> bool:
        """D29h: an agent reads every entry of the space when the space is not ``closed``, when it is an officer,
        or when a role of its subjects holds ``read <space>`` (or ``read *``) without a kind. Before the book
        every space is ``closed`` (D27), so only the founder's agents read."""
        if space == SPACE or self.posture(space, now_ms) != CLOSED:
            return True
        return self.index.judge(agent, READ, space, None, False, {}, now_ms).permitted

    def reads_any(self, agent: str, space, now_ms: int) -> bool:
        """D29h: an agent may read some entry when it reads all of them, or when a role of its subjects holds
        ``read`` or ``take`` on the space for some kind (D29g per agent). A refusal is counted (verb ``read``). The
        peer does not ask when the agent issued an entry it holds (D44: the agent then reads its own entries)."""
        if (self.reads_all(agent, space, now_ms) or self._any_kind(agent, READ, space, now_ms)
                or self._any_kind(agent, TAKE, space, now_ms)):
            return True
        decision = self.index.judge(agent, READ, space, None, False, {}, now_ms)
        self.index.refusals.refused(agent, str(space), READ, decision.reason, decision.explain, now_ms)
        return False

    def admits_read_entry(self, agent: str, space, kind, owner, now_ms: int) -> bool:
        """D29h, per entry: the agent may read the entry when a permission of its roles covers reading its kind,
        or taking it (its own, or any). D44: an agent always reads the entries it issued itself, whatever its read
        rights, as its replica holds them; it learns nothing more of what became of them (D29i)."""
        own = owner is not None and owner == agent
        if own or self.reads_all(agent, space, now_ms):
            return True
        return (self.index.judge(agent, READ, space, kind, False, {}, now_ms).permitted
                or self.index.judge(agent, TAKE, space, kind, own, {}, now_ms).permitted)

    def explain_read(self, agent: str, space, now_ms: int) -> str:
        return self.index.judge(agent, READ, space, None, False, {}, now_ms).explain

    def _officer_subject(self, agent: str, now_ms: int) -> str:
        peer, _ = _split_agent(agent)
        subject = agent_subject(agent)
        return subject if peer != self.index.founder and subject in self.index.officers(now_ms) else peer_subject(peer)


def authorize(index: WarrantsIndex, agent: str, operation: str, scope: str | None, now_ms: int,
              fallback: Callable[[str, str, str], bool] | None = None) -> bool:
    """WarrantsAuthorizer.permits for an agent (``peer/*`` asks as the peer): SPACE_WRITE, SPACE_TAKE and
    SPACE_READ from the index, KEY_HOLDER as read on a space the book names, an operation the book names
    from the roles' ``op`` permissions, and anything else from ``fallback(agent, operation, scope)`` (the
    group's other authorizer; permissive when absent, as the membership authorizer is)."""
    s = scope or ""
    fallback = fallback or (lambda a, o, sc: True)
    if index.is_officer(agent, now_ms):
        return True
    if operation in ("SPACE_WRITE", "SPACE_TAKE", "SPACE_READ"):
        if not s:
            return fallback(agent, operation, s)
        verb = WRITE if operation == "SPACE_WRITE" else TAKE if operation == "SPACE_TAKE" else READ
        return (index.judge(agent, verb, s, None, False, {}, now_ms).permitted
                or (verb != READ and index.judge(agent, verb, s, None, True, {}, now_ms).permitted))
    if operation == "KEY_HOLDER":
        book = index.book(now_ms)
        if s and book is not None and s in book.spaces:
            return index.judge(agent, READ, s, None, False, {}, now_ms).permitted
    named = index.judge_operation(agent, operation, s, now_ms)
    if named is not None:
        return named
    return fallback(agent, operation, s)


# ------------------------------------------------------------------ delegations (JoinCredentials.provenDelegation)

def proven_delegation(credential, candidate: str, group: str, founder: str) -> ProvedDelegation | None:
    """The delegation a delegated credential proves for its holder (AZ-J-09, D25), whatever its expiry: the
    delegation names the group and verifies under the key that signed it, and its invite key signed the
    candidate. The signer is None for the founder's own delegations, else its key as hex. None when the
    credential is no such credential."""
    if not isinstance(credential, str) or not credential.strip().startswith(social.DELEGATED_PREFIX):
        return None
    try:
        parsed = social.decode_delegated(credential.strip())
        d = parsed["delegation"]
        if (len(d["founderKey"]) != 32 or len(d["inviteKey"]) != 32 or d["group"] != group):
            return None
        view = cbor.dumps(social.delegation_view(d["inviteKey"], d["group"], d["notAfterMillis"], d["label"]))
        if not Identity.verify(d["founderKey"], view, d["signature"]):
            return None
        if not Identity.verify(d["inviteKey"], cbor.dumps(social.credential_view(candidate, group)),
                               parsed["signature"]):
            return None
        digest = social.delegation_hash(credential)
    except (ValueError, KeyError, TypeError):
        return None
    signer = None if derive_id(d["founderKey"]) == founder else bytes(d["founderKey"]).hex()
    return ProvedDelegation(delegation_subject(digest), int(d["notAfterMillis"]), signer)


def delegation_digest(credential: str) -> bytes | None:
    try:
        return social.delegation_hash(credential)
    except (ValueError, KeyError, TypeError):
        return None


# ------------------------------------------------------------------ the binding of a peer (GroupWarrants)

#: The most refused states and claims a replica keeps to judge again when its warrants move.
REFUSED_KEPT = 8192


class Warrants:
    """One Peer's binding to its warranted group (Java's GroupWarrants, AZ-G-07): it advertises
    ``wire.authz=1``, carries this peer's grants under ``aspace:roles``, reads every member's hint and the
    delegations its credentials prove (``aspace:join`` and any further ``credential_hints``, D25), feeds the
    ``warrants`` space into the index, judges every inbound state and claim per entry (D27 included), refuses
    a local act the role book would refuse before it is sent, and judges refused entries again whenever the
    warrants move. Built by ``Peer.enable_warrants``."""

    def __init__(self, peer, grants=(), credential_hints=()):
        self.peer = peer
        mine = []
        for g in grants or ():
            # a person: grant never rides the roles hint (srad/person-subject.md decision 3)
            if g.verifies() and g not in mine and not is_person_subject(g.subject):
                mine.append(g)
        mine.sort(key=RoleGrant.newest_key, reverse=True)
        self.sourced = mine
        keys = [social.HINT_KEY]
        for key in credential_hints or ():
            if isinstance(key, str) and key.strip() and key.strip() not in keys:
                keys.append(key.strip())
        self.credential_hints = tuple(keys)
        self._index: WarrantsIndex | None = None
        self.admission: Admission | None = None
        self._lock = threading.RLock()
        self._pending = False
        self._drain_lock = threading.Lock()
        self._published: str | None = None
        self._own_credentials: tuple = ()
        self._refused: dict = {}
        self._acked: dict[str, set] = {}
        self._names: dict[str, str] = {}
        self._waiting: dict[str, list] = {}
        self.refused_judged_again = 0
        self.claims_held_pending = 0
        self.claims_judged_late = 0
        peer.wire_hints[AUTHZ_HINT] = AUTHZ_HINT_VALUE
        carried = fit_hint([g for g in mine if g.group == peer.group])
        if carried:
            self._published = hint(carried)
            peer.resource_hints[ROLES_HINT] = self._published

    # ---------------------------------------------------------------- the index

    @property
    def index(self) -> WarrantsIndex | None:
        """The group's index, built once the founder is known (a configured founder or a verified founding)."""
        if self._index is None:
            founder = self.peer._founder()
            if not founder:
                return None
            with self._lock:
                if self._index is None:
                    index = WarrantsIndex(self.peer.group, founder, self.peer.revocations.peer_revoked)
                    index.on_change(self._moved)
                    self.admission = Admission(index)
                    self._index = index
                    now = self.peer._now_ms()
                    index.offer_hint([g for g in self.sourced if g.group == self.peer.group], now)
                    for member, ad in list(self.peer.members.items()):
                        if ad:
                            self.on_hints(member, ad.get("resourceHints") or {})
                    self._prove_own(force=True)
                    for dto in list(self.peer.states.values()):
                        self._offer_held(dto, now)
        return self._index

    def _moved(self) -> None:
        self._pending = True

    def _offer_held(self, dto: dict, now: int) -> None:
        record = dto.get("record") or {}
        if record.get("spaceId") != self._warrants_id() or record.get("type") not in (BOOK_TYPE, GRANT_TYPE):
            return
        value = self._record_value(dto)
        if isinstance(value, RoleBook) and value.issuer == _split_agent(str(record.get("issuer")))[0]:
            self._index.offer_book(value, now)
        elif isinstance(value, RoleGrant) and value.issuer == _split_agent(str(record.get("issuer")))[0]:
            self._index.offer_grant(value, now)

    def _record_value(self, dto: dict):
        record = dto.get("record") or {}
        raw = self.peer.payload_of(dto, fetch=True)
        if raw is None:
            return None
        try:
            return RoleBook.read(raw) if record.get("type") == BOOK_TYPE else RoleGrant.read(raw)
        except WarrantsError:
            return None

    # ---------------------------------------------------------------- spaces by id

    def _warrants_id(self) -> str:
        return self.space_id(SPACE)

    def space_id(self, name: str) -> str:
        from .identity import space_id_local
        sid = space_id_local(f"{self.peer.group}/{name}")
        self._names[sid] = name
        return sid

    def learn(self, name: str) -> None:
        """Names a space this peer uses, so an entry of it is judged under its name."""
        self.space_id(name)

    def name_of(self, space_id) -> str:
        """The space's name for a judgement; a space known only by its id is ``Unnamed`` (default posture, and
        only ``*`` permissions cover it)."""
        name = self._names.get(space_id)
        if name is not None:
            return name
        candidates = {SPACE, *getattr(self.peer, "_pulled_spaces", ())}
        index = self._index
        book = index.book(self.peer._now_ms()) if index is not None else None
        if book is not None:
            candidates.update(book.spaces)
            for role in book.roles.values():
                candidates.update(p.space for p in role.grants if p.space and p.space != EVERY_SPACE)
        for name in candidates:
            if self.space_id(name) == space_id:
                return name
        return Unnamed(str(space_id))

    # ---------------------------------------------------------------- hints

    def on_hints(self, peer_id: str, hints: dict) -> None:
        """A member's hints: its grants, and the delegations its credentials prove (AZ-J-01, J-04, J-09)."""
        index = self.index
        if index is None:
            return
        now = self.peer._now_ms()
        roles = hints.get(ROLES_HINT)
        if roles is not None:
            try:
                index.offer_hint(read_hint(roles), now)
            except WarrantsError as e:
                LOG.debug("a roles hint from %s does not read: %s", peer_id, e)
        index.prove_delegations(peer_id, self._delegations_of(peer_id, [hints.get(k) for k in self.credential_hints]),
                                now)

    def _delegations_of(self, peer_id: str, credentials) -> list:
        out = []
        founder = self._index.founder
        for credential in credentials:
            proof = proven_delegation(credential, peer_id, self.peer.group, founder)
            if proof is None:
                continue
            digest = delegation_digest(credential)
            if digest is not None and self.peer.revocations.join_credential_revoked(digest):
                continue
            out.append(proof)
        return out

    def _prove_own(self, force: bool = False) -> None:
        credentials = tuple(self.peer.resource_hints.get(k) for k in self.credential_hints)
        if not force and credentials == self._own_credentials:
            return
        self._own_credentials = credentials
        self._index.prove_delegations(self.peer.identity.peer_id,
                                      self._delegations_of(self.peer.identity.peer_id, credentials),
                                      self.peer._now_ms())

    def _republish(self) -> None:
        """This peer's hint: its newest grants not read from the space, at most four within 2 KiB (AZ-J-01)."""
        index, peer = self._index, self.peer
        now = peer._now_ms()
        me = peer.identity.peer_id
        mine = index.subjects_of(f"{me}/{PEER_ASKS}", now)
        agent_prefix = f"{AGENT_PREFIX}{me}/"
        grants = [g for subject, g in index.grants(now).items()
                  if (subject in mine or subject.startswith(agent_prefix)) and not index.held_in_space(g)]
        for g in self.sourced:
            if g.group != peer.group or g in grants or index.held_in_space(g):
                continue
            counted = index.grant(g.subject, now)
            if counted is None or g.newest_key() >= counted.newest_key():
                grants.append(g)

        def order(g):
            rank = 0 if g.subject.startswith(PEER_PREFIX) else 1 if g.subject.startswith(DELEGATION_PREFIX) else 2
            return rank
        grants.sort(key=RoleGrant.newest_key, reverse=True)
        grants.sort(key=order)
        carried = fit_hint(grants)
        value = hint(carried) if carried else None
        if value != self._published:
            self._published = value
            if value is None:
                peer.resource_hints.pop(ROLES_HINT, None)
            else:
                peer.resource_hints[ROLES_HINT] = value
            if getattr(peer, "_running", False) and getattr(peer, "_socket", None) is not None:
                peer.introduce()

    @property
    def published_hint(self) -> str | None:
        return self._published

    # ---------------------------------------------------------------- judging inbound

    def admits_state(self, dto: dict, record: dict) -> bool:
        """Java's admitsState: a new entry needs its issuer admitted to WRITE, a renewal (a later lease) the
        issuer again, a completion of a held entry the claim holder admitted to TAKE on the entry as held; a
        known state or a withdrawal is no privilege. A refusal is kept to be judged again."""
        index = self.index
        peer = self.peer
        entry_id = record.get("entryId")
        actor, scope, judged = record.get("issuer"), "WRITE", record
        # D65: the act's own time, a new entry's write stamp; a completion's and a renewal's below
        act_ms = _stamp_physical(record.get("issued"))
        local = peer.states.get(entry_id)
        if local is not None:
            if dto.get("completed") and not local.get("completed"):
                claim = peer._claim_of(entry_id)
                if claim is None:
                    return False
                actor, scope, judged = claim.get("holder"), "TAKE", local.get("record") or record
                act_ms = _stamp_physical(claim.get("stamp"))
            elif dto.get("completed") or _stamp_le(dto.get("leaseStamp"), local.get("leaseStamp")):
                return True
            else:
                # a renewal: the issuer must still be admitted to write, at the renewal's lease stamp
                act_ms = _stamp_physical(dto.get("leaseStamp"))
        if index is None:
            self._keep(("e", entry_id, id(dto)), ("state", dto))
            return False
        space = self.name_of(judged.get("spaceId"))
        value_dto = dto if judged is record else local
        admitted, _strikes, _explain = self.admission.admits_entry(
            str(actor), scope, space, judged.get("type"), judged.get("issuer"), judged.get("tags") or {},
            lambda: self._record_value(value_dto), peer._now_ms(), act_ms)
        if not admitted:
            self._keep(("e", entry_id, wire_state_key(dto)), ("state", dto))
        return admitted

    def waits_for_entry(self, entry_id: str) -> bool:
        """Whether a claim on the entry must wait for its record (D50): this replica holds no record of it."""
        return not ((self.peer.states.get(entry_id) or {}).get("record"))

    def hold_claim(self, entry_id: str, signed: dict) -> None:
        """Keeps a claim on an entry this replica does not hold, to be judged when its record arrives (D50):
        at most four claims an entry and REFUSED_KEPT entries, the eldest let go first."""
        with self._lock:
            waiting = self._waiting.setdefault(entry_id, [])
            if any(c.get("claim") == signed.get("claim") for c in waiting):
                return
            if len(waiting) >= 4:
                waiting.pop(0)
            waiting.append(signed)
            self.claims_held_pending += 1
            while len(self._waiting) > REFUSED_KEPT:
                del self._waiting[next(iter(self._waiting))]

    def has_waiting(self, entry_id: str) -> bool:
        return entry_id in self._waiting

    def take_waiting(self, entry_id: str) -> list:
        """The claims that waited for an entry's record, forgotten here (D50)."""
        with self._lock:
            waiting = self._waiting.pop(entry_id, [])
            self.claims_judged_late += len(waiting)
            return waiting

    @property
    def claims_pending(self) -> int:
        """How many entries have claims waiting for their record now (D50)."""
        return len(self._waiting)

    def forget_acknowledged(self, space_id, line: str) -> None:
        if isinstance(space_id, str):
            self._acked.get(space_id, set()).discard(line)

    def admits_claim(self, entry_id: str, signed: dict, arriving: dict | None = None) -> bool:
        """A claim needs its holder admitted to TAKE on the entry as held here or, when no record is held yet,
        as ``arriving`` carries it: the verified state whose record is merging now (D50). A claim on an entry
        whose record is neither held nor arriving waits for it (``waits_for_entry``, ``hold_claim``)."""
        index = self.index
        claim = signed.get("claim") or {}
        if index is None:
            self._keep(("c", entry_id, id(signed)), ("claim", entry_id, signed))
            return False
        held = self.peer.states.get(entry_id)
        if not (held or {}).get("record") and arriving is not None:
            held = arriving
        record = (held or {}).get("record") or {}
        space = self.name_of(record.get("spaceId") if record else claim.get("spaceId"))
        admitted, _s, _e = self.admission.admits_entry(
            str(claim.get("holder")), "TAKE", space, record.get("type"), record.get("issuer"),
            record.get("tags") or {}, lambda: self._record_value(held) if held else None, self.peer._now_ms(),
            _stamp_physical(claim.get("stamp")))  # D65: the claim's own time
        if not admitted:
            self._keep(("c", entry_id, hashlib.sha256(cbor.dumps(claim)).hexdigest()), ("claim", entry_id, signed))
        return admitted

    def admits_displaced_completion(self, signed: dict, record: dict) -> bool:
        """Whether a displaced holder's completion is evidence for the second rule of SPEC §7.4 under §7.5a (Java's
        ``ReplicatedSpace.noteOutbidCompletion``): the holder of the displaced claim ``signed`` admitted to TAKE the
        entry ``record`` names, as held here, at the displaced claim's own stamp (D65). A refusal is counted by the
        judge and kept nowhere: the completion stays dropped either way, and a later offer is judged again."""
        index = self.index
        if index is None or not record:
            return False
        claim = signed.get("claim") or {}
        held = self.peer.states.get(record.get("entryId"))
        admitted, _s, _e = self.admission.admits_entry(
            str(claim.get("holder")), "TAKE", self.name_of(record.get("spaceId")), record.get("type"),
            record.get("issuer"), record.get("tags") or {}, lambda: self._record_value(held) if held else None,
            self.peer._now_ms(), _stamp_physical(claim.get("stamp")))
        return admitted

    def note_acknowledged(self, space_id, line: str) -> None:
        if isinstance(space_id, str):
            self._acked.setdefault(space_id, set()).add(line)

    def _keep(self, key, item) -> None:
        with self._lock:
            self._refused.pop(key, None)
            self._refused[key] = item
            while len(self._refused) > REFUSED_KEPT:
                del self._refused[next(iter(self._refused))]

    def drain(self) -> None:
        """After the warrants moved: republish this peer's hint, forget the refusal acknowledgements, judge
        every refused state and claim again (AZ-J-07, D27), and pull the spaces this peer follows, so a
        partner offers what it refused again. Runs once per move, never inside itself."""
        index = self.index
        if index is None:
            return
        self._prove_own()
        while self._pending:
            # one drain at a time: a caller's thread and the reader's may both fold, and a fold inside a drain
            # (judging a refused entry again) leaves the move to the drain already running
            if not self._drain_lock.acquire(blocking=False):
                return
            try:
                self._pending = False
                self._republish()
                with self._lock:
                    refused = list(self._refused.values())
                    self._refused.clear()
                    acked, self._acked = self._acked, {}
                for space_id, lines in acked.items():
                    acks = self.peer._acks.get(space_id) or {}
                    for line in lines:
                        acks.pop(line, None)
                for item in refused:
                    self.refused_judged_again += 1
                    if item[0] == "state":
                        self.peer._fold(item[1])
                    else:
                        self.peer._fold_claim(item[1], item[2])
                if refused and getattr(self.peer, "_running", False):
                    for space in list(getattr(self.peer, "_pulled_spaces", ())):
                        self.peer.pull_space(space)
                serving_moved = getattr(self.peer, "_serving_moved", None)
                if serving_moved is not None:
                    serving_moved()  # D29: each member newly served gets a targeted round
            finally:
                self._drain_lock.release()

    # ---------------------------------------------------------------- local checks (AZ-E-01)

    def _refuse(self, agent: str, operation: str, space: str, explain: str):
        raise SpaceAdmissionError(f"agent {agent} is not admitted to {operation} on space '{space}': {explain}")

    def _unknown(self, agent: str, operation: str, space: str):
        self._refuse(agent, operation, space, "the founder of this warranted group is not known yet, so no role "
                     "book can count (a warranted group needs a signed founding)")

    def require_write(self, agent: str, space: str, kind: str, tags: dict | None, value: dict | None = None) -> None:
        """Refuses, before anything is sent, a write the role book would refuse (AZ-E-01)."""
        self.learn(space)
        index = self.index
        if index is None:
            self._unknown(agent, "write", space)
        now = self.peer._now_ms()

        def value_of():
            if value is None:
                return None
            try:
                return (RoleBook.from_map(value) if kind == BOOK_TYPE else RoleGrant.from_map(value))
            except WarrantsError:
                return None
        admitted, _s, explain = self.admission.admits_entry(agent, "WRITE", space, kind, agent, tags or {},
                                                            value_of, now)
        if not admitted:
            self._refuse(agent, "write", space, explain)

    def require_entry(self, agent: str, scope: str, dto: dict, operation: str) -> None:
        """Refuses a local take's completion or a renewal of one entry the role book would refuse."""
        record = dto.get("record") or {}
        space = self.name_of(record.get("spaceId"))
        index = self.index
        if index is None:
            self._unknown(agent, operation, space)
        admitted, _s, explain = self.admission.admits_entry(
            agent, scope, space, record.get("type"), record.get("issuer"), record.get("tags") or {},
            lambda: self._record_value(dto), self.peer._now_ms())
        if not admitted:
            self._refuse(agent, operation, space, explain)

    def require_take(self, agent: str, space: str) -> None:
        """A local take fails at once only when the agent has no take right in the space at all."""
        self.learn(space)
        index = self.index
        if index is None:
            self._unknown(agent, "take", space)
        now = self.peer._now_ms()
        if not self.admission.admits(agent, "TAKE", space, now):
            self._refuse(agent, "take", space, self.admission.explain(agent, "TAKE", space, now))

    def may_take(self, agent: str, dto: dict) -> bool:
        """Whether a take candidate is one the agent may take (an entry it may not is no candidate)."""
        index = self.index
        if index is None:
            return False
        record = dto.get("record") or {}
        space = self.name_of(record.get("spaceId"))
        own = record.get("issuer") == agent
        return index.judge(agent, TAKE, space, record.get("type"), own, record.get("tags") or {},
                           self.peer._now_ms()).permitted

    # ---------------------------------------------------------------- the Warrants view (AZ-J-03)

    def _agent(self, agent: str | None) -> str:
        return agent or f"{self.peer.identity.peer_id}/{PEER_ASKS}"

    def roles(self, agent: str | None = None) -> set:
        index = self.index
        return set() if index is None else index.roles(self._agent(agent), self.peer._now_ms())

    def permits(self, verb: str, space: str, kind: str | None = None, own: bool = False,
                agent: str | None = None) -> bool:
        index = self.index
        return index is not None and index.judge(self._agent(agent), verb, space, kind, own, {},
                                                 self.peer._now_ms()).permitted

    def explain(self, verb: str, space: str, kind: str | None = None, own: bool = False,
                agent: str | None = None) -> str:
        index = self.index
        if index is None:
            return "the founder of this warranted group is not known yet"
        return index.judge(self._agent(agent), verb, space, kind, own, {}, self.peer._now_ms()).explain

    def may_read(self, space: str, agent: str | None = None) -> bool:
        """SPACE_READ: whether the agent may read the space now; closed until the book arrives (D27)."""
        index = self.index
        return index is not None and self.admission.admits_read(self._agent(agent), space, self.peer._now_ms())

    def authorize(self, operation: str, scope: str | None = None, agent: str | None = None, fallback=None) -> bool:
        """The group's Authorizer answered from the warrants (WarrantsAuthorizer)."""
        index = self.index
        return index is not None and authorize(index, self._agent(agent), operation, scope, self.peer._now_ms(),
                                               fallback)

    def posture(self, space: str) -> str:
        index = self.index
        return CLOSED if index is None else self.admission.posture(space, self.peer._now_ms())

    # ---------------------------------------------------------------- read secrecy (D29)

    def gated(self, space) -> bool:
        """Whether a space's serving may vary by member here (D29): a ``closed`` space, every space but
        ``warrants`` while the founder is unknown or before the book (D27). Every other space is served ``FULL``
        to every member, as before."""
        return space != SPACE and self.posture(space) == CLOSED

    def serving(self, space, member: str | None) -> str:
        """How this peer serves a space to a member now (Java's ``ReplicatedSpace.servingTo``); a member not yet
        known (a seed whose PeerID this link has not learned) is judged a peer that reads nothing."""
        if space == SPACE:
            return Serving.FULL
        index = self.index
        if index is None:
            return Serving.NONE  # the founder is unknown: no book can count, so nobody but the founder reads
        return self.admission.serving(space, self.peer.identity.peer_id, member or "", self.peer._now_ms())

    def drop_box(self, space) -> bool:
        """Whether this peer's replica of the space is a drop box now (D29b)."""
        index = self.index
        return index is not None and self.admission.drop_box(space, self.peer.identity.peer_id,
                                                             self.peer._now_ms())

    def refuses_attach(self, space) -> str | None:
        """The refusal of attaching a closed space this peer neither reads nor writes (AZ-E-04), or None."""
        self.learn(space)
        index = self.index
        if index is None:
            return None
        return self.admission.refuses_attach(space, self.peer.identity.peer_id, self.peer._now_ms())

    def reads_all(self, agent: str, space) -> bool:
        """D29h: whether the agent reads every entry of the space."""
        index = self.index
        if index is None:
            return space == SPACE
        return self.admission.reads_all(agent, space, self.peer._now_ms())

    def readable(self, agent: str, space, operation: str = "read"):
        """D29h (SPEC §7.5a *Read secrecy*): the judgement of one agent's local read of a space, as Java's
        ``ReplicatedSpace.readable``: None when the agent reads every entry; else the test of each held state (a
        callable over the state). An agent that may read no entry of the space and holds no entry of its own there
        is refused at once, naming what it needs, and the refusal is counted. D44: an agent always reads the
        entries it issued itself, so one that holds an entry of its own reads those, as this replica holds them."""
        self.learn(space)
        index = self.index
        if index is None:
            if space == SPACE:
                return None
            self._unknown(agent, operation, space)
        now = self.peer._now_ms()
        if self.admission.reads_all(agent, space, now):
            return None
        if not self._issued_any(agent, space, now) and not self.admission.reads_any(agent, space, now):
            self._refuse(agent, operation, space, self.admission.explain_read(agent, space, now))
        return lambda dto: self.reads_entry(agent, dto)

    def _issued_any(self, agent: str, space, now_ms: int) -> bool:
        """D44: whether this peer holds a live entry of the space the agent issued itself."""
        from .peer import lease_of, present
        for dto in list(self.peer.states.values()):
            record = dto.get("record") or {}
            if (record.get("issuer") == agent and present(dto)
                    and int(lease_of(dto).get("expiresAtMillis", 0)) > now_ms
                    and self.name_of(record.get("spaceId")) == space):
                return True
        return False

    def reads_entry(self, agent: str, dto: dict) -> bool:
        """D29h, per entry: whether the agent may read the entry this state is of."""
        index = self.index
        record = dto.get("record") or {}
        space = self.name_of(record.get("spaceId"))
        if index is None:
            return space == SPACE
        return self.admission.admits_read_entry(agent, space, record.get("type"), record.get("issuer"),
                                                self.peer._now_ms())

    def officers(self) -> list:
        index = self.index
        return [] if index is None else index.officers(self.peer._now_ms())

    def book(self) -> RoleBook | None:
        index = self.index
        return None if index is None else index.book(self.peer._now_ms())

    def on_change(self, listener: Callable[[], None]):
        index = self.index
        if index is None:
            raise ValueError("the founder of this warranted group is not known yet")
        return index.on_change(listener)

    # ---------------------------------------------------------------- writing (officers and stewards)

    def write_book(self, default: str = GUARDED, officers=(), roles: dict | None = None, spaces: dict | None = None,
                   delegation_keys=None, agent_name: str = "python") -> RoleBook:
        """Signs a book with this peer's key and writes it into ``warrants`` under the 365-day lease, as the
        counted book's version plus one."""
        index = self.index
        if index is None:
            self._unknown(self.peer.identity.agent(agent_name), "write", SPACE)
        now = self.peer._now_ms()
        book = new_book(self.peer.identity, self.peer.group, index.book_version(now) + 1, now, default, officers,
                        roles, spaces, delegation_keys)
        self.peer.write_entry(SPACE, BOOK_TYPE, book.to_map(), agent_name=agent_name, lease_millis=BOOK_LEASE_MILLIS)
        return book

    def sign_grant(self, subject: str, roles, lifetime_ms: int = DEFAULT_GRANT_LIFETIME_MILLIS) -> RoleGrant:
        """Signs a grant without writing it, for a hint or an invite: the subject's newest version plus one."""
        index = self.index
        if index is None:
            raise ValueError("the founder of this warranted group is not known yet")
        now = self.peer._now_ms()
        counted = index.grant(subject, now)
        return new_grant(self.peer.identity, self.peer.group, subject, roles, now,
                         version=(counted.version if counted else 0) + 1, book=index.book_version(now),
                         lifetime_ms=lifetime_ms)

    def grant(self, subject: str, roles, lifetime_ms: int = DEFAULT_GRANT_LIFETIME_MILLIS,
              agent_name: str = "python") -> RoleGrant:
        """Signs a grant and writes it into ``warrants`` under a lease that ends at its notAfter. A ``person:``
        subject takes custom roles without permissions only (srad/person-subject.md decision 3); no roles revokes,
        and the revocation is kept until the grants it revokes would have expired (``revoke``)."""
        roles = list(roles)
        if is_person_subject(subject):
            self._refuse_permission_bearing(subject, roles)
        if not roles:
            return self._revoke(subject, lifetime_ms, agent_name)
        g = self.sign_grant(subject, roles, lifetime_ms)
        self.peer.write_entry(SPACE, GRANT_TYPE, g.to_map(), agent_name=agent_name,
                              lease_millis=max(1, g.not_after_ms - self.peer._now_ms()))
        return g

    def revoke(self, subject: str, agent_name: str = "python") -> RoleGrant:
        """Revokes a subject's roles for cause: a grant that names no role, which counts for no act (D65), for the
        default 7 days or until the latest grant held for the subject would have expired, whichever is later."""
        return self.grant(subject, (), DEFAULT_GRANT_LIFETIME_MILLIS, agent_name)

    def _revoke(self, subject: str, lifetime_ms: int, agent_name: str) -> RoleGrant:
        """Task 3fd3cc49 (SPEC §7.5a draft, *Revocations*; Java's ``GroupWarrants.revoke``): the revocation's notAfter
        reaches the latest notAfter this replica holds for the subject, within the record's 30-day bound, and its
        entry's lease reaches that instant even past the bound, so a replica that joins later never finds the revoked
        grant alone."""
        index = self.index
        if index is None:
            raise ValueError("the founder of this warranted group is not known yet")
        now = self.peer._now_ms()
        held = index.held_until(subject)
        revoked = now if held is None else held
        life = int(lifetime_ms)
        if revoked - now > life:
            life = min(revoked - now, MAX_GRANT_LIFETIME_MILLIS)
        g = self.sign_grant(subject, (), life)
        kept = max(g.not_after_ms, revoked) - now
        self.peer.write_entry(SPACE, GRANT_TYPE, g.to_map(), agent_name=agent_name, lease_millis=max(1, kept))
        return g

    def _refuse_permission_bearing(self, subject: str, roles) -> None:
        """A ``person:`` grant names custom roles without permissions only (Java's ``refusePermissionBearing``): the
        signer refuses a role the counted book gives permissions. A built-in role is refused by the record itself."""
        index = self.index
        book = None if index is None else index.book(self.peer._now_ms())
        for role in roles:
            custom = None if book is None else book.roles.get(role)
            if custom is not None and custom.grants:
                raise ValueError(f"a person: grant names custom roles without permissions only; {role} carries "
                                 f"{len(custom.grants)} permission(s) in book v{book.version} ({subject})")

    def end(self, subject: str, agent_name: str = "python") -> RoleGrant | None:
        """Ends a subject's roles without disowning its past acts (srad/authorization.md D65; Java's
        ``GroupWarrants.end``): a newer grant naming the same roles, from MAX_GRANT_LIFETIME ago until now. It counts
        for no act from now on, and for every act stamped in its span, so what the party did while it held the roles
        still merges at a replica that hears it late. It is written under a lease of the grant's longest span, so it
        outlives the grant it ends and stays while such acts can arrive. None when the subject has no counted grant
        naming roles; revoke (``revoke``) for cause."""
        index = self.index
        if index is None:
            raise ValueError("the founder of this warranted group is not known yet")
        now = self.peer._now_ms()
        current = index.grant(subject, now)
        if current is None or current.revokes:
            return None
        identity = self.peer.identity
        ended = RoleGrant(self.peer.group, subject, current.roles, index.book_version(now), current.version + 1,
                          f"{int(now)}:0:{identity.peer_id}", instant_text(now - MAX_GRANT_LIFETIME_MILLIS),
                          instant_text(now), identity.peer_id, identity.public_raw).signed(identity)
        self.peer.write_entry(SPACE, GRANT_TYPE, ended.to_map(), agent_name=agent_name,
                              lease_millis=MAX_GRANT_LIFETIME_MILLIS)
        return ended


def _stamp_le(a, b) -> bool:
    try:
        return wire.hlc_tuple(a) <= wire.hlc_tuple(b)
    except (ValueError, TypeError):
        return False


def wire_state_key(dto: dict) -> str:
    from . import digests
    try:
        return digests.state_hash(dto)
    except Exception:  # noqa: BLE001 - a state that does not hash is keyed by identity
        return str(id(dto))
