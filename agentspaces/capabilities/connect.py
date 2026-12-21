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
"""The agent side of the connector protocol (srad/agentspaces-js.md JS-C-14,
the Python twin of Java's ``DataQueryClient`` and ``AssetInvocations`` and of
``@agentspaces/connect``'s ``client.ts``): the ``aspace:cap/data-query``
entries of ``DataQueryEntries.java`` and the ``aspace:cap/asset-invoke``
entries of appendix F as ``@entry`` dataclasses in Java record order, so
``Space.write`` encodes the bytes the Java codec writes (golden
``data_query_cbor``, ``data_result_cbor``, ``asset_change_cbor``,
``asset_invocation_cbor``, ``asset_invocation_result_cbor``); the canonical
query hash; a ``DataQueryClient`` that fetches by asset and parameters
pull-once; and ``invoke``, one operation on an asset through its card. A
result counts only when its issuer is trusted (ASF-009): the connectors the
caller names, or, for an invocation, the card's issuer. Readers drop the
fields they do not know (JS-F-06), so later operation metadata needs no
migration. The connector half, ``ConnectorRuntime`` and ``ConnectorHost``
(which also serves the schema cards of its typed assets), is in ``schemas``.

    client = DataQueryClient(peer, "analyst", trusted_connectors={card["issuer"]})
    fetched = client.fetch("orders", {"region": "eu"}, timeout="30s")
    result = invoke(client.space, card, "reserve", {"sku": "A-1", "qty": "2"})

Typed results (SPEC §6.1a): a query that names ``items``
in ``accepts`` gets ``Item``s whose values keep their types, named by a
``SchemaRef`` to a schema card; ``client.items(card, parameters)`` asks for them
when the card lists ``items`` in its ``results`` access key, and text rows
otherwise, so a mixed fleet degrades to text. ``Fetched.values()`` reads both
forms as dicts. ``canonical_json`` and ``schema_digest`` compute the digest a
schema card names (RFC 8785 canonical JSON, ``sha256:`` hex), and
``verify_bundle`` checks a schema card's optional bundle (``access.root`` on the
content swarm) against it.
"""

from __future__ import annotations

import datetime
import decimal
import hashlib
import json
import threading
import time
import uuid
from dataclasses import dataclass, field

from .. import cbor
from ..identity import derive_id
from ..space import Space, Template, WRITTEN, duration_millis, entry, eq, from_payload

# The schema names the Java SimpleSchemaRegistry gives the records: the binary class name plus #v1.
DATA_QUERY_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$DataQuery#v1"
DATA_RESULT_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$DataResult#v1"
ASSET_CHANGE_TYPE = "ai.badmonkey.agentspaces.connect.DataQueryEntries$AssetChange#v1"
ASSET_INVOCATION_TYPE = "ai.badmonkey.agentspaces.connect.AssetInvocations$AssetInvocation#v1"
ASSET_INVOCATION_RESULT_TYPE = "ai.badmonkey.agentspaces.connect.AssetInvocations$AssetInvocationResult#v1"

# The capability types the cards name in their access map, and the ad type the cards travel as.
DATA_QUERY_CAPABILITY = "aspace:cap/data-query"
ASSET_INVOKE_CAPABILITY = "aspace:cap/asset-invoke"
ASSET_CARD_TYPE = "AssetCard"
DEFAULT_DATA_SPACE = "data"  # DataSpaces.DEFAULT_NAME

ASSET_INVOKE_VERSION = 1  # AssetInvocations.VERSION (appendix F, JS-F-06)
INVOKE_OPS = "invoke-ops"  # the access key listing a card's operations, a comma list

# The error codes an AssetInvocationResult carries when ok is false (appendix F).
INVOKE_ERRORS = ("unknown-operation", "bad-params", "refused-scope", "target-error", "timeout")

# Typed results (SPEC §6.1a): the form an asker names in accepts, the card key that
# lists the forms a provider answers beyond text rows, and the ops of a typed AssetChange.
ITEMS = "items"
RESULTS = "results"
# Choosing a schema (srad/a2ui-remix.md §6.3.6 L4): the accepts entry's prefix and the refusal's code.
SCHEMA_ACCEPT = "schema:"
UNKNOWN_SCHEMA = "unknown-schema"
UPSERT, DELETE = "upsert", "delete"

# Schema cards (SPEC §6.1a): the shape prefix, the access kind and the canonical rendering's media type.
SCHEMA_CARD_SHAPE_PREFIX = "schema:"
SCHEMA_CARD_KIND = "schema"
CANONICAL_SCHEMA = "application/schema+json"


# ------------------------------------------------------------------ entries

def canonical_strings(value: dict | None) -> dict:
    """A string-to-string map as the wire carries it: every value a string, the
    entries in canonical (wire v3) order."""
    return cbor.canonical_map({str(k): str(v) for k, v in (value or {}).items()})


def canonical_hash(asset: str, parameters: dict, accepts=None) -> str:
    """DataQueryEntries.canonicalHash: multibase(sha-256) over the asset name and
    the parameters in sorted key order, so parameter ordering never splits the
    pull-once cache. Keys sort as Java's ``TreeMap<String>`` sorts them, by
    UTF-16 code unit. With result forms in ``accepts`` (SPEC §6.1a) the text gains a
    line feed, ``accepts=``, and the distinct forms sorted and comma-joined; with
    none the hash is exactly the one before typed results."""
    canonical = asset
    for key in sorted(parameters, key=lambda k: str(k).encode("utf-16-be")):
        canonical += f"|{key}={parameters[key]}"
    forms = canonical_accepts(accepts)
    if forms:
        canonical += "\naccepts=" + ",".join(forms)
    return derive_id(canonical.encode("utf-8"))


def canonical_accepts(accepts) -> list:
    """The part of ``accepts`` the hash covers: the distinct non-blank forms, trimmed, in sorted order."""
    return sorted({str(f).strip() for f in (accepts or []) if f is not None and str(f).strip()},
                  key=lambda f: f.encode("utf-16-be"))


def _instant_text(value) -> str | None:
    """An instant as Java's ``Instant.toString`` writes it (UTC, ``Z``, the fraction only when non-zero)."""
    if value is None or isinstance(value, str):
        return value
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            value = value.replace(tzinfo=datetime.timezone.utc)
        value = value.astimezone(datetime.timezone.utc)
        text = value.strftime("%Y-%m-%dT%H:%M:%S")
        if value.microsecond:
            text += ("." + f"{value.microsecond:06d}").rstrip("0")
        return text + "Z"
    raise TypeError(f"not an instant: {value!r}")


def typed_value(value):
    """One value under the value rules of typed results (SPEC §6.1a, TypedValues.java): a
    ``Decimal`` as its plain text, a date or a date-time as RFC 3339 text, maps in canonical
    order with null fields left out, lists with null elements left out, and the rest as is."""
    if value is None or isinstance(value, (str, bool, int, float, bytes)):
        return value
    if isinstance(value, decimal.Decimal):
        return format(value, "f")
    if isinstance(value, datetime.datetime):
        if value.tzinfo is None:
            return value.isoformat()
        return value.isoformat().replace("+00:00", "Z") if value.utcoffset() == datetime.timedelta(0) \
            else value.isoformat()
    if isinstance(value, (datetime.date, datetime.time)):
        return value.isoformat()
    if isinstance(value, dict):
        return cbor.canonical_map({str(k): typed_value(v) for k, v in value.items() if v is not None})
    if isinstance(value, (list, tuple)):
        return [typed_value(v) for v in value if v is not None]
    return str(value)


@entry(DATA_QUERY_TYPE)
@dataclass
class DataQuery:
    """One query awaiting a connector (DataQueryEntries.DataQuery): the canonical
    hash of (asset, parameters), the asset name from the card, the parameters,
    and the asking agent for the audit trail."""
    queryHash: str
    asset: str
    parameters: dict
    requester: str
    accepts: list = field(default_factory=list)

    def __post_init__(self):
        self.parameters = canonical_strings(self.parameters)
        self.accepts = [str(f) for f in (self.accepts or [])]


@dataclass
class SchemaRef:
    """The schema card a typed value follows (DataQueryEntries.SchemaRef): the schema
    IRI, its version, and the digest of its canonical JSON Schema document."""
    iri: str = ""
    version: str = ""
    digest: str = ""

    def __post_init__(self):
        self.iri, self.version, self.digest = self.iri or "", self.version or "", self.digest or ""

    @property
    def shape(self) -> str:
        return f"{SCHEMA_CARD_SHAPE_PREFIX}{self.iri}@{self.version}"


@dataclass
class Item:
    """One typed item (DataQueryEntries.Item): key, revision, the source time (RFC 3339
    text), the tombstone flag, and the value, whose fields keep their types."""
    key: str = ""
    rev: str = ""
    at: str | None = None
    deleted: bool = False
    value: dict = field(default_factory=dict)

    def __post_init__(self):
        self.key, self.rev = self.key or "", self.rev or ""
        self.at = _instant_text(self.at)
        self.deleted = self.deleted is True
        self.value = typed_value(self.value or {})


@dataclass
class Page:
    """The keyset paging of a typed result (DataQueryEntries.Page)."""
    after: str = ""
    more: bool = False
    total: int | None = None

    def __post_init__(self):
        self.after = self.after or ""
        self.more = self.more is True


def _as(cls, value):
    if value is None or isinstance(value, cls):
        return value
    return from_payload(cls, value)


@entry(DATA_RESULT_TYPE)
@dataclass
class DataResult:
    """One answered query, leased for its freshness window
    (DataQueryEntries.DataResult): rows as column-to-value maps, an error
    message when the query failed (None on success), and the connector that
    executed against the source."""
    queryHash: str
    asset: str
    rows: list
    error: str | None
    servedBy: str
    schema: SchemaRef | None = None
    items: list = field(default_factory=list)
    page: Page | None = None
    asOf: str | None = None
    errorCode: str = ""

    def __post_init__(self):
        self.rows = [canonical_strings(row) for row in (self.rows or [])]
        self.schema = _as(SchemaRef, self.schema)
        self.items = [_as(Item, i) for i in (self.items or [])]
        self.page = _as(Page, self.page)
        self.asOf = _instant_text(self.asOf)
        self.errorCode = self.errorCode or ""

    @property
    def typed(self) -> bool:
        """Whether the provider answered with typed items."""
        return self.schema is not None


@entry(ASSET_CHANGE_TYPE)
@dataclass
class AssetChange:
    """One change a materializing provider pushed (DataQueryEntries.AssetChange),
    leased for the asset's freshness window so the lease is the retention
    policy; subscribe with ``Template(AssetChange, where={"asset": name})``."""
    asset: str
    key: str
    row: dict
    servedBy: str
    schema: SchemaRef | None = None
    item: Item | None = None
    op: str = ""

    def __post_init__(self):
        self.row = canonical_strings(self.row)
        self.schema = _as(SchemaRef, self.schema)
        self.item = _as(Item, self.item)
        self.op = self.op or ""


@entry(ASSET_INVOCATION_TYPE)
@dataclass
class AssetInvocation:
    """One operation an agent asks a connector to run (appendix F,
    AssetInvocations.AssetInvocation). ``v`` leads the record on the wire and is
    keyword-only here, defaulting to the current version when a sender omits
    it; ``invocationId`` is minted once by the client and constant across
    retries and takers, so a target deduplicates on it (JS-C-04)."""
    v: int = field(default=ASSET_INVOKE_VERSION, kw_only=True)
    asset: str
    operation: str
    params: dict
    invocationId: str

    def __post_init__(self):
        self.params = canonical_strings(self.params)


@entry(ASSET_INVOCATION_RESULT_TYPE)
@dataclass
class AssetInvocationResult:
    """The connector's answer to an AssetInvocation (appendix F,
    AssetInvocations.AssetInvocationResult), correlated by ``invocationId``.
    When ``ok`` is false, ``error`` is one of ``INVOKE_ERRORS`` and ``result``
    carries ``rule`` (the rule that refused) and ``detail``."""
    v: int = field(default=ASSET_INVOKE_VERSION, kw_only=True)
    invocationId: str
    asset: str
    operation: str
    ok: bool
    result: dict
    error: str | None
    schema: SchemaRef | None = None
    item: Item | None = None

    def __post_init__(self):
        self.ok = self.ok is True
        self.result = canonical_strings(self.result)
        self.schema = _as(SchemaRef, self.schema)
        self.item = _as(Item, self.item)

    @staticmethod
    def refused(invocation: AssetInvocation, error: str, rule: str, detail: str) -> "AssetInvocationResult":
        """An error result naming the rule that refused the invocation."""
        return AssetInvocationResult(invocation.invocationId, invocation.asset, invocation.operation, False,
                                     {"rule": rule, "detail": detail}, error)


# -------------------------------------------------------------------- cards

def asset_cards(peer, asset: str | None = None) -> list[dict]:
    """The live AssetCards the ads stream carried, or only those of one asset."""
    now = peer._now_ms()
    return [e["ad"] for e in list(peer.ads.values())
            if e["type"] == ASSET_CARD_TYPE and e["expires"] > now
            and (asset is None or e["ad"].get("asset") == asset)]


def invoke_ops(card: dict) -> list[str]:
    """AssetInvocations.invokeOps: the operations a card allows, its
    ``invoke-ops`` comma list trimmed, in card order."""
    listed = (card.get("access") or {}).get(INVOKE_OPS) or ""
    return [op.strip() for op in str(listed).split(",") if op.strip()]


def peer_of(issuer: str) -> str:
    """The peer id of an issuer agent id (``<peer>/<name>``)."""
    return str(issuer).split("/", 1)[0]


def answers_items(card: dict) -> bool:
    """Whether a card's ``results`` access key lists typed items."""
    listed = (card.get("access") or {}).get(RESULTS) or ""
    return ITEMS in [form.strip() for form in str(listed).split(",")]


def schema_cards(peer, iri: str | None = None, version: str | None = None) -> list[dict]:
    """The live schema cards the ads stream carried (``access.kind`` ``schema``), or those of one IRI and version."""
    return [c for c in asset_cards(peer)
            if (c.get("access") or {}).get("kind") == SCHEMA_CARD_KIND
            and (iri is None or c["access"].get("iri") == iri)
            and (version is None or c["access"].get("version") == version)]


# ----------------------------------------------------------- schema cards

def _utf16_key(text: str) -> bytes:
    return text.encode("utf-16-be")


def _jcs_number(value) -> str:
    """A number as ECMAScript prints it (RFC 8785 §3.2.2.3)."""
    if isinstance(value, bool):
        raise TypeError("a boolean is no number")
    if isinstance(value, int):
        return str(value)
    if value != value or value in (float("inf"), float("-inf")):
        raise ValueError("JSON holds no NaN or infinity")
    if value == 0:
        return "0"
    sign = "-" if value < 0 else ""
    digits_text, _, exponent_text = repr(abs(float(value))).partition("e")
    whole, _, fraction = digits_text.partition(".")
    digits = (whole + fraction).lstrip("0")
    point = len(whole) + (int(exponent_text) if exponent_text else 0)
    stripped = (whole + fraction)
    point -= len(stripped) - len(stripped.lstrip("0"))
    digits = digits.rstrip("0") or "0"
    k, n = len(digits), point
    if k <= n <= 21:
        return sign + digits + "0" * (n - k)
    if 0 < n <= 21:
        return sign + digits[:n] + "." + digits[n:]
    if -6 < n <= 0:
        return sign + "0." + "0" * (-n) + digits
    e = n - 1
    mantissa = digits[0] + ("." + digits[1:] if k > 1 else "")
    return f"{sign}{mantissa}e{'-' if e < 0 else '+'}{abs(e)}"


def canonical_json(value) -> str:
    """Canonical JSON (RFC 8785), as DataCards.canonicalJson writes it: members sorted by
    the UTF-16 code units of their names, no whitespace, JSON's short escapes and
    ``\\u00xx`` for other control characters, every other character as itself, numbers
    as ECMAScript prints them."""
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (int, float)):
        return _jcs_number(value)
    if isinstance(value, decimal.Decimal):
        return _jcs_number(float(value))
    if isinstance(value, dict):
        return "{" + ",".join(json.dumps(str(k), ensure_ascii=False) + ":" + canonical_json(value[k])
                              for k in sorted(value, key=lambda k: _utf16_key(str(k)))) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonical_json(v) for v in value) + "]"
    raise TypeError(f"no JSON form for {type(value).__name__}")


def schema_digest(schema) -> str:
    """The digest a schema card names: ``sha256:`` and the hex SHA-256 of the canonical
    document's canonical-JSON bytes."""
    return "sha256:" + hashlib.sha256(canonical_json(schema).encode("utf-8")).hexdigest()


def verify_bundle(card: dict, bundle: bytes) -> dict:
    """A schema card's bundle checked against the card (SPEC §6.1a): the canonical document's
    digest must equal ``access.digest``; returns the schema document. ValueError otherwise.

    The helper for a reader that fetches the optional bundle a schema card names in
    ``access.root`` from the content swarm; a schema card served by query is checked by
    ``schemas.SchemaCards`` instead."""
    manifest = json.loads(bundle.decode("utf-8"))
    canonical = (manifest.get("renderings") or {}).get(CANONICAL_SCHEMA) or {}
    schema = json.loads(canonical.get("text", "null"))
    if not isinstance(schema, dict):
        raise ValueError("the bundle holds no canonical schema")
    actual = schema_digest(schema)
    expected = (card.get("access") or {}).get("digest")
    if actual != expected:
        raise ValueError(f"the bundle's canonical document has digest {actual} where the card names {expected}")
    return schema


# ------------------------------------------------------------------ the wait

class _Answer:
    """One awaited entry: set by a watch callback on the reader thread, read by
    the waiter, then re-read from the space between folds so a result whose
    fold landed before the subscription, or whose block arrived late, is found
    (DataQueryClient.await in Java, the read-through loop in TypeScript)."""

    def __init__(self):
        self.value = None
        self.ready = threading.Event()

    def accept(self, value) -> None:
        if not self.ready.is_set():
            self.value = value
            self.ready.set()

    def wait(self, space: Space, read_through, timeout, read):
        """``read()`` is the trusted read of the space; returns the first value
        from either source, or None at the timeout. The space is pulled at most
        once per read-through window and the wait wakes on a fold (JS-V-02)."""
        peer = space.peer
        read_through_seconds = duration_millis(read_through) / 1000
        deadline = time.monotonic() + duration_millis(timeout) / 1000
        while True:
            seen = peer.fold_count
            if self.ready.is_set():
                return self.value
            found = read()
            if found is not None:
                return found
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                return None
            peer.pull_space_paced(space.name, read_through_seconds)
            peer.await_fold(min(read_through_seconds, remaining), since=seen)


# ---------------------------------------------------------------- the client

@dataclass(frozen=True)
class Fetched:
    """One fetch's answer (DataQueryClient.Fetched): the result and whether a
    live space result answered it with no new query. ``writer`` is who wrote
    the result entry, as the space verified it (None for an answer made
    without an entry); ``findings`` are the default check's
    (``SchemaCards.check``), empty when the result held or was not checked."""
    result: DataResult
    from_cache: bool
    writer: str | None = None
    findings: list = field(default_factory=list)

    def items(self) -> list:
        """The typed items, or one item per text row (empty key, the row as its value) when the
        provider answered with text, so a reader of a mixed fleet reads both alike."""
        if self.result.typed:
            return list(self.result.items)
        return [Item("", "", None, False, dict(row)) for row in self.result.rows]

    def values(self) -> list[dict]:
        """Each live item's value as a dict; tombstones are left out."""
        return [item.value for item in self.items() if not item.deleted]


class DataQueryClient:
    """The DataQueryClient of Java: fetch by asset and parameters, pull-once by
    canonical hash. A live result under the hash answers at once and costs the
    source nothing; otherwise a ``DataQuery`` is written and the connector's
    ``DataResult`` awaited. ``trusted_connectors`` names the connector peers
    whose results count (the issuers of their signed AssetCards); empty
    accepts any admitted peer's. ``trust(issuer_peer, asset)`` replaces that
    set with the caller's own rule (the shape of the Java authorizer's
    ``CONNECTOR_SERVE`` check). The counters make the economics observable:
    ``cache_hits`` is money the abstraction returned."""

    def __init__(self, peer, requester: str, data_space: str = DEFAULT_DATA_SPACE, trusted_connectors=(),
                 trust=None, query_lease="1m", read_through="100ms", agent=None, schema_cards=None,
                 check_schemas: bool = True, schema_timeout="5s"):
        self.peer = peer
        self.requester = requester
        self.space = Space(peer, data_space, agent=agent, agent_name=requester)
        trusted = set(trusted_connectors or ())
        self.trust = trust if trust is not None else (lambda issuer_peer, asset: not trusted or issuer_peer in trusted)
        self.query_lease = query_lease
        self.read_through = read_through
        self.cache_hits = 0   # fetches answered by a live space result, with no source execution
        self.queries_sent = 0  # fetches that wrote a query entry for a connector to execute
        # srad/a2ui-remix.md §6.8, Phase C decision 2: typed results read through a card are checked by default
        self.check_schemas = check_schemas
        self.schema_timeout = schema_timeout
        self._schema_cards = schema_cards
        self._schema_lock = threading.Lock()

    @property
    def schema_cards(self):
        """The resolver the default check uses: the one given, else one over this client's peer (its cached
        ads, then the group's), trusting every admitted peer's schema cards, reading each card by query
        through this client, unchecked."""
        with self._schema_lock:
            if self._schema_cards is None:
                from .schemas import PeerCards, SchemaCards, querier_of
                self._schema_cards = SchemaCards(PeerCards(self.peer), querier=querier_of(self, self.schema_timeout))
            return self._schema_cards

    def _trusted(self, issuer: str, result: DataResult, card_issuer: str | None = None) -> bool:
        if card_issuer is not None and peer_of(issuer) != card_issuer:
            return False
        return self.trust(peer_of(issuer), result.asset)

    def _read_trusted(self, template: Template, card_issuer: str | None = None) -> tuple | None:
        """The first trusted live result and its writer."""
        for e in self.space.entries(template, 16):
            if self._trusted(e.issuer, e.value, card_issuer):
                return e.value, e.issuer
        return None

    def fetch(self, asset: str, parameters: dict, timeout="30s", accepts=None,
              card_issuer: str | None = None) -> Fetched | None:
        """Fetches one asset query, pull-once: a trusted live result for the
        canonical hash answers at once; otherwise a query is written and the
        connector's result awaited. None when no connector answered in time.
        ``accepts`` names the result forms the asker reads beyond text rows;
        ``card_issuer`` accepts a result only from that peer."""
        accepts = list(accepts or [])
        query_hash = canonical_hash(asset, parameters, accepts)
        template = Template(DataResult, where={"queryHash": eq(query_hash)})
        live = self._read_trusted(template, card_issuer)
        if live is not None:
            self.cache_hits += 1
            return Fetched(live[0], True, live[1])
        answer = _Answer()

        # Subscribe before writing the query so the answer cannot slip between the write and the
        # wait; the listener applies the same issuer filter.
        def on_event(event):
            if event.kind == WRITTEN and self._trusted(event.entry.issuer, event.entry.value, card_issuer):
                answer.accept((event.entry.value, event.entry.issuer))
        with self.space.watch(template, on_event):
            self.queries_sent += 1
            self.space.write(DataQuery(query_hash, asset, parameters, self.requester, accepts),
                             lease=self.query_lease)
            result = answer.wait(self.space, self.read_through, timeout,
                                 lambda: self._read_trusted(template, card_issuer))
        return None if result is None else Fetched(result[0], False, result[1])

    def items(self, asset, parameters: dict, timeout="30s", schema: "SchemaRef | None" = None,
              check: bool | None = None) -> Fetched | None:
        """Fetches typed items (DataQueryClient.items, SPEC §6.1a). Given a card (a dict), it
        asks for items only when the card lists ``items`` in its ``results`` key, and text rows
        otherwise, and accepts a result only from the card's issuer (SPEC §6.1a).
        Given an asset name, it always asks for items. Read the answer with ``Fetched.items()``
        or ``Fetched.values()``, which read both forms.

        ``schema`` names one of the data card's ``conformsTo`` schemas (srad/a2ui-remix.md §6.3.6
        L4): the query names ``items`` and ``schema:<iri>@<version>`` in ``accepts``, and the
        provider answers in that schema or refuses with the ``errorCode`` ``unknown-schema``.

        A typed answer is checked by default (srad/a2ui-remix.md §6.8, Phase C decision 2) with
        ``SchemaCards.check`` (``schemas.checked``): the result entry's verified writer against the card's
        issuer, the schema against the card's ``conformsTo``, the digest against a verified schema card,
        and each item against the schema (an aggregate's items are not checked as records). A result with
        an ``issuer``, ``not-declared`` or ``digest`` finding is refused: no items, ``errorCode``
        ``untrusted-result``. An item that fails its schema is left out. ``Fetched.findings`` holds what
        was found; ``unresolved`` (no schema card can be read) leaves the result standing. Given an asset
        name there is no data card, so only the digest and the items are checked. ``check=False`` (or the
        client's ``check_schemas=False``) opts out and returns the result as it came."""
        card = asset if isinstance(asset, dict) else None
        if schema is not None:
            from .schemas import accept_schema
            accepts = [ITEMS, accept_schema(schema)]
            if card is not None:
                fetched = self.fetch(str(card["asset"]), parameters, timeout, accepts, str(card["issuer"]))
            else:
                fetched = self.fetch(asset, parameters, timeout, accepts)
        elif card is not None:
            accepts = [ITEMS] if answers_items(card) else []
            fetched = self.fetch(str(card["asset"]), parameters, timeout, accepts, str(card["issuer"]))
        else:
            fetched = self.fetch(asset, parameters, timeout, [ITEMS])
        if fetched is None or not (self.check_schemas if check is None else check):
            return fetched
        if not fetched.result.typed or fetched.result.error:
            return fetched
        from .schemas import checked
        result, findings = checked(self.schema_cards, fetched.result, card, fetched.writer, parameters)
        return Fetched(result, fetched.from_cache, fetched.writer, findings)


def invoke(space: Space, card: dict, operation: str, params: dict, timeout="30s", invocation_id: str | None = None,
           lease="5m", read_through="100ms") -> AssetInvocationResult | None:
    """AssetInvocations.invoke (JS-C-10): writes an ``AssetInvocation`` for the
    card's asset into ``space`` (the connector's task space) and returns the
    ``AssetInvocationResult`` the card's issuer writes for it, or None at the
    timeout. A result from any other peer is ignored (ASF-009). The invocation
    id is minted here and carried in the entry; pass the earlier id as
    ``invocation_id`` to retry an invocation, which reaches the target under
    the same id (JS-C-04) and is answered from the connector's remembered
    result rather than a second run."""
    asset, issuer = str(card["asset"]), str(card["issuer"])
    invocation_id = invocation_id or str(uuid.uuid4())
    template = Template(AssetInvocationResult, where={"invocationId": eq(invocation_id)})

    def from_issuer() -> AssetInvocationResult | None:
        for e in space.entries(template, 16):
            if peer_of(e.issuer) == issuer:
                return e.value
        return None

    answer = _Answer()

    def on_event(event):
        if event.kind == WRITTEN and peer_of(event.entry.issuer) == issuer:
            answer.accept(event.entry.value)
    # Subscribe before writing so the answer cannot slip between the write and the wait; the
    # read-through finds a result that landed before the subscription (a retry of an answered one).
    with space.watch(template, on_event):
        space.write(AssetInvocation(asset, operation, params, invocation_id), lease=lease)
        return answer.wait(space, read_through, timeout, from_issuer)
