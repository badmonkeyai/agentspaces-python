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
"""Data cards and schema cards from Python (SPEC §6.1a; srad/a2ui-remix.md §6.3.5
and §6.3.6 L5), the twin of agentspaces-connect-core's ``DataCard``,
``SchemaCard``, ``SchemaCards`` and ``ConnectorRuntime``:

- ``DataCard``, the view of a data asset's AssetCard: ``conformsTo`` lists zero
  or more schemas, ``<iri>@<version>[#<digest>]``;
- ``SchemaCard``, the view and builder of a schema card, whose id and asset are
  ``schema.<name>@<version>~<issuer>`` and whose digest is ``sha256:`` over the
  canonical document's canonical bytes (RFC 8785 canonical JSON here);
- ``SchemaCards``, the resolver: local first across trusted publishers, the card's
  document read by query from its issuer (or from a bundle), its digest checked,
  cached by digest; the ``conflict``, ``digest``, ``unresolved``, ``issuer``,
  ``not-declared`` and ``schema`` findings; an aggregate's items not checked as
  records;
- ``SchemaServer``, the provider that publishes and answers a source's schema cards
  (the canonical JSON Schema, and the JSON-LD and Malli renderings it derives), and
  ``ConnectorRuntime`` and ``ConnectorHost``, which serve a typed provider's data
  queries (``accepts`` naming ``schema:<iri>@<version>``, ``unknown-schema``) and its
  schema cards beside it.

A Python peer holds the canonical forms JSON Schema, Malli (canonical EDN), Avro (the
Parsing Canonical Form with logical types kept), Iceberg and CSVW (canonical JSON), with
Java's digests and Java's JSON Schema mappings (``schema_forms``, srad/a2ui-remix.md §6.8):
it verifies a card in any of them and checks items through the JSON Schema it maps to, and
a host publishes a ``Schema`` in any of them. A card whose canonical form is Parquet or
Turtle is ``unresolved`` here, as on a Java peer whose classpath lacks the form, and its
data stands unchecked.

    resolver = SchemaCards(PeerCards(peer), querier=querier_of(client))
    resolved = resolver.resolve(fetched.result.schema)
    findings = resolver.check(fetched.result, DataCard.of(card), card["issuer"])
"""

from __future__ import annotations

import datetime
import decimal
import hashlib
import json
import logging
import re
import threading
from dataclasses import dataclass, field
from typing import Callable

from .. import cbor
from ..identity import instant_iso
from ..space import Space, Template, duration_millis, eq, in_
from . import connect, schema_forms
from .connect import (DATA_QUERY_CAPABILITY, DEFAULT_DATA_SPACE, ITEMS, RESULTS, AssetChange, AssetInvocation,
                      AssetInvocationResult, DataQuery, DataResult, Item, Page,
                      SchemaRef, asset_cards, canonical_hash, canonical_json, peer_of, schema_digest)

# ------------------------------------------------------------------ names

CONFORMS_TO = "conformsTo"           # DataQueryEntries.CONFORMS_TO, DCAT's dct:conformsTo
SCHEMA_ACCEPT = connect.SCHEMA_ACCEPT     # DataQueryEntries.SCHEMA_ACCEPT (L4)
UNKNOWN_SCHEMA = connect.UNKNOWN_SCHEMA   # DataQueryEntries.UNKNOWN_SCHEMA

SHAPE_PREFIX = "schema:"
KIND = "schema"
CANONICAL = "application/schema+json"
JSON_LD = "application/ld+json"
MALLI = "application/edn;profile=malli"
EDN = "application/edn"
FORMAT = "format"
QUERY_CAPABILITY = DATA_QUERY_CAPABILITY
FRESHNESS = "P30D"

# the access keys of a schema card (SPEC §6.1a)
ACCESS_KIND, ACCESS_IRI, ACCESS_VERSION, ACCESS_FORM, ACCESS_DIGEST = "kind", "iri", "version", "form", "digest"
ACCESS_QUERY, ACCESS_PARAMETERS, ACCESS_ROOT, ACCESS_SIZE = "query", "parameters", "root", "size"
ACCESS_RENDERINGS, ACCESS_IDENTITY, ACCESS_EXTENDS, ACCESS_SUPERSEDES = "renderings", "identity", "extends", "supersedes"

_PIN = re.compile(r"[a-z0-9-]+:[0-9a-fA-F]+")


def _list(text) -> list[str]:
    """A comma list, blanks dropped (a media type may carry ``;`` but never ``,``)."""
    return [s.strip() for s in str(text or "").split(",") if s.strip()]


def accept_schema(ref: SchemaRef) -> str:
    """The ``accepts`` entry that names a schema: ``schema:<iri>@<version>`` (the digest is not part of it)."""
    return f"{SCHEMA_ACCEPT}{ref.iri}@{ref.version}"


def accepted_schema(accepts) -> SchemaRef | None:
    """DataQuery.acceptedSchema: the one ``schema:<iri>@<version>`` an ``accepts`` list names, with no
    digest, or None. The IRI may hold ``@``: the version follows the last one. ValueError when it names
    two, or one without a version."""
    found = None
    for entry in accepts or []:
        entry = str(entry).strip() if entry is not None else ""
        if not entry.startswith(SCHEMA_ACCEPT):
            continue
        named = entry[len(SCHEMA_ACCEPT):]
        at = named.rfind("@")
        if at <= 0 or at == len(named) - 1:
            raise ValueError(f"accepts names {entry}, which is not schema:<iri>@<version>")
        if found is not None:
            raise ValueError("accepts names two schemas; an asker names at most one")
        found = SchemaRef(named[:at], named[at + 1:], "")
    return found


def text_digest(text: str) -> str:
    """The digest of a rendering's text: ``sha256:`` and the hex SHA-256 of its UTF-8 bytes."""
    return "sha256:" + hashlib.sha256(text.encode("utf-8")).hexdigest()


def version_of(digest: str) -> str:
    """A version from a digest, for a schema that names none: the first 12 hex digits."""
    hex_digits = digest[7:] if digest.startswith("sha256:") else digest
    return hex_digits[:12]


def aggregate(parameters: dict | None) -> bool:
    """Whether a query's parameters ask for an aggregate (``groupBy`` or ``metrics``): its items hold the
    group fields and the metrics, not records of the schema the result names."""
    return bool(parameters) and ("groupBy" in parameters or "metrics" in parameters)


def _ttl_iso(seconds: int) -> str:
    """A whole number of seconds as java.time.Duration prints it (``PT1H``, ``PT15M``, ``PT90S``)."""
    seconds = int(seconds)
    hours, rest = divmod(seconds, 3600)
    minutes, secs = divmod(rest, 60)
    return "PT" + (f"{hours}H" if hours else "") + (f"{minutes}M" if minutes else "") \
        + (f"{secs}S" if secs or seconds == 0 else "")


# ------------------------------------------------------------------ data cards

@dataclass
class DataCard:
    """The view of a data asset's AssetCard (DataCard.java): the schemas its data conforms to and
    whether its provider answers typed items. A card that names no schema is a data card with none."""
    card: dict
    conforms_to: list = field(default_factory=list)
    typed: bool = False

    @staticmethod
    def of(card: dict) -> "DataCard":
        access = card.get("access") or {}
        return DataCard(card, DataCard.parse(access.get(CONFORMS_TO, "")), connect.answers_items(card))

    @staticmethod
    def parse(text) -> list[SchemaRef]:
        """Parses a ``conformsTo`` list: comma separated ``<iri>@<version>[#<digest>]``; a pin is the last
        ``#`` followed by ``<alg>:<hex>``, so an IRI may hold ``#``. An entry without a version keeps an
        empty one."""
        out = []
        for raw in str(text or "").split(","):
            entry = raw.strip()
            if not entry:
                continue
            digest = ""
            hash_at = entry.rfind("#")
            if hash_at > 0 and _PIN.fullmatch(entry[hash_at + 1:]):
                digest, entry = entry[hash_at + 1:], entry[:hash_at]
            iri, version = entry, ""
            at = entry.rfind("@")
            if 0 < at < len(entry) - 1 and "/" not in entry[at:] and ":" not in entry[at:]:
                iri, version = entry[:at], entry[at + 1:]
            out.append(SchemaRef(iri, version, digest))
        return out

    @staticmethod
    def format(refs) -> str:
        """References as a ``conformsTo`` list, each pinned when it carries a digest."""
        return ",".join(r.iri + (f"@{r.version}" if r.version else "") + (f"#{r.digest}" if r.digest else "")
                        for r in refs)

    @staticmethod
    def declare(access: dict, conforms_to=()) -> dict:
        """Writes a typed asset's keys into the access map of the card a provider builds:
        ``results=items``, and ``conformsTo`` when it names any schema. Returns the map."""
        access[RESULTS] = ITEMS
        named = [r for r in (conforms_to or []) if r.iri]
        if named:
            access[CONFORMS_TO] = DataCard.format(named)
        return access

    def declared(self, ref: SchemaRef) -> SchemaRef | None:
        """The reference this card declares for a schema: same IRI and version, and the same digest
        when the card pins one; None when it does not list it."""
        for r in self.conforms_to:
            if r.iri == ref.iri and r.version == ref.version and (not r.digest or r.digest == ref.digest):
                return r
        return None

    def conforms(self, shape: str) -> bool:
        """Whether the card names a schema by its shape, ``<iri>@<version>``."""
        return any(f"{r.iri}@{r.version}" == shape for r in self.conforms_to)


# ------------------------------------------------------------------ schema cards

@dataclass
class SchemaCard:
    """The view of a schema asset's AssetCard (SchemaCard.java), shape ``schema:<iri>@<version>``."""
    card: dict
    iri: str
    version: str
    digest: str
    form: str
    renderings: list
    query: str
    parameters: list
    root: str
    size: int
    identity: list

    @staticmethod
    def of(card: dict | None) -> "SchemaCard | None":
        """The view of a card whose ``access.kind`` is ``schema`` and whose shape is ``schema:...``; None otherwise."""
        if not card:
            return None
        a = card.get("access") or {}
        if a.get(ACCESS_KIND) != KIND or not str(card.get("shape") or "").startswith(SHAPE_PREFIX):
            return None
        try:
            size = int(str(a.get(ACCESS_SIZE, "0")).strip())
        except ValueError:
            size = 0
        return SchemaCard(card, a.get(ACCESS_IRI, ""), a.get(ACCESS_VERSION, ""), a.get(ACCESS_DIGEST, ""),
                          a.get(ACCESS_FORM, CANONICAL), _list(a.get(ACCESS_RENDERINGS)), a.get(ACCESS_QUERY, ""),
                          _list(a.get(ACCESS_PARAMETERS)), a.get(ACCESS_ROOT, ""), size, _list(a.get(ACCESS_IDENTITY)))

    @property
    def ref(self) -> SchemaRef:
        return SchemaRef(self.iri, self.version, self.digest)

    @property
    def served_by_query(self) -> bool:
        return bool(self.query.strip())

    @property
    def bundled(self) -> bool:
        return bool(self.root.strip())

    @staticmethod
    def asset(name: str, version: str, issuer: str) -> str:
        """A schema card's asset name, ``schema.<name>@<version>~<issuer>``: a query reaches its issuer alone,
        and a new version is a new asset."""
        return f"schema.{name}@{version}~{issuer}"

    @staticmethod
    def card_of(group: str, issuer: str, now_ms: int, ttl_seconds: int, name: str, description: str,
                ref: SchemaRef, form: str = CANONICAL, root: str = "", size: int = 0, renderings=(), identity=(),
                query: bool = True, extras: dict | None = None) -> dict:
        """A schema card (SchemaCard.build): id ``aspace://<group>/asset/schema.<name>@<version>~<issuer>``.
        ValueError when it would name neither a query nor a bundle root, since no one could read it."""
        if not query and not root:
            raise ValueError(f"the schema card of {ref.iri}@{ref.version} names neither a query nor a bundle root: "
                             "a publisher that serves neither publishes no schema card")
        access = {"mode": "read-only", ACCESS_KIND: KIND, ACCESS_IRI: ref.iri, ACCESS_VERSION: ref.version,
                  ACCESS_FORM: form, ACCESS_DIGEST: ref.digest}
        if query:
            access.update({ACCESS_QUERY: QUERY_CAPABILITY, ACCESS_PARAMETERS: FORMAT, RESULTS: ITEMS})
        if root:
            access.update({ACCESS_ROOT: root, ACCESS_SIZE: str(size)})
        forms = [form] + [f for f in dict.fromkeys(renderings or ()) if f != form]
        access[ACCESS_RENDERINGS] = ",".join(forms)
        if identity:
            access[ACCESS_IDENTITY] = ",".join(identity)
        for k, v in (extras or {}).items():
            access.setdefault(k, v)
        asset = SchemaCard.asset(name, ref.version, issuer)
        return {"id": f"aspace://{group}/asset/{asset}", "issuer": issuer, "group": group,
                "issued": instant_iso(now_ms - now_ms % 1000), "ttl": _ttl_iso(ttl_seconds), "asset": asset,
                "uri": ref.iri, "description": description or "", "shape": ref.shape, "freshness": FRESHNESS,
                "costHints": cbor.canonical_map({}), "access": connect.canonical_strings(access)}


@dataclass
class Finding:
    """What a reader found wrong (SchemaCards.Finding): ``conflict``, ``digest``, ``issuer``,
    ``not-declared``, ``schema`` or ``unresolved``."""
    kind: str
    iri: str
    version: str
    detail: str
    digests: list = field(default_factory=list)
    key: str = ""


@dataclass
class Resolved:
    """A resolved and verified schema card: the JSON Schema its items are checked against, and the
    renderings at hand (media type to text)."""
    card: SchemaCard
    ref: SchemaRef
    schema: dict
    renderings: dict

    @property
    def checks(self) -> bool:
        return bool(self.schema)


def document_of(items, format: str | None) -> str | None:
    """The document an answer holds: its one item whose ``format`` (or key) is the one asked for."""
    wanted = format or CANONICAL
    for item in items or []:
        value = item.value if isinstance(item, Item) else item.get("value", {})
        key = item.key if isinstance(item, Item) else item.get("key")
        text = value.get("text")
        if isinstance(text, str) and (value.get("format") == wanted or key == wanted):
            return text
    return None


def querier_of(client, timeout="5s") -> Callable[[dict, str], str | None]:
    """SchemaCards.Querier.of: a card's document by a ``DataQuery`` to it, through ``client``, from the
    card's issuer only, one answer per query hash for every reader. The canonical form is asked for
    with no ``format``."""
    def document(card: dict, format: str | None) -> str | None:
        canonical = (card.get("access") or {}).get(ACCESS_FORM, CANONICAL)
        parameters = {} if not format or format == canonical else {FORMAT: format}
        # unchecked: a schema card's answer names the schema it serves, which no data card declares, and
        # checking it would resolve the very card being read
        fetched = client.items(card, parameters, timeout=timeout, check=False)
        if fetched is None or fetched.result.error:
            return None
        return document_of(fetched.result.items, format)
    return document


class PeerCards:
    """Where a Python peer finds cards: the AssetCards its ads stream carried. The Python peer holds
    the group's ads by gossip, so ``remote`` pulls the ads and reads them again."""

    def __init__(self, peer):
        self.peer = peer

    def local(self, shape: str) -> list[dict]:
        return [c for c in asset_cards(self.peer) if c.get("shape") == shape]

    def remote(self, shape: str) -> list[dict]:
        pull = getattr(self.peer, "pull_ads", None)
        if pull is not None:
            pull()
        return self.local(shape)


class SchemaCards:
    """The resolver and checker (SchemaCards.java). ``cards`` has ``local(shape)`` and ``remote(shape)``;
    ``fetcher(root)`` answers a bundle's bytes or None; ``querier(card, format)`` a document's text or
    None; ``findings`` receives each finding; ``trusted_issuer(peer_id)`` says whose cards count."""

    def __init__(self, cards, fetcher=None, querier=None, findings=None, trusted_issuer=None):
        self.cards = cards
        self.fetcher = fetcher or (lambda root: None)
        self.querier = querier or (lambda card, format: None)
        self._sink = findings or (lambda f: None)
        self.trusted_issuer = trusted_issuer or (lambda peer: True)
        self._by_digest: dict[str, Resolved] = {}
        self._renderings: dict[str, str] = {}
        self._reported: set = set()
        self._seen: list[Finding] = []
        self._lock = threading.RLock()

    def findings(self) -> list[Finding]:
        with self._lock:
            return list(self._seen)

    def _report(self, finding: Finding) -> Finding:
        with self._lock:
            self._seen.append(finding)
        self._sink(finding)
        return finding

    # ------------------------------------------------------------ resolving

    def resolve(self, ref: SchemaRef) -> Resolved | None:
        """A reference's verified card: of that IRI and version and, when the reference names one, that
        digest. None (with a finding) when none answers or none verifies."""
        if not ref.digest:
            return self._resolve(ref.iri, ref.version, None)
        cached = self._by_digest.get(_cache_key(ref.iri, ref.version, ref.digest))
        if cached is not None:
            return cached
        return self._resolve(ref.iri, ref.version, ref.digest)

    def _resolve(self, iri: str, version: str, digest: str | None) -> Resolved | None:
        shape = f"{SHAPE_PREFIX}{iri}@{version}"
        sid = f"{iri}@{version}"
        listed = self.cards.local(shape)
        untrusted = self._untrusted(listed, iri, version)
        found = self._candidates(listed, iri, version)
        asked_remote = False
        if not found or (digest is not None and not any(_digest_of(c) == digest for c in found)):
            listed = self.cards.remote(shape)
            untrusted = self._untrusted(listed, iri, version)
            found = self._candidates(listed, iri, version)
            asked_remote = True
        chosen = self._choose(found, iri, version, digest)
        if chosen is None:
            return None
        tried: dict[str, str] = {}
        verified = self._first_verified(chosen, tried)
        if verified is not None:
            return verified
        if not asked_remote:
            # the cache held a card that cannot be read: ask the group before giving up
            listed = self.cards.remote(shape)
            untrusted = max(untrusted, self._untrusted(listed, iri, version))
            more = [c for c in self._candidates(listed, iri, version) if c["id"] not in tried]
            chosen = self._choose(more, iri, version, digest)
            if chosen is None:
                return None
            verified = self._first_verified(chosen, tried)
            if verified is not None:
                return verified
        if not tried:
            detail = f"no schema card answers for {sid}" + ("" if digest is None else f" with digest {digest}")
        else:
            detail = f"no schema card of {sid} could be read; tried {len(tried)} ({', '.join(tried.values())})"
        if untrusted:
            detail += f"; {untrusted} card(s) from issuers this reader does not trust were left out"
        key = f"unresolved:{sid}:{digest or ''}:{sorted(tried)}:{untrusted}"
        if key not in self._reported:
            self._reported.add(key)
            self._report(Finding("unresolved", iri, version, detail, [] if digest is None else [digest]))
        return None

    def _choose(self, found, iri, version, digest):
        """The cards to try: those of the reference's digest, or, with no digest named, all of them unless the
        group publishes the IRI and version under two digests (a conflict, reported once; then None).

        Java's T2 (srad/a2ui-remix.md §10.38): the digests counted are those of the cards live now (the ones
        ``cards`` lists, which lapse with their leases), and only those whose card verifies, judged again on each
        resolve. A conflict clears once the stale card lapses (and is reported again if it returns), and an
        unreadable or forged card of a trusted issuer raises no conflict of its own."""
        sid = f"{iri}@{version}"
        if digest is not None:
            return [c for c in found if _digest_of(c) == digest]
        by_digest: dict[str, list] = {}
        for c in found:
            by_digest.setdefault(_digest_of(c), []).append(c)
        if len(by_digest) <= 1:
            self._clear_conflict(sid)
            return found
        tried: dict[str, str] = {}
        verified: set = set()
        chosen = None
        for d, cards in by_digest.items():
            if self._first_verified(cards, tried) is not None:
                verified.add(d)
                chosen = cards
        if len(verified) > 1:
            key = f"conflict:{sid}:{','.join(sorted(verified))}"
            with self._lock:
                fresh = key not in self._reported
                self._reported.add(key)
            if fresh:
                self._report(Finding("conflict", iri, version,
                                     f"the schema {sid} is published with {len(verified)} digests", sorted(verified)))
            return None
        self._clear_conflict(sid)
        return chosen if chosen is not None else found

    def _clear_conflict(self, sid: str) -> None:
        """A conflict that cleared is reported again if it comes back."""
        with self._lock:
            self._reported = {k for k in self._reported if not k.startswith(f"conflict:{sid}:")}

    def _verified_digests(self, iri: str, version: str) -> set:
        """The digests of the IRI and version that a trusted card live now publishes and verifies (T2): what a
        result's digest is judged against when it resolves to none of them."""
        by_digest: dict[str, list] = {}
        for c in self._candidates(self.cards.local(f"{SHAPE_PREFIX}{iri}@{version}"), iri, version):
            by_digest.setdefault(_digest_of(c), []).append(c)
        tried: dict[str, str] = {}
        return {d for d, cards in by_digest.items() if self._first_verified(cards, tried) is not None}

    def _first_verified(self, chosen, tried):
        for card in chosen:
            if card["id"] in tried:
                continue
            tried[card["id"]] = card["issuer"]
            verified = self.verify(card)
            if verified is not None:
                return verified
        return None

    def _matching(self, cards, iri, version):
        return [c for c in cards if (c.get("access") or {}).get(ACCESS_KIND) == KIND
                and c["access"].get(ACCESS_IRI) == iri and c["access"].get(ACCESS_VERSION) == version]

    def _untrusted(self, cards, iri, version) -> int:
        return sum(1 for c in self._matching(cards, iri, version) if not self.trusted_issuer(c["issuer"]))

    def _candidates(self, cards, iri, version):
        return [c for c in self._matching(cards, iri, version)
                if self.trusted_issuer(c["issuer"]) and _digest_of(c)]

    # ------------------------------------------------------------ verifying

    def verify(self, card: dict) -> Resolved | None:
        """Reads a schema card's canonical document, by query when the card names ``access.query`` (else,
        or when unanswered, from its bundle), and checks it against the card's digest."""
        view = SchemaCard.of(card)
        if view is None:
            self._report(Finding("unresolved", str(card.get("uri", "")), "", f"the card {card.get('id')} is no schema card"))
            return None
        digest, iri, version = view.digest, view.iri, view.version
        # Java's T5: a digest verified for one IRI, version and form is never reused for another
        cached = self._by_digest.get(_cache_key(iri, version, digest))
        if cached is not None and (cached.card.form or CANONICAL) == (view.form or CANONICAL):
            return Resolved(view, cached.ref, cached.schema, cached.renderings)
        if not view.served_by_query and not view.bundled:
            self._report(Finding("unresolved", iri, version, "the schema card names neither a query nor a bundle root",
                                 [digest]))
            return None
        form = view.form or CANONICAL
        if not schema_forms.holds(form):
            # Parquet and Turtle are Java's (§6.3.6 L1, §6.8): a form this reader does not hold cannot be
            # verified here, so the data stands unchecked, as with any card that cannot be read
            self._report(Finding("unresolved", iri, version, f"the schema card's canonical form {form} is not a "
                                 "canonical form this reader holds", [digest]))
            return None
        if form != CANONICAL:
            if not view.served_by_query:
                self._report(Finding("unresolved", iri, version, f"a schema card whose canonical form is {form} is "
                                     "read by query; a bundle carries a JSON Schema canonical form only", [digest]))
                return None
            return self._verify_form(card, view, form)
        if view.served_by_query:
            text = self.querier(card, CANONICAL)
            if text is not None:
                try:
                    schema = parse(text)
                except ValueError as e:
                    self._report(Finding("digest", iri, version,
                                         f"the schema card's answer is not a JSON Schema document: {e}", [digest]))
                    return None
                actual = schema_digest(schema)
                if actual != digest:
                    self._report(Finding("digest", iri, version, f"the queried canonical document has digest {actual} "
                                         f"where the card names {digest}", [digest, actual]))
                    return None
                return self._remember(Resolved(view, view.ref, schema, {CANONICAL: canonical_json(schema)}))
            if not view.bundled:
                self._report(Finding("unresolved", iri, version,
                                     f"the issuer of {card.get('asset')} did not answer its query", [digest]))
                return None
        raw = self.fetcher(view.root)
        if raw is None:
            self._report(Finding("unresolved", iri, version, f"nobody served the bundle {view.root}", [digest]))
            return None
        try:
            manifest = json.loads(bytes(raw).decode("utf-8"))
            files = manifest.get("renderings")
            if not isinstance(files, dict) or not isinstance((files.get(CANONICAL) or {}).get("text"), str):
                raise ValueError("no canonical rendering")
            schema = parse(files[CANONICAL]["text"])
        except (ValueError, AttributeError) as e:
            self._report(Finding("digest", iri, version, f"the bundle {view.root} is not a schema bundle: {e}", [digest]))
            return None
        actual = schema_digest(schema)
        if actual != digest:
            self._report(Finding("digest", iri, version, f"the bundle's canonical document has digest {actual} "
                                 f"where the card names {digest}", [digest, actual]))
            return None
        renderings = {CANONICAL: canonical_json(schema)}
        for name, r in files.items():
            if name == CANONICAL or not isinstance(r, dict) or not isinstance(r.get("text"), str):
                continue
            held = text_digest(r["text"])
            if held == r.get("digest"):
                renderings[name] = r["text"]
            else:
                self._report(Finding("digest", iri, version, f"the rendering {name} has digest {held} where the "
                                     f"manifest names {r.get('digest')}", [str(r.get("digest")), held]))
        return self._remember(Resolved(view, view.ref, schema, renderings))

    def _verify_form(self, card: dict, view: SchemaCard, form: str) -> Resolved | None:
        """A card whose canonical form is not JSON Schema (SchemaCards.verifyForm): read by query, its digest
        taken over the form's canonical bytes, its items checked through the JSON Schema it maps to."""
        digest, iri, version = view.digest, view.iri, view.version
        text = self.querier(card, form)
        if text is None:
            self._report(Finding("unresolved", iri, version, f"the issuer of {card.get('asset')} did not answer its "
                                 "query", [digest]))
            return None
        try:
            actual = schema_forms.digest(form, text)
        except ValueError as e:
            self._report(Finding("digest", iri, version, f"the schema card's answer is not a {form} document: {e}",
                                 [digest]))
            return None
        if actual != digest:
            self._report(Finding("digest", iri, version, f"the queried canonical {form} document has digest {actual} "
                                 f"where the card names {digest}", [digest, actual]))
            return None
        try:
            schema = schema_forms.json_schema(form, text)
        except ValueError as e:
            # the digest holds, but the document says what JSON Schema cannot: the data stands unchecked
            self._report(Finding("unresolved", iri, version, f"the canonical {form} document maps to no JSON Schema, "
                                 f"so its items stand unchecked: {e}", [digest]))
            return None
        renderings = {form: text}
        if schema:
            renderings[CANONICAL] = canonical_json(schema)
        return self._remember(Resolved(view, view.ref, schema, renderings))

    def _remember(self, resolved: Resolved) -> Resolved:
        with self._lock:
            self._by_digest[_cache_key(resolved.ref.iri, resolved.ref.version, resolved.ref.digest)] = resolved
        return resolved

    def rendering(self, resolved: Resolved, format: str | None = None) -> str | None:
        """One rendering of a verified card: one at hand, else by query to the card's issuer, kept by digest."""
        canonical = resolved.card.form or CANONICAL
        wanted = format or canonical
        held = resolved.renderings.get(wanted)
        if held is not None:
            return held
        key = f"{resolved.ref.digest}|{wanted}"
        kept = self._renderings.get(key)
        if kept is not None:
            return kept
        if not resolved.card.served_by_query or wanted not in resolved.card.renderings:
            return None
        text = self.querier(resolved.card.card, wanted)
        if text is not None:
            self._renderings[key] = text
        return text

    # ------------------------------------------------------------ checking

    def check(self, result: DataResult, data_card: "DataCard | dict | None" = None, issuer: str | None = None,
              aggregate: bool = False) -> list[Finding]:
        """Checks a typed result against the schema it names (SchemaCards.check): the result's issuer is
        the data card's (``issuer``); the schema is one the card lists in ``conformsTo``, with the pinned
        digest when it pins one (``not-declared``); its digest is one a trusted card publishes
        (``digest``); each item that fails the schema is a ``schema`` finding naming its key. With no
        trusted card at all the result stands unchecked (``unresolved``). An aggregate's items (``aggregate``)
        are not checked as records."""
        out: list[Finding] = []
        ref = result.schema
        if ref is None:
            return out
        if isinstance(data_card, dict):
            data_card = DataCard.of(data_card)
        if data_card is not None and issuer is not None and peer_of(data_card.card["issuer"]) != peer_of(issuer):
            out.append(self._report(Finding("issuer", ref.iri, ref.version, f"the result came from {issuer}, not the "
                                            f"card's issuer {data_card.card['issuer']}", [ref.digest])))
            return out
        if data_card is not None and data_card.declared(ref) is None:
            out.append(self._report(Finding("not-declared", ref.iri, ref.version,
                                            f"the result names {ref.iri}@{ref.version} ({ref.digest}), which the data "
                                            f"card {data_card.card.get('asset')} does not list in conformsTo "
                                            f"{DataCard.format(data_card.conforms_to)}", [ref.digest])))
            return out
        resolved = self.resolve(ref)
        if resolved is None:
            published = self._verified_digests(ref.iri, ref.version)
            if published and ref.digest not in published:
                out.append(Finding("digest", ref.iri, ref.version, f"no verified schema card has the result's digest "
                                   f"{ref.digest}; the schema is published with {sorted(published)}", [ref.digest]))
            else:
                out.append(Finding("unresolved", ref.iri, ref.version, f"no schema card for {ref.iri}@{ref.version} "
                                   "could be resolved; the result's items stand unchecked against their schema",
                                   [ref.digest]))
            return out
        if not aggregate:
            out.extend(self.check_items(resolved, result.items))
        return out

    def check_items(self, resolved: Resolved, items) -> list[Finding]:
        """A finding per item that fails a verified schema; a form that describes data checks nothing."""
        out = []
        if not resolved.checks:
            return out
        for item in items:
            if item.deleted:
                continue
            problems: list[str] = []
            check_value(resolved.schema, item.value, "", problems)
            if problems:
                out.append(self._report(Finding("schema", resolved.ref.iri, resolved.ref.version, "; ".join(problems),
                                                [resolved.ref.digest], item.key)))
        return out


UNTRUSTED = frozenset({"issuer", "not-declared", "digest"})
"""The finding kinds that make a whole result untrusted (the feed's ``AssetBindings.UNTRUSTED``)."""
UNTRUSTED_RESULT = "untrusted-result"
"""The ``errorCode`` of a result a reader refused (never written to the space)."""


def checked(resolver: "SchemaCards", result: DataResult, card: dict | None, writer: str | None,
            parameters: dict | None = None) -> tuple[DataResult, list]:
    """A typed result as a reader's default check leaves it (srad/a2ui-remix.md §6.8, Phase C decision 2), the rule
    of the feed's ``AssetBindings.checked``: ``SchemaCards.check`` with the result entry's verified writer as the
    issuer, the queried card as the data card, and an aggregate's items not checked as records. A result with an
    ``issuer``, ``not-declared`` or ``digest`` finding is refused whole (no items, ``errorCode`` ``untrusted-result``);
    an item with a ``schema`` finding is left out and the others stand; ``unresolved`` stands. A text-row result, a
    failed one, or one whose writer is not known (an answer made without a space entry) passes as it came.
    Returns the result and the findings."""
    if not result.typed or result.error:
        return result, []
    findings = resolver.check(result, card, writer, aggregate=aggregate(parameters))
    for f in findings:
        if f.kind in UNTRUSTED:
            return DataResult(result.queryHash, result.asset, [], f"the result of {result.asset} does not hold: {f.detail}",
                              result.servedBy, result.schema, [], None, result.asOf, UNTRUSTED_RESULT), findings
    bad = {f.key for f in findings if f.kind == "schema"}
    if not bad:
        return result, findings
    return DataResult(result.queryHash, result.asset, result.rows, result.error, result.servedBy, result.schema,
                      [i for i in result.items if i.key not in bad], result.page, result.asOf,
                      result.errorCode), findings


def _cache_key(iri: str, version: str, digest: str) -> str:
    """The verified cards' cache key: IRI, version and digest (Java's T5)."""
    return f"{iri}@{version}#{digest}"


def _digest_of(card: dict) -> str:
    return (card.get("access") or {}).get(ACCESS_DIGEST, "")


def parse(text: str) -> dict:
    """A schema document from its JSON text; ValueError when it is not a JSON object."""
    try:
        value = json.loads(text)
    except json.JSONDecodeError as e:
        raise ValueError(f"not JSON: {e.msg}") from e
    if not isinstance(value, dict):
        raise ValueError("a schema is a JSON object")
    return value


# ------------------------------------------------------------------ item checks

_TIME = re.compile(r"\d{2}:\d{2}(:\d{2}(\.\d+)?)?([zZ]|[+-]\d{2}:\d{2})?")
_DATE = re.compile(r"\d{4}-\d{2}-\d{2}")
_DATE_TIME = re.compile(r"\d{4}-\d{2}-\d{2}[Tt]\d{2}:\d{2}(:\d{2}(\.\d+)?)?([zZ]|[+-]\d{2}:\d{2})")
_DECIMAL = re.compile(r"[+-]?(\d+(\.\d*)?|\.\d+)([eE][+-]?\d+)?")


def _type_holds(t, v) -> bool:
    if isinstance(t, list):
        return any(_type_holds(x, v) for x in t)
    if t == "string":
        return isinstance(v, str)
    if t == "integer":
        return (isinstance(v, int) and not isinstance(v, bool)) or (isinstance(v, float) and v == v and v.is_integer())
    if t == "number":
        return isinstance(v, (int, float, decimal.Decimal)) and not isinstance(v, bool)
    if t == "boolean":
        return isinstance(v, bool)
    if t == "object":
        return isinstance(v, dict)
    if t == "array":
        return isinstance(v, list)
    if t == "null":
        return v is None
    return True


def _same_value(a, b) -> bool:
    numbers = (int, float, decimal.Decimal)
    if isinstance(a, numbers) and isinstance(b, numbers) and not isinstance(a, bool) and not isinstance(b, bool):
        return decimal.Decimal(str(a)) == decimal.Decimal(str(b))
    return type(a) is type(b) and a == b if isinstance(a, bool) or isinstance(b, bool) else a == b


def _format_holds(fmt: str, text: str) -> bool:
    try:
        if fmt == "date":
            if not _DATE.fullmatch(text):
                return False
            datetime.date.fromisoformat(text)
        elif fmt == "date-time":
            if not _DATE_TIME.fullmatch(text):
                return False
            datetime.datetime.fromisoformat(text.replace("z", "Z"))
        elif fmt == "time":
            if not _TIME.fullmatch(text):
                return False
            datetime.time.fromisoformat(re.sub(r"([zZ]|[+-]\d{2}:\d{2})$", "", text))
        elif fmt == "decimal":
            return bool(_DECIMAL.fullmatch(text))
        return True
    except ValueError:
        return False


def check_value(schema: dict, value, path: str, problems: list) -> None:
    """The JSON Schema subset a reader checks an item against (SchemaCards.Schemas): ``type``,
    ``required``, ``properties``, ``items``, ``enum``, and the formats of the value rules. Anything
    else is not checked, so a check never refuses what the schema allows."""
    t = schema.get("type")
    if t is not None and not _type_holds(t, value):
        problems.append(f"{path or 'the item'} is not {_java_text(t)}")
        return
    choices = schema.get("enum")
    if isinstance(choices, list) and not any(_same_value(c, value) for c in choices):
        problems.append(f"{path or 'the item'} is not one of {_java_text(choices)}")
    fmt = schema.get("format")
    if isinstance(value, str) and isinstance(fmt, str) and not _format_holds(fmt, value):
        problems.append(f"{path} is not a {fmt}: {value}")
    if isinstance(value, dict):
        required = schema.get("required")
        if isinstance(required, list):
            for name in required:
                if str(name) not in value:
                    problems.append(f"{_join(path, str(name))} is required")
        properties = schema.get("properties")
        if isinstance(properties, dict):
            for name, sub in properties.items():
                v = value.get(str(name))
                if v is not None and isinstance(sub, dict):
                    check_value(sub, v, _join(path, str(name)), problems)
    items = schema.get("items")
    if isinstance(value, list) and isinstance(items, dict):
        for i, element in enumerate(value):
            check_value(items, element, f"{path}[{i}]", problems)


def _join(path: str, name: str) -> str:
    return name if not path else f"{path}.{name}"


def _java_text(v) -> str:
    """A value as Java's ``String.valueOf`` prints a list or a string in a finding."""
    if isinstance(v, list):
        return "[" + ", ".join(_java_text(x) for x in v) + "]"
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return str(v)


# ------------------------------------------------------------------ renderings

_ANNOTATIONS = {"$schema", "$id", "$comment", "title", "description", "default", "examples", "readOnly",
                "writeOnly", "deprecated", "contentMediaType", "contentEncoding"}
_MAPPED = {"type", "properties", "required", "additionalProperties", "items", "enum", "const", "format",
           "minLength", "maxLength", "pattern", "minimum", "maximum", "minItems", "maxItems"}
_KEYWORD = re.compile(r"[A-Za-z*+!_'?<>=\-][A-Za-z0-9*+!_'?<>=.\-]*(/[A-Za-z0-9*+!_'?<>=.\-]+)?")


# the EDN keyword and symbol, shared with the canonical forms (schema_forms)
Keyword = schema_forms.Keyword
Symbol = schema_forms.Symbol


def _is_number(v) -> bool:
    return isinstance(v, (int, float, decimal.Decimal)) and not isinstance(v, bool)


def malli(schema: dict) -> str:
    """The Malli rendering of a JSON Schema document (SchemaRenderings.malli, D24), as EDN text: objects
    as ``[:map ...]`` (``{:optional true}`` keys, ``{:closed true}``), the scalar types with their bounds,
    formats as ``[:string {:json-schema/format ...}]``, patterns as ``[:and :string [:re ...]]``, enums,
    consts, vectors and ``[:maybe ...]``. ValueError, naming the path, for any other keyword."""
    return edn(_to_malli(schema, "#"))


def _to_malli(s: dict, path: str):
    for k in s:
        if k not in _MAPPED and k not in _ANNOTATIONS and not k.startswith("x-") and k != "$defs":
            raise ValueError(f"Malli: {path} uses {k}, which this rendering does not map")
    if "const" in s:
        return [Keyword("="), s["const"]]
    if isinstance(s.get("enum"), list):
        return [Keyword("enum")] + list(s["enum"])
    t = s.get("type")
    if isinstance(t, list):
        named = [str(x) for x in t if x != "null"]
        if len(named) == 1 and len(t) == 2:
            return [Keyword("maybe"), _to_malli({**s, "type": named[0]}, path)]
        raise ValueError(f"Malli: {path} has the types {_java_text(t)}, which this rendering does not map")
    if t is None:
        if "properties" in s:
            t = "object"
        elif "items" in s:
            t = "array"
        else:
            return Keyword("any")
    if t == "object":
        return _malli_object(s, path)
    if t == "array":
        items = s.get("items")
        item = _to_malli(items, path + "/items") if isinstance(items, dict) else Keyword("any")
        props = _bounds(s, "minItems", "maxItems")
        return [Keyword("vector")] + ([props] if props else []) + [item]
    if t == "string":
        props = _bounds(s, "minLength", "maxLength")
        if isinstance(s.get("format"), str):
            props[Keyword("json-schema/format")] = s["format"]
        base = [Keyword("string"), props] if props else Keyword("string")
        if isinstance(s.get("pattern"), str):
            return [Keyword("and"), base, [Keyword("re"), s["pattern"]]]
        return base
    if t == "integer":
        return _bounded(Keyword("int"), s)
    if t == "number":
        return _bounded(Symbol("number?"), s)
    if t == "boolean":
        return Keyword("boolean")
    if t == "null":
        return Keyword("nil")
    raise ValueError(f"Malli: {path} has the type {t}, which this rendering does not map")


def _malli_object(s: dict, path: str):
    out: list = [Keyword("map")]
    additional = s.get("additionalProperties")
    if additional is False:
        out.append({Keyword("closed"): True})
    elif additional is not None and additional is not True:
        raise ValueError(f"Malli: {path} has a schema for additionalProperties, which this rendering does not map")
    required = [str(r) for r in s["required"]] if isinstance(s.get("required"), list) else []
    properties = s["properties"] if isinstance(s.get("properties"), dict) else {}
    for name, sub in properties.items():
        schema = _to_malli(sub, f"{path}/properties/{name}") if isinstance(sub, dict) else Keyword("any")
        key = Keyword(name) if _KEYWORD.fullmatch(name) else name
        out.append([key, schema] if name in required else [key, {Keyword("optional"): True}, schema])
    for r in required:
        if r not in properties:
            out.append([Keyword(r) if _KEYWORD.fullmatch(r) else r, Keyword("any")])
    return out


def _bounded(base, s: dict):
    props = _bounds(s, "minimum", "maximum")
    return [base, props] if props else base


def _bounds(s: dict, low: str, high: str) -> dict:
    out = {}
    if _is_number(s.get(low)):
        out[Keyword("min")] = s[low]
    if _is_number(s.get(high)):
        out[Keyword("max")] = s[high]
    return out


def java_double(d: float) -> str:
    """A double as Java's ``Double.toString`` prints it (shortest digits; plain between 10^-3 and 10^7,
    else ``d.dddE±n``), the form the EDN writer of SchemaRenderings starts from."""
    if d != d:
        return "NaN"
    if d in (float("inf"), float("-inf")):
        return "Infinity" if d > 0 else "-Infinity"
    if d == 0:
        return "-0.0" if str(d).startswith("-") else "0.0"
    sign = "-" if d < 0 else ""
    digits_text, _, exp_text = repr(abs(d)).partition("e")
    whole, _, fraction = digits_text.partition(".")
    raw = (whole + fraction).lstrip("0")
    point = len(whole) + (int(exp_text) if exp_text else 0) - (len(whole + fraction) - len((whole + fraction).lstrip("0")))
    digits = raw.rstrip("0") or "0"
    magnitude = abs(d)
    if 1e-3 <= magnitude < 1e7:
        if point <= 0:
            return f"{sign}0.{'0' * -point}{digits}"
        if point >= len(digits):
            return f"{sign}{digits}{'0' * (point - len(digits))}.0"
        return f"{sign}{digits[:point]}.{digits[point:]}"
    exponent = point - 1
    return f"{sign}{digits[0]}.{digits[1:] or '0'}E{exponent}"


def edn(value) -> str:
    """EDN text as SchemaRenderings.edn writes it: maps ``{k v, k v}`` (text keys that read as keywords
    become keywords), lists as vectors, strings with ``\\"``, ``\\\\``, ``\\n``, ``\\r``, ``\\t`` and
    ``\\uXXXX`` escapes, integers, doubles as Java prints them (``e`` for the exponent), decimals with
    ``M``, booleans, ``nil``, keywords and symbols."""
    out: list[str] = []
    _write_edn(value, out)
    return "".join(out)


def _write_edn(v, out: list) -> None:
    if v is None:
        out.append("nil")
    elif isinstance(v, bool):
        out.append("true" if v else "false")
    elif isinstance(v, Keyword):
        out.append(":" + v.name)
    elif isinstance(v, Symbol):
        out.append(v.name)
    elif isinstance(v, str):
        _edn_string(v, out)
    elif isinstance(v, int):
        out.append(str(v) + ("" if -(1 << 63) <= v < (1 << 63) else "N"))
    elif isinstance(v, decimal.Decimal):
        out.append(format(v, "f") + "M")
    elif isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            out.append("##NaN" if v != v else "##Inf" if v > 0 else "##-Inf")
        else:
            out.append(java_double(v).replace("E", "e"))
    elif isinstance(v, dict):
        out.append("{")
        for i, (k, x) in enumerate(v.items()):
            if i:
                out.append(", ")
            _write_edn(Keyword(k) if isinstance(k, str) and _KEYWORD.fullmatch(k) else k, out)
            out.append(" ")
            _write_edn(x, out)
        out.append("}")
    elif isinstance(v, (list, tuple)):
        out.append("[")
        for i, x in enumerate(v):
            if i:
                out.append(" ")
            _write_edn(x, out)
        out.append("]")
    else:
        _edn_string(str(v), out)


def _edn_string(s: str, out: list) -> None:
    out.append('"')
    for c in s:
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


def json_ld(schema: dict) -> str:
    """The JSON-LD rendering (SchemaRenderings.jsonLd): an OWL class for the document's ``$id``, a
    datatype or object property per property, and a SHACL node shape whose required properties have
    ``sh:minCount 1``, as canonical JSON. ValueError when the document names no ``$id``."""
    iri = schema.get("$id")
    if not isinstance(iri, str) or not iri.strip():
        raise ValueError("JSON-LD: the schema names no $id")
    base = iri if iri.endswith(("#", "/")) else iri + "#"
    nodes: list = [{"@id": iri, "@type": "owl:Class",
                    "rdfs:label": schema["title"] if isinstance(schema.get("title"), str) else iri}]
    required = [str(r) for r in schema["required"]] if isinstance(schema.get("required"), list) else []
    properties = schema["properties"] if isinstance(schema.get("properties"), dict) else {}
    shape_props = []
    for name in sorted(properties, key=lambda k: k.encode("utf-16-be")):
        definition = properties[name] if isinstance(properties[name], dict) else {}
        rng = _xsd(definition)
        prop = {"@id": base + name, "@type": "owl:DatatypeProperty" if rng else "owl:ObjectProperty",
                "rdfs:domain": {"@id": iri}}
        if rng:
            prop["rdfs:range"] = {"@id": rng}
        nodes.append(prop)
        sp: dict = {"sh:path": {"@id": base + name}}
        if rng:
            sp["sh:datatype"] = {"@id": rng}
        if name in required:
            sp["sh:minCount"] = 1
        shape_props.append(sp)
    nodes.append({"@id": iri + ("Shape" if iri.endswith(("#", "/")) else "#Shape"), "@type": "sh:NodeShape",
                  "sh:targetClass": {"@id": iri}, "sh:property": shape_props})
    doc = {"@context": {"owl": "http://www.w3.org/2002/07/owl#", "rdfs": "http://www.w3.org/2000/01/rdf-schema#",
                        "sh": "http://www.w3.org/ns/shacl#", "xsd": "http://www.w3.org/2001/XMLSchema#"},
           "@graph": nodes}
    return canonical_json(doc)


def _xsd(definition: dict) -> str:
    t = definition.get("type")
    if isinstance(t, list):
        t = next((str(x) for x in t if x != "null"), "string")
    fmt = definition.get("format") if isinstance(definition.get("format"), str) else ""
    if t == "integer":
        return "xsd:integer"
    if t == "number":
        return "xsd:double"
    if t == "boolean":
        return "xsd:boolean"
    if t in ("object", "array"):
        return ""
    return {"date": "xsd:date", "date-time": "xsd:dateTime", "time": "xsd:time", "decimal": "xsd:decimal"}.get(
        fmt, "xsd:string")


#: The renderings a Python host derives from JSON Schema, in the order a card lists them.
STANDARD_RENDERINGS: dict[str, Callable[[dict], str]] = {JSON_LD: json_ld, MALLI: malli}


# ------------------------------------------------------------------ serving

@dataclass
class Schema:
    """One schema a provider types its assets with (SchemaCards.Schema): the canonical document a
    host serves on its schema card, JSON Schema by default. An empty digest is computed from the
    document, and an empty version is then the digest's first 12 hex digits. A schema of another
    canonical form this peer holds (Malli, Avro, Iceberg, CSVW) gives its ``form`` and its ``source``
    text (``Schema.of``): its digest is taken over the form's canonical bytes, and its ``document`` is
    the JSON Schema it maps to, from which the renderings derive."""
    name: str
    ref: SchemaRef
    document: dict | None
    identity: list = field(default_factory=list)
    description: str = ""
    form: str = CANONICAL
    source: str | None = None

    def __post_init__(self):
        self.form = (self.form or CANONICAL).strip()
        if self.form == CANONICAL:
            if self.document is None:
                raise ValueError(f"the schema {self.ref.iri} has no document")
            held = schema_digest(self.document)
        else:
            if not schema_forms.holds(self.form):
                raise ValueError(f"{self.form} is not a canonical form a Python peer holds; publish JSON Schema, "
                                 "Malli, Avro, Iceberg or CSVW and serve the others as renderings")
            if self.source is None:
                raise ValueError(f"the schema {self.ref.iri} in {self.form} has no text")
            held = schema_forms.digest(self.form, self.source)
            if self.document is None:
                self.document = schema_forms.json_schema(self.form, self.source)
        if not self.ref.digest:
            self.ref = SchemaRef(self.ref.iri, self.ref.version or version_of(held), held)
        elif self.ref.digest != held:
            raise ValueError(f"the schema {self.ref.iri}@{self.ref.version} names the digest {self.ref.digest} "
                             f"where its document has {held}")
        self.identity = [str(i) for i in (self.identity or [])]

    @staticmethod
    def of(name: str, iri: str, version: str, form: str, text: str, identity=(), description: str = "") -> "Schema":
        """A schema whose canonical form is any form this peer holds (SchemaCards.Schema.of)."""
        return Schema(name, SchemaRef(iri, version or ""), None, list(identity or []), description, form, text)

    @property
    def text(self) -> str:
        """The canonical document: canonical JSON for JSON Schema, the publisher's text for another form (a
        reader takes the digest over the form's canonical bytes, so the text keeps its comments and layout)."""
        return canonical_json(self.document) if self.form == CANONICAL else self.source


@dataclass
class ItemsResult:
    """One typed answer of a provider (AssetProvider.ItemsResult)."""
    schema: SchemaRef
    items: list = field(default_factory=list)
    page: Page | None = None
    as_of: str | None = None
    error: str | None = None
    error_code: str = ""

    @staticmethod
    def failed(schema: SchemaRef, error_code: str, error: str) -> "ItemsResult":
        return ItemsResult(schema, [], None, None, error, error_code)

    def rows(self) -> list[dict]:
        """The items as text rows, for a text asker."""
        return [{k: _row_text(v) for k, v in i.value.items()} for i in self.items if not i.deleted]


def _row_text(v) -> str:
    if isinstance(v, (dict, list)):
        return canonical_json(v)
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, float) and v.is_integer():
        return java_double(v)
    return str(v)


class SchemaServer:
    """SchemaCards.Server: a provider that publishes one schema card per distinct schema of a source
    and answers a ``DataQuery`` to it with one item keyed by the format (``format``, ``text``,
    ``digest``). No ``format``, or the canonical media type, answers the canonical document; another
    answers the rendering derived from it, or ``invalid``; any other parameter is ``unknown-parameter``.
    Run it in a ``ConnectorRuntime`` of its own beside the provider's."""

    def __init__(self, schemas: Callable[[], list], ttl_seconds: int = 3600, renderers: dict | None = None):
        self.schemas = schemas
        self.ttl_seconds = ttl_seconds
        self.renderers = dict(STANDARD_RENDERINGS if renderers is None else renderers)
        self._by_asset: dict[str, Schema] = {}
        self._derived: dict[str, str | None] = {}

    def _distinct(self) -> list[Schema]:
        try:
            given = self.schemas() or []
        except Exception:  # a source that cannot say now keeps its cards until they lapse
            return []
        out: dict[str, Schema] = {}
        for s in given:
            out.setdefault(f"{s.ref.iri}@{s.ref.version}#{s.ref.digest}", s)
        return list(out.values())

    def describe_assets(self, group: str, issuer: str, now_ms: int) -> list[dict]:
        cards, following = [], {}
        for s in self._distinct():
            asset = SchemaCard.asset(s.name, s.ref.version, issuer)
            if asset in following:
                continue  # one name and version with two digests: the first one stands
            following[asset] = s
            description = s.description or f"The schema {s.ref.iri}@{s.ref.version}"
            cards.append(SchemaCard.card_of(group, issuer, now_ms, self.ttl_seconds, s.name, description, s.ref,
                                            s.form, renderings=self.forms(s), identity=s.identity, query=True))
        self._by_asset = following
        return cards

    def forms(self, s: Schema) -> list[str]:
        """The forms a schema's card serves beside its canonical one: JSON Schema first when the canonical
        form is another one that maps to it, then every rendering derived from the JSON Schema."""
        first = [CANONICAL] if s.form != CANONICAL and s.document else []
        return first + [f for f in self.renderers if f != s.form and f != CANONICAL and self._render(s, f) is not None]

    def _render(self, s: Schema, form: str) -> str | None:
        if not s.document:
            return None
        if form == CANONICAL:
            return canonical_json(s.document)
        key = f"{s.ref.digest}|{form}"
        if key not in self._derived:
            renderer = self.renderers.get(form)
            try:
                self._derived[key] = None if renderer is None else renderer(s.document)
            except ValueError:
                self._derived[key] = None
        return self._derived[key]

    def query(self, asset: str, parameters: dict):
        typed = self.query_items(asset, parameters)
        if typed is None:
            return [], f"no schema card {asset} is served here"
        return typed.rows(), typed.error

    def query_items(self, asset: str, parameters: dict, schema: SchemaRef | None = None) -> ItemsResult | None:
        s = self._by_asset.get(asset)
        if s is None:
            return None
        given = parameters or {}
        for name in given:
            if name != FORMAT:
                return ItemsResult.failed(s.ref, "unknown-parameter", f"a schema card takes only {FORMAT}, not {name}")
        fmt = str(given.get(FORMAT, "")).strip()
        if not fmt or fmt == s.form:
            return ItemsResult(s.ref, [Item(s.form, "", None, False, {"format": s.form, "text": s.text,
                                                                     "digest": s.ref.digest})])
        text = self._render(s, fmt)
        if text is None:
            return ItemsResult.failed(s.ref, "invalid", f"the schema card serves no {fmt}; it serves "
                                      f"{_java_text([s.form] + self.forms(s))}")
        return ItemsResult(s.ref, [Item(fmt, "", None, False, {"format": fmt, "text": text, "digest": text_digest(text)})])


@dataclass
class InvokeResult:
    """What one operation answered (AssetProvider.InvokeResult): ``ok`` with its result map, or a failure
    naming its error (``unknown-operation``, ``bad-params``, ``refused-scope``, ``target-error``,
    ``timeout``) with ``rule`` and ``detail`` in its result; a write answers the record as written in
    ``schema`` and ``item`` (SPEC §6.1a)."""
    ok: bool
    result: dict = field(default_factory=dict)
    error: str | None = None
    schema: SchemaRef | None = None
    item: Item | None = None

    @staticmethod
    def failed(error: str, rule: str, detail: str) -> "InvokeResult":
        return InvokeResult(False, {"rule": rule, "detail": detail}, error)


@dataclass
class Change:
    """One change a materializing provider's source emitted (MaterializingAssetProvider.Change): the asset,
    the row's key, the row as text, and, typed, its schema, its item and the operation
    (``upsert``/``delete``)."""
    asset: str
    key: str
    row: dict = field(default_factory=dict)
    schema: SchemaRef | None = None
    item: Item | None = None
    op: str = ""


_LOG = logging.getLogger(__name__)

# srad/a2ui-remix.md §10.22: how many times a query is answered again when its asset changed while it was answered
ANSWER_RETRIES = 3
# srad/a2ui-remix.md §6.8 L12: the longest lease of the answer that stands after ANSWER_RETRIES, when its asset changed
# while each answer was read; a burst of changes then leaves no stale answer beyond it
CAPPED_ANSWER_LEASE_MS = 2_000


class ConnectorRuntime:
    """Serves one provider from Python, the twin of ConnectorRuntime.java: publishes its AssetCards on the
    ads stream, refreshed at half their TTL, takes each ``DataQuery`` for its assets from the data space,
    drops one whose hash is forged, and answers with typed items when the asker accepts them and the
    provider answers typed, text rows otherwise. ``accepts`` may name one of the data card's
    ``conformsTo`` schemas as ``schema:<iri>@<version>`` (srad/a2ui-remix.md §6.3.6 L4): the answer is in
    that schema, or a refusal with ``unknown-schema``, and an unlisted schema is refused before the
    provider runs.

    As Java's does, it answers a query whose hash already has a live result this runtime wrote by that result,
    without running the provider again (pull once); a result another peer wrote never counts. Each answer is
    registered under its asset, so ``withdraw_results(asset)`` (CC-L-09), which a records provider calls on every
    change, cancels the asset's live answers and the next query reaches the source. A change that lands while an
    answer is read (srad/a2ui-remix.md §10.22) makes the answer withdraw itself and read again, at most
    ``ANSWER_RETRIES`` times; then the last answer stands for at most 2 s (L12, ``CAPPED_ANSWER_LEASE_MS``), with one
    warning.

    It answers ``AssetInvocation``s (SPEC annex F) from the task space as Java does (srad/a2ui-remix.md
    §6.8): an operation the card's ``invoke-ops`` does not list is refused (``unknown-operation``), a
    requester the ``authorizer`` refuses is refused (``refused-scope``), an operation whose card names a
    desk in ``hitl.<op>`` runs only with that desk's approval (the ``approval_gate``, SPEC §6.1a
    conventions); otherwise it runs once while its claim is renewed at half its lease, its result is
    remembered so a retry under the same id never runs it again, and written for the asset's freshness
    (or 30 s on an error) as the take completes. A result whose claim lapsed while it ran completes
    nothing. A materializing provider's changes become ``AssetChange`` entries in the change space,
    each leased for its asset's freshness window.

    A provider has ``describe_assets(group, issuer, now_ms)`` (AssetCard dicts), ``query(asset,
    parameters)`` (``(rows, error)``), and optionally ``query_items(asset, parameters, schema=None)``
    answering an ``ItemsResult`` or None, ``invoke(asset, operation, params, invocation_id, requester)``
    answering an ``InvokeResult`` (or a dict, its result), and ``materialize(sink)`` calling
    ``sink(Change)`` per source change and answering something with ``close()``."""

    def __init__(self, peer, provider, name: str, data_space: str = DEFAULT_DATA_SPACE, freshness="1m",
                 query_lease="1m", poll="1s", error_lease="30s", task_space: str | None = None,
                 change_space: str | None = None, invoke_lease="30s", invocation_retention="24h",
                 authorizer: Callable[[str, str, str], bool] | None = None, approval_gate=None):
        self.peer, self.provider, self.name = peer, provider, name
        self.space = Space(peer, data_space, agent_name=name)
        self.tasks = self.space if task_space in (None, data_space) else Space(peer, task_space, agent_name=name)
        self.changes = self.space if change_space in (None, data_space) else Space(peer, change_space, agent_name=name)
        self.freshness, self.query_lease, self.poll, self.error_lease = freshness, query_lease, poll, error_lease
        self.invoke_lease = invoke_lease
        self.invocation_retention_ms = connect.duration_millis(invocation_retention)
        self.authorizer, self.approval_gate = authorizer, approval_gate
        self.cards: dict[str, dict] = {}
        self.executed = self.typed_answers = self.refused = self.forged = 0
        self.served_from_space = self.withdrawn = 0
        # CC-L-09: this runtime's live query results by asset, (entry id, lease end in ms), and each asset's change
        # count (§10.22), both under one lock so a withdrawal and a registration never interleave
        self._results: dict[str, list[tuple[str, int]]] = {}
        self._changes_by_asset: dict[str, int] = {}
        self._results_lock = threading.Lock()
        self.invoked = self.invoke_refused = self.repeated = self.renewals = self.late_takes = self.materialized = 0
        self._answered: dict[str, tuple[AssetInvocationResult, int]] = {}
        self._feed = None
        self._running = False
        self._stop = threading.Event()
        self._threads: list[threading.Thread] = []

    def refresh_cards(self) -> list[dict]:
        """Publishes the provider's cards with fresh issue times; answers them."""
        published = []
        for card in self.provider.describe_assets(self.peer.group, self.peer.identity.peer_id, self.peer._now_ms()):
            self.cards[card["asset"]] = card
            published.append(self.peer.publish_ad(connect.ASSET_CARD_TYPE, card))
        return published

    def start(self) -> "ConnectorRuntime":
        if self._running:
            return self
        self._running = True
        cards = self.refresh_cards()
        ttls = [_iso_seconds(c["ttl"]) for c in cards]
        half = max(1.0, min(ttls) / 2) if ttls else 60.0
        self._threads = [threading.Thread(target=self._serve, name=f"{self.name}-queries", daemon=True),
                         threading.Thread(target=self._serve_invocations, name=f"{self.name}-invocations", daemon=True),
                         threading.Thread(target=self._refresh, args=(half,), name=f"{self.name}-cards", daemon=True)]
        for t in self._threads:
            t.start()
        if callable(getattr(self.provider, "materialize", None)):
            self._feed = self.provider.materialize(self.push)
        return self

    def close(self) -> None:
        self._running = False
        self._stop.set()
        if self._feed is not None:
            try:
                self._feed.close()
            except Exception:  # a feed that cannot close stops at the next change, which is dropped
                pass
            self._feed = None
        for t in self._threads:
            t.join(5)

    def _lease_of(self, asset: str):
        """The asset's freshness window from its card (an ISO 8601 duration), else the runtime's."""
        text = str((self.cards.get(asset) or {}).get("freshness") or "")
        return text if re.fullmatch(r"PT(?=[0-9])([0-9.]+H)?([0-9.]+M)?([0-9.]+S)?", text) else self.freshness

    # ------------------------------------------------------------ invocations

    def _serve_invocations(self) -> None:
        while self._running:
            assets = list(self.cards)
            if not assets:
                if self._stop.wait(1.0):
                    return
                continue
            try:
                taken = self.tasks.take(Template(AssetInvocation, where={"asset": in_(*assets)}),
                                        lease=self.invoke_lease, timeout=self.poll)
            except ValueError:
                continue
            if taken is not None:
                self.handle(taken)

    def _requester(self, taken) -> str | None:
        """The peer that signed the invocation entry taken (appendix F: the scope is judged against it)."""
        for e in self.tasks.entries(Template(AssetInvocation, where={"invocationId": connect.eq(
                taken.value.invocationId)}), 16, include_taken=True):
            if e.entry_id == taken.entry_id:
                return connect.peer_of(e.issuer)
        return None

    def handle(self, taken) -> None:
        """One invocation under the claim lattice (ConnectorRuntime.handle)."""
        invocation: AssetInvocation = taken.value
        iid = invocation.invocationId
        remembered = self._answered.get(iid)
        if remembered is not None:
            self.repeated += 1
            # the earlier result still serves: complete the retry under it; else write it again, never run twice
            own = any(connect.peer_of(e.issuer) == self.peer.identity.peer_id for e in self.tasks.entries(
                Template(AssetInvocationResult, where={"invocationId": connect.eq(iid)}), 16))
            if own:
                try:
                    taken.complete()
                except ValueError:
                    pass
            else:
                self._finish(taken, remembered[0])
            return
        requester = self._requester(taken)
        allowed = connect.invoke_ops(self.cards.get(invocation.asset) or {})
        card = self.cards.get(invocation.asset)
        why = None
        if invocation.operation not in allowed:
            self.invoke_refused += 1
            result = AssetInvocationResult.refused(
                invocation, "unknown-operation", connect.INVOKE_OPS,
                f"operation '{invocation.operation}' is not in the invoke-ops of asset '{invocation.asset}' "
                f"({','.join(allowed) or 'none'})")
        elif self.authorizer is not None and (requester is None or not self.authorizer(
                requester, invocation.asset, invocation.operation)):
            self.invoke_refused += 1
            result = AssetInvocationResult.refused(
                invocation, "refused-scope", f"aspace:connector-invoke:{invocation.asset}:{invocation.operation}",
                f"requester {requester or 'unknown'} is not permitted to invoke '{invocation.operation}' on "
                f"'{invocation.asset}'")
        elif self.approval_gate is not None and card is not None and \
                (why := self.approval_gate.refusal(card, invocation)) is not None:
            # the source gate, once the requester may call the operation at all; an approval is used up only
            # by a call that passes
            self.invoke_refused += 1
            colon = why.find(":")
            result = AssetInvocationResult.refused(invocation, why[:colon] if colon > 0 else "approval-required",
                                                   "hitl." + invocation.operation, why)
        else:
            result = self._run_held(taken, invocation, requester)
            if taken.late or not taken.recheck():
                # C05: the claim lapsed while the operation ran; another replica may hold it now, so the result
                # is late: nothing completed, nothing written, and a retry here is answered from memory
                self.late_takes += 1
                self._remember(iid, result)
                return
        self._remember(iid, result)
        self._finish(taken, result)

    def _run_held(self, taken, invocation: AssetInvocation, requester: str | None) -> AssetInvocationResult:
        """Runs the operation while its claim is renewed every half lease (CC-L-03)."""
        done = threading.Event()
        every = max(0.05, connect.duration_millis(self.invoke_lease) / 2000)

        def renew():
            while not done.wait(every) and self._running:
                try:
                    if taken.renew():
                        self.renewals += 1
                    elif taken.late:
                        return
                except ValueError:
                    return
        renewer = threading.Thread(target=renew, name=f"{self.name}-renew-{invocation.invocationId}", daemon=True)
        renewer.start()
        try:
            return self._run(invocation, requester)
        finally:
            done.set()
            renewer.join(5)

    def _run(self, invocation: AssetInvocation, requester: str | None) -> AssetInvocationResult:
        invoke = getattr(self.provider, "invoke", None)
        if invoke is None:
            outcome = InvokeResult.failed("unknown-operation", "provider",
                                          f"the provider of '{invocation.asset}' exposes no operations")
        else:
            self.invoked += 1
            try:
                outcome = invoke(invocation.asset, invocation.operation, dict(invocation.params),
                                 invocation.invocationId, requester)
            except Exception as e:  # the target failed: an error result
                outcome = InvokeResult.failed("target-error", "target", str(e))
            if isinstance(outcome, dict):
                outcome = InvokeResult(True, outcome)
        return AssetInvocationResult(invocation.invocationId, invocation.asset, invocation.operation, outcome.ok,
                                     outcome.result or {}, None if outcome.ok else (outcome.error or "target-error"),
                                     outcome.schema, outcome.item)

    def _finish(self, taken, result: AssetInvocationResult) -> bool:
        """Writes the result (the asset's freshness, or the error lease) as the take completes."""
        lease = self._lease_of(result.asset) if result.ok else self.error_lease
        try:
            taken.complete(result, lease=lease)
            return True
        except ValueError:
            return False  # the take lapsed or a better claim displaced it: this result completes nothing

    def _remember(self, iid: str, result: AssetInvocationResult) -> None:
        if not result.ok and result.error == "approval-pending":
            # srad/replica-caught-up.md §20, as Java's: a pending approval ran nothing and is not final, so a retry
            # under the same id is judged again and runs once the approval arrives
            return
        now = self.peer._now_ms()
        self._answered = {k: v for k, v in self._answered.items() if now - v[1] <= self.invocation_retention_ms}
        self._answered[iid] = (result, now)

    # ------------------------------------------------------------ changes

    def push(self, change: Change) -> None:
        """SPEC §6.1a, the materializing style: one source change becomes one ``AssetChange`` entry leased for
        its asset's freshness window, so retention is the lease and a connector that stops pushing leaves
        nothing stale behind."""
        if not self._running:
            return
        try:
            self.changes.write(AssetChange(change.asset, change.key, dict(change.row or {}), self.name, change.schema,
                                           change.item, change.op or ""), lease=self._lease_of(change.asset))
            self.materialized += 1
        except Exception:  # a change that cannot be written is dropped; the next one is not
            pass

    def _refresh(self, every: float) -> None:
        while not self._stop.wait(every):
            try:
                self.refresh_cards()
            except Exception:  # the next refresh tries again; the cards lapse only at their TTL
                pass

    def _serve(self) -> None:
        while self._running:
            assets = list(self.cards)
            if not assets:
                if self._stop.wait(1.0):
                    return
                continue
            try:
                taken = self.space.take(Template(DataQuery, where={"asset": in_(*assets)}), lease=self.query_lease,
                                        timeout=self.poll)
            except ValueError:
                continue
            if taken is not None:
                self.answer(taken)

    def answer(self, taken) -> None:
        query: DataQuery = taken.value
        # ASF-009: the asker's hash is untrusted; recompute it
        query_hash = canonical_hash(query.asset, query.parameters, query.accepts)
        if query_hash != query.queryHash:
            self.forged += 1
            try:
                taken.complete()
            except ValueError:
                pass
            return
        # pull once: a live result for this hash already serves the window, but only one this runtime wrote; a
        # result any other peer wrote never suppresses the source (as ConnectorRuntime.java)
        if any(connect.peer_of(e.issuer) == self.peer.identity.peer_id for e in self.space.entries(
                Template(DataResult, where={"queryHash": eq(query_hash)}), 16)):
            self.served_from_space += 1
            try:
                taken.complete()
            except ValueError:
                pass
            return
        asset = query.asset
        lease = self._lease_of(asset)
        seen = self._change_count(asset)  # before the read of the source (§10.22)
        try:
            result = self.negotiate(query, query_hash)
            self.executed += 1
        except Exception as e:  # the provider failed: an error result for a short lease
            try:
                taken.complete(DataResult(query_hash, asset, [], str(e), self.name), lease=self.error_lease)
            except ValueError:
                pass  # the take lapsed; the query reappears for a retry
            return
        try:
            issued = self._track(asset, taken.complete(result, lease=lease), lease)
        except ValueError:
            return  # the take lapsed; the query reappears for a retry
        # §10.22: a change that landed between the read and the registration withdrew nothing of this answer, which
        # would then serve every identical query for its whole lease; withdraw it and answer again, a bounded number
        # of times
        retry = 1
        while issued is not None and self._change_count(asset) != seen:
            if retry > ANSWER_RETRIES:
                # L12: the last answer stands, but for at most CAPPED_ANSWER_LEASE_MS
                capped = min(duration_millis(lease), CAPPED_ANSWER_LEASE_MS)
                self._untrack(asset, issued)
                self._track(asset, self.space.write(result, lease=capped), capped)
                _LOG.warning("asset %s changed while each of its last %d answers was read; the last stands for %d ms, "
                             "or until the next change withdraws it", asset, ANSWER_RETRIES + 1, capped)
                break
            self._untrack(asset, issued)
            seen = self._change_count(asset)
            try:
                result = self.negotiate(query, query_hash)
            except Exception:  # the query is completed already: nothing more to answer it with
                _LOG.warning("query failed for asset %s on an answer read again", asset, exc_info=True)
                return
            self.executed += 1
            issued = self._track(asset, self.space.write(result, lease=lease), lease)
            retry += 1

    def withdraw_results(self, asset: str) -> int:
        """Withdraws this runtime's live query results for an asset, so the next query for it reaches the source
        instead of a result that predates a source change (CC-L-09); answers how many were withdrawn."""
        with self._results_lock:
            # before the removal: an answer registering meanwhile sees it (§10.22)
            self._changes_by_asset[asset] = self._changes_by_asset.get(asset, 0) + 1
            held = self._results.pop(asset, [])
        now = self.peer._now_ms()
        n = 0
        for entry_id, until in held:
            if until > now and self._cancel(entry_id):
                n += 1
        self.withdrawn += n
        return n

    def _change_count(self, asset: str) -> int:
        with self._results_lock:
            return self._changes_by_asset.get(asset, 0)

    def _track(self, asset: str, entry_id: str | None, lease) -> tuple[str, int] | None:
        if entry_id is None:
            return None
        now = self.peer._now_ms()
        mine = (entry_id, now + duration_millis(lease))
        with self._results_lock:
            held = [i for i in self._results.get(asset, []) if i[1] > now]
            held.append(mine)
            self._results[asset] = held
        return mine

    def _untrack(self, asset: str, issued: tuple[str, int]) -> None:
        """Withdraws one result this runtime registered, already withdrawn or not."""
        self._cancel(issued[0])
        with self._results_lock:
            held = self._results.get(asset)
            if held is not None and issued in held:
                held.remove(issued)

    def _cancel(self, entry_id: str) -> bool:
        try:
            self.peer.cancel_entry(self.space.name, entry_id, agent=self.space.agent)
            return True
        except ValueError:
            return False  # lapsed or withdrawn meanwhile: nothing to withdraw

    def negotiate(self, query: DataQuery, query_hash: str) -> DataResult:
        query_items = getattr(self.provider, "query_items", None)
        try:
            wanted = accepted_schema(query.accepts)
        except ValueError as malformed:
            return self._refused(query, query_hash, SchemaRef("", "", ""), str(malformed))
        if wanted is not None:
            card = self.cards.get(query.asset)
            if card is not None and not any(r.iri == wanted.iri and r.version == wanted.version
                                            for r in DataCard.of(card).conforms_to):
                return self._refused(query, query_hash, wanted,
                                     f"the asset {query.asset} conforms to {DataCard.format(DataCard.of(card).conforms_to)}, "
                                     f"not to {wanted.iri}@{wanted.version}")
            typed = query_items(query.asset, query.parameters, wanted) if query_items else None
            if typed is None:
                return self._refused(query, query_hash, wanted, f"the asset {query.asset} answers no typed items")
            self.typed_answers += 1
            return self._typed(query, query_hash, typed)
        if ITEMS in query.accepts and query_items is not None:
            typed = query_items(query.asset, query.parameters)
            if typed is not None:
                self.typed_answers += 1
                return self._typed(query, query_hash, typed)
        rows, error = self.provider.query(query.asset, query.parameters)
        return DataResult(query_hash, query.asset, rows, error, self.name)

    def _typed(self, query, query_hash, typed: ItemsResult) -> DataResult:
        return DataResult(query_hash, query.asset, [], typed.error, self.name, typed.schema, typed.items, typed.page,
                          typed.as_of, typed.error_code)

    def _refused(self, query, query_hash, schema: SchemaRef, why: str) -> DataResult:
        self.refused += 1
        return DataResult(query_hash, query.asset, [], why, self.name, schema, [], None, None, UNKNOWN_SCHEMA)


def _iso_seconds(text: str) -> float:
    m = re.fullmatch(r"PT(?:(\d+)H)?(?:(\d+)M)?(?:(\d+(?:\.\d+)?)S)?", str(text))
    if not m:
        return 120.0
    h, mi, s = m.groups()
    return int(h or 0) * 3600 + int(mi or 0) * 60 + float(s or 0)


class TypedProvider:
    """A provider of typed assets over plain functions, the shape a Python connector writes: each asset
    is a dict ``{"asset", "conforms_to": [SchemaRef, ...], "items": fn(parameters, schema) -> [Item] or
    None, "description", "uri", "shape", "freshness"}``. Its cards list ``results=items`` and their
    ``conformsTo``; an asker that names a schema gets the answer in it, or ``unknown-schema`` when the
    function answers None; with none, the first of ``conformsTo``. ``schemas`` are the typing documents
    a ``ConnectorHost`` publishes as schema cards."""

    def __init__(self, assets: list[dict], schemas: list[Schema] = (), ttl_seconds: int = 900):
        self.assets = {a["asset"]: a for a in assets}
        self._schemas = list(schemas)
        self.ttl_seconds = ttl_seconds

    def schemas(self) -> list[Schema]:
        return list(self._schemas)

    def describe_assets(self, group: str, issuer: str, now_ms: int) -> list[dict]:
        cards = []
        for a in self.assets.values():
            operations = a.get("operations") or {}
            access = DataCard.declare({"mode": "read-invoke" if operations else "read-only",
                                       "query": DATA_QUERY_CAPABILITY}, a.get("conforms_to", []))
            if operations:
                # DeclaredAssetProvider's keys: invoke-ops, and each operation's hitl.<op> and effects.<op>
                access[connect.INVOKE_OPS] = ",".join(operations)
                for op, spec in operations.items():
                    if spec.get("hitl"):
                        access[f"hitl.{op}"] = spec["hitl"]
                    if spec.get("effects"):
                        access[f"effects.{op}"] = spec["effects"]
            cards.append({"id": f"aspace://{group}/asset/{a['asset']}", "issuer": issuer, "group": group,
                          "issued": instant_iso(now_ms - now_ms % 1000), "ttl": _ttl_iso(self.ttl_seconds),
                          "asset": a["asset"], "uri": a.get("uri", f"python:{a['asset']}"),
                          "description": a.get("description", ""), "shape": a.get("shape", a["asset"]),
                          "freshness": a.get("freshness", "PT1M"), "costHints": cbor.canonical_map({}),
                          "access": connect.canonical_strings(access)})
        return cards

    def query(self, asset: str, parameters: dict):
        typed = self.query_items(asset, parameters)
        if typed is None:
            return [], f"no typed asset {asset}"
        return typed.rows(), typed.error

    def invoke(self, asset: str, operation: str, params: dict, invocation_id: str, requester: str | None = None):
        """Runs one operation of an asset's ``operations`` (``{op: {"run": fn(params, invocation_id, requester),
        "effects": ..., "hitl": ...}}``); the runtime runs only those its card lists in ``invoke-ops``."""
        spec = ((self.assets.get(asset) or {}).get("operations") or {}).get(operation)
        if spec is None:
            return InvokeResult.failed("unknown-operation", "provider", f"no operation '{operation}' on asset '{asset}'")
        return spec["run"](dict(params), invocation_id, requester)

    def query_items(self, asset: str, parameters: dict, schema: SchemaRef | None = None) -> ItemsResult | None:
        a = self.assets.get(asset)
        if a is None or not a.get("conforms_to"):
            return None if schema is None else ItemsResult.failed(schema, UNKNOWN_SCHEMA, f"no asset {asset}")
        wanted = schema or a["conforms_to"][0]
        found = next((r for r in a["conforms_to"] if r.iri == wanted.iri and r.version == wanted.version), None)
        items = a["items"](dict(parameters), found) if found is not None else None
        if items is None:
            return ItemsResult.failed(wanted, UNKNOWN_SCHEMA, f"the asset {asset} answers no items in "
                                      f"{wanted.iri}@{wanted.version}")
        # the answer names the schema with its digest: the pin, else the typing document's own
        named = found if found.digest else next((x.ref for x in self._schemas if x.ref.iri == found.iri
                                                 and x.ref.version == found.version), found)
        return ItemsResult(named, list(items))


class ConnectorHost:
    """A Python connector host (bma ConnectorHost's shape): one ``ConnectorRuntime`` for the provider,
    and, when the provider has ``schemas()``, a second one named ``<name>-schemas`` on the same peer and
    data space over a ``SchemaServer``, which publishes and answers the schema cards of its typed
    assets. ``close()`` stops both."""

    def __init__(self, peer, provider, name: str, data_space: str = DEFAULT_DATA_SPACE, schema_ttl_seconds: int = 3600,
                 renderers: dict | None = None, **options):
        self.runtime = ConnectorRuntime(peer, provider, name, data_space, **options)
        self.schema_server = None
        self.schema_runtime = None
        if callable(getattr(provider, "schemas", None)):
            self.schema_server = SchemaServer(provider.schemas, schema_ttl_seconds, renderers)
            self.schema_runtime = ConnectorRuntime(peer, self.schema_server, f"{name}-schemas", data_space, **options)

    def start(self) -> "ConnectorHost":
        self.runtime.start()
        if self.schema_runtime is not None:
            self.schema_runtime.start()
        return self

    def refresh(self) -> None:
        """Publishes both runtimes' cards again (a provider's set of schemas changed)."""
        self.runtime.refresh_cards()
        if self.schema_runtime is not None:
            self.schema_runtime.refresh_cards()

    def close(self) -> None:
        self.runtime.close()
        if self.schema_runtime is not None:
            self.schema_runtime.close()


__all__ = ["InvokeResult", "Change", "UNTRUSTED", "UNTRUSTED_RESULT", "checked", "CONFORMS_TO", "SCHEMA_ACCEPT", "UNKNOWN_SCHEMA", "CANONICAL", "JSON_LD", "MALLI", "DataCard", "SchemaCard",
           "SchemaCards", "PeerCards", "Finding", "Resolved", "Schema", "ItemsResult", "SchemaServer", "TypedProvider",
           "ConnectorRuntime", "ConnectorHost", "accept_schema", "accepted_schema", "aggregate", "check_value",
           "document_of", "edn", "java_double", "json_ld", "malli", "parse", "querier_of", "text_digest", "version_of"]
