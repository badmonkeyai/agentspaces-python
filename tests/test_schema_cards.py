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
"""Data cards and schema cards from Python (srad/a2ui-remix.md §6.3.5, §6.3.6 L5, §10.21):
the views parse as Java's do, ``accepts`` names a schema and moves the hash, the renderings
are the bytes Java writes (``schema_vectors/``, written by ``SchemaRenderings`` and
``SchemaCards.digest`` of agentspaces-connect-core 0.8.0 over ``claim.schema.json``), and over
the in-memory fleet a Python ``ConnectorHost`` serves a typed asset of two schemas and their
schema cards while a reader on another peer chooses a schema, is refused an unlisted one,
resolves and verifies the cards by query, and checks results with the ``not-declared``,
``digest``, ``unresolved`` and aggregate rules. The cross-language proof against Java is
agentspaces-connect-core's ``SchemaCardsCrossLanguageTest``. No sleeps: the in-memory fleet
delivers ads and writes in-process, and every query waits on the space."""

import json
import pathlib

import pytest

from agentspaces.capabilities import connect, schemas
from agentspaces.capabilities.connect import DataQueryClient, DataResult, Item, SchemaRef, asset_cards, canonical_hash
from agentspaces.capabilities.schemas import (CANONICAL, JSON_LD, MALLI, ConnectorHost, DataCard, PeerCards, Schema,
                                              SchemaCard, SchemaCards, TypedProvider, accepted_schema, querier_of)
from fleet import fleet

VECTORS = pathlib.Path(__file__).parent / "schema_vectors"
GROUP = "zPySchemaCards"

ORDER = {"$id": "urn:example:Order", "type": "object", "additionalProperties": False, "required": ["id", "qty"],
         "properties": {"id": {"type": "string"}, "qty": {"type": "integer", "minimum": 0},
                        "status": {"enum": ["open", "shipped"]}, "placed": {"type": "string", "format": "date"}}}
ORDER_V2 = {"$id": "urn:example:OrderV2", "type": "object", "required": ["id", "quantity"],
            "properties": {"id": {"type": "string"}, "quantity": {"type": "integer"}}}
ROWS = [{"id": "1", "qty": 2, "status": "open", "placed": "2026-12-01", "region": "eu"},
        {"id": "2", "qty": 5, "status": "shipped", "placed": "2026-12-03", "region": "us"},
        {"id": "3", "qty": 1, "status": "open", "placed": "2026-12-04", "region": "eu"}]


def _order_schemas():
    return (Schema("Order", SchemaRef("urn:example:Order", "1"), ORDER, ["id"], "An order"),
            Schema("OrderV2", SchemaRef("urn:example:OrderV2", "2"), ORDER_V2, ["id"]))


class Orders:
    """The provider's function: the rows of a region in the schema asked for; counts its calls."""

    def __init__(self):
        self.calls = []

    def __call__(self, parameters, schema):
        self.calls.append(schema.iri)
        rows = [r for r in ROWS if parameters.get("region", r["region"]) == r["region"]]
        if schema.iri == "urn:example:Order":
            return [Item(r["id"], "r1", None, False, {k: v for k, v in r.items() if k != "region"}) for r in rows]
        if schema.iri == "urn:example:OrderV2":
            return [Item(r["id"], "", None, False, {"id": r["id"], "quantity": r["qty"]}) for r in rows]
        return None


class CountingProvider(TypedProvider):
    """A typed provider that counts the schemas it was asked to answer in."""

    def __init__(self, *args):
        super().__init__(*args)
        self.asked = []

    def query_items(self, asset, parameters, schema=None):
        self.asked.append(schema)
        return super().query_items(asset, parameters, schema)


# ------------------------------------------------------------ the views

def test_conforms_to_parses_and_writes_as_java_does():
    refs = DataCard.parse(" urn:a@1#sha256:AB12 , https://x.example/s#Thing@2,,urn:b, urn:c@v@3 ")
    assert refs == [SchemaRef("urn:a", "1", "sha256:AB12"), SchemaRef("https://x.example/s#Thing", "2", ""),
                    SchemaRef("urn:b", "", ""), SchemaRef("urn:c@v", "3", "")]
    assert DataCard.format(refs) == "urn:a@1#sha256:AB12,https://x.example/s#Thing@2,urn:b,urn:c@v@3"
    # a '#' that is no pin stays in the IRI, and a version never holds '/' or ':'
    assert DataCard.parse("https://x.example/a@b/c#frag") == [SchemaRef("https://x.example/a@b/c#frag", "", "")]
    card = {"issuer": "zP", "asset": "orders",
            "access": DataCard.declare({}, [SchemaRef("urn:a", "1", "sha256:ab"), SchemaRef("", "x", "")])}
    assert card["access"] == {"results": "items", "conformsTo": "urn:a@1#sha256:ab"}
    view = DataCard.of(card)
    assert view.typed and view.conforms("urn:a@1") and not view.conforms("urn:a@2")
    assert view.declared(SchemaRef("urn:a", "1", "sha256:ab")) is not None
    assert view.declared(SchemaRef("urn:a", "1", "sha256:cd")) is None, "a pinned digest must match"
    assert DataCard.of({"access": {}}).conforms_to == [] and not DataCard.of({"access": {}}).typed


def test_a_schema_card_carries_its_issuer_in_its_id_and_refuses_to_be_unreadable():
    ref = SchemaRef("urn:example:Order", "1", connect.schema_digest(ORDER))
    card = SchemaCard.card_of("zG", "zIssuer", 1_765_000_000_123, 3600, "Order", "", ref, renderings=[MALLI, CANONICAL],
                              identity=["id"])
    assert card["id"] == "aspace://zG/asset/schema.Order@1~zIssuer" and card["asset"] == "schema.Order@1~zIssuer"
    assert card["shape"] == "schema:urn:example:Order@1" and card["ttl"] == "PT1H" and card["freshness"] == "P30D"
    assert card["issued"] == "2025-12-06T05:46:40Z"
    access = card["access"]
    assert access["renderings"] == f"{CANONICAL},{MALLI}" and access["query"] == "aspace:cap/data-query"
    assert access["parameters"] == "format" and access["results"] == "items" and access["digest"] == ref.digest
    view = SchemaCard.of(card)
    assert view.ref == ref and view.served_by_query and not view.bundled and view.identity == ["id"]
    assert SchemaCard.of({"access": {"kind": "schema"}, "shape": "orders"}) is None
    with pytest.raises(ValueError, match="neither a query nor a bundle root"):
        SchemaCard.card_of("zG", "zI", 0, 60, "Order", "", ref, query=False)


def test_accepts_names_one_schema_and_the_hash_covers_it():
    assert accepted_schema(["items", "schema:urn:c@v@3"]) == SchemaRef("urn:c@v", "3", "")
    assert accepted_schema(["items"]) is None
    with pytest.raises(ValueError, match="two schemas"):
        accepted_schema(["schema:urn:a@1", "schema:urn:b@1"])
    with pytest.raises(ValueError, match="not schema:<iri>@<version>"):
        accepted_schema(["schema:urn:a"])
    plain = canonical_hash("orders", {"region": "eu"}, ["items"])
    assert canonical_hash("orders", {"region": "eu"}, ["items", "schema:urn:a@1"]) != plain


# ------------------------------------------------------- Java's bytes

def test_the_renderings_and_the_digest_are_the_bytes_java_writes():
    schema = json.loads((VECTORS / "claim.schema.json").read_text())
    assert connect.schema_digest(schema) == (VECTORS / "claim.digest").read_text()
    assert schemas.malli(schema) == (VECTORS / "claim.malli.expected").read_text()
    assert schemas.json_ld(schema) == (VECTORS / "claim.jsonld.expected").read_text()
    assert schemas.java_double(1e10) == "1.0E10" and schemas.java_double(0.001) == "0.001"
    assert schemas.edn({"min": 0, "max": 1e10}) == "{:min 0, :max 1.0e10}"
    with pytest.raises(ValueError, match="Malli: #/properties/x uses oneOf"):
        schemas.malli({"type": "object", "properties": {"x": {"oneOf": [{"type": "string"}]}}})
    with pytest.raises(ValueError, match="no \\$id"):
        schemas.json_ld({"type": "object"})


def test_items_are_checked_against_the_schema_subset_java_checks():
    problems = []
    schemas.check_value(ORDER, {"id": 7, "qty": True, "status": "lost", "placed": "2026-13-40"}, "", problems)
    assert problems == ["id is not string", "qty is not integer", "status is not one of [open, shipped]",
                        "placed is not a date: 2026-13-40"]
    clean = []
    schemas.check_value(ORDER, {"id": "1", "qty": 2.0, "status": "open", "placed": "2026-12-01"}, "", clean)
    assert clean == []
    missing = []
    schemas.check_value(ORDER, {"qty": 1}, "", missing)
    assert missing == ["id is required"]
    for fmt, good, bad in (("date-time", "2026-12-14T09:30:00Z", "2026-12-14 09:30"), ("time", "09:30:00+01:00", "9:30"),
                           ("decimal", "120.50", "1_000")):
        assert schemas._format_holds(fmt, good) and not schemas._format_holds(fmt, bad)


def test_a_forged_answer_and_an_unknown_canonical_form_are_findings():
    ref = SchemaRef("urn:example:Order", "1", connect.schema_digest(ORDER))
    card = SchemaCard.card_of("zG", "zIssuer", 0, 3600, "Order", "", ref)
    forged = SchemaCards(PeerCards(None), querier=lambda c, f: connect.canonical_json({**ORDER, "required": []}))
    assert forged.verify(card) is None and forged.findings()[-1].kind == "digest"
    honest = SchemaCards(PeerCards(None), querier=lambda c, f: connect.canonical_json(ORDER))
    resolved = honest.verify(card)
    assert resolved is not None and resolved.checks and resolved.renderings[CANONICAL] == connect.canonical_json(ORDER)
    parquet = "application/vnd.apache.parquet.schema"   # Parquet and Turtle stay Java's (srad/a2ui-remix.md §6.8)
    parquet_card = SchemaCard.card_of("zG", "zIssuer", 0, 3600, "Order", "", SchemaRef("urn:x", "1", "sha256:00"), parquet)
    assert honest.verify(parquet_card) is None
    assert "not a canonical form this reader holds" in honest.findings()[-1].detail
    with pytest.raises(ValueError, match="not a canonical form a Python peer holds"):
        Schema.of("Order", "urn:x", "1", parquet, "message Order { required binary id (STRING); }")
    with pytest.raises(ValueError, match="names the digest"):
        Schema("Order", SchemaRef("urn:x", "1", "sha256:00"), ORDER)


def test_a_bundle_is_read_and_its_renderings_checked():
    ref = SchemaRef("urn:example:Order", "1", connect.schema_digest(ORDER))
    card = SchemaCard.card_of("zG", "zIssuer", 0, 3600, "Order", "", ref, root="zRoot", size=10, query=False)
    malli = schemas.malli(ORDER)
    bundle = json.dumps({"renderings": {CANONICAL: {"text": connect.canonical_json(ORDER)},
                                        MALLI: {"digest": schemas.text_digest(malli), "text": malli},
                                        JSON_LD: {"digest": "sha256:00", "text": "{}"}}}).encode()
    resolver = SchemaCards(PeerCards(None), fetcher=lambda root: bundle if root == "zRoot" else None)
    resolved = resolver.verify(card)
    assert resolved is not None and resolved.renderings[MALLI] == malli and JSON_LD not in resolved.renderings
    assert [f.kind for f in resolver.findings()] == ["digest"], "the tampered rendering is left out with a finding"


# --------------------------------------------------------- over the fleet

def test_a_python_host_serves_a_typed_asset_and_its_schema_cards_and_a_reader_resolves_them():
    host_peer, reader_peer, rogue_peer = fleet(GROUP, 3)
    orders = Orders()
    order, order_v2 = _order_schemas()
    provider = CountingProvider([{"asset": "orders", "description": "Orders, typed",
                               "conforms_to": [order.ref, SchemaRef(order_v2.ref.iri, order_v2.ref.version)],
                               "items": orders}], [order, order_v2])
    host = ConnectorHost(host_peer, provider, "py-orders").start()
    try:
        (card,) = asset_cards(reader_peer, "orders")
        data_card = DataCard.of(card)
        assert data_card.typed and [f"{r.iri}@{r.version}" for r in data_card.conforms_to] \
            == ["urn:example:Order@1", "urn:example:OrderV2@2"]
        assert data_card.conforms_to[0].digest == order.ref.digest, "the first schema is pinned"
        schema_cards = [c for c in asset_cards(reader_peer) if SchemaCard.of(c) is not None]
        assert sorted(c["asset"] for c in schema_cards) == sorted(
            [f"schema.Order@1~{host_peer.identity.peer_id}", f"schema.OrderV2@2~{host_peer.identity.peer_id}"])

        client = DataQueryClient(reader_peer, "analyst")
        first = client.items(card, {"region": "eu"}, timeout="10s")
        assert first is not None and first.result.schema == order.ref
        assert [i.key for i in first.result.items] == ["1", "3"] and first.values()[0]["qty"] == 2
        assert first.result.servedBy == "py-orders"
        chosen = client.items(card, {"region": "eu"}, timeout="10s", schema=order_v2.ref)
        assert chosen is not None and chosen.result.schema == order_v2.ref
        assert chosen.values() == [{"id": "1", "quantity": 2}, {"id": "3", "quantity": 1}]
        asked = len(provider.asked)
        refused = client.items(card, {"region": "eu"}, timeout="10s", schema=SchemaRef("urn:example:Invoice", "1"))
        assert refused is not None and refused.result.errorCode == "unknown-schema" and refused.result.items == []
        assert len(provider.asked) == asked, "an unlisted schema is refused before the provider runs"

        resolver = SchemaCards(PeerCards(reader_peer), querier=querier_of(client, "10s"))
        resolved = resolver.resolve(first.result.schema)
        assert resolved is not None and resolved.ref == order.ref and resolved.schema == ORDER
        assert resolved.card.card["issuer"] == host_peer.identity.peer_id
        assert resolver.rendering(resolved, MALLI) == schemas.malli(ORDER)
        assert resolver.rendering(resolved, JSON_LD) == schemas.json_ld(ORDER)
        assert resolver.check(first.result, card, card["issuer"]) == []

        bad = DataResult(first.result.queryHash, "orders", [], None, "py-orders", order.ref,
                         [Item("9", "", None, False, {"id": "9", "qty": -1, "status": "lost"})])
        assert [(f.kind, f.key) for f in resolver.check(bad, card, card["issuer"])] == [("schema", "9")]
        other = DataResult("h", "orders", [], None, "py-orders", SchemaRef("urn:example:Invoice", "1", "sha256:00"))
        assert [f.kind for f in resolver.check(other, card, card["issuer"])] == ["not-declared"]
        grouped = DataResult("h", "orders", [], None, "py-orders", order.ref,
                             [Item("open", "", None, False, {"status": "open", "count": 2})])
        assert resolver.check(grouped, card, card["issuer"], aggregate=schemas.aggregate({"groupBy": "status"})) == []
        assert [f.kind for f in resolver.check(grouped, card, card["issuer"])] == ["schema"]
        assert [f.kind for f in resolver.check(first.result, card, rogue_peer.identity.peer_id)] == ["issuer"]

        # a rogue publishes the same IRI and version under another digest, but serves no document: its card
        # never verifies, so it raises no conflict (Java's T2, srad/a2ui-remix.md §10.38) and the host's card
        # resolves; a conflict between two verifying cards is test_schema_default_check.py's
        forged_ref = SchemaRef("urn:example:OrderV2", "2", connect.schema_digest({**ORDER_V2, "required": []}))
        rogue_peer.publish_ad(connect.ASSET_CARD_TYPE, SchemaCard.card_of(
            GROUP, rogue_peer.identity.peer_id, rogue_peer._now_ms(), 3600, "OrderV2", "", forged_ref))
        checker = SchemaCards(PeerCards(reader_peer), querier=querier_of(client, "2s"))
        unnamed = checker.resolve(SchemaRef("urn:example:OrderV2", "2"))
        assert unnamed is not None and unnamed.card.card["issuer"] == host_peer.identity.peer_id
        assert not any(f.kind == "conflict" for f in checker.findings())
        named = checker.resolve(order_v2.ref)
        assert named is not None and named.card.card["issuer"] == host_peer.identity.peer_id

        # only trusted issuers count: with the host untrusted, nothing resolves and the finding says why
        wary = SchemaCards(PeerCards(reader_peer), querier=querier_of(client, "2s"),
                           trusted_issuer=lambda peer: peer != host_peer.identity.peer_id)
        assert wary.resolve(order.ref) is None
        assert "1 card(s) from issuers this reader does not trust" in wary.findings()[-1].detail
        unresolved = wary.check(first.result, card, card["issuer"])
        assert [f.kind for f in unresolved] == ["unresolved"], "the data stands unchecked"
    finally:
        host.close()


def test_the_schema_server_refuses_what_it_cannot_serve():
    order, _ = _order_schemas()
    server = schemas.SchemaServer(lambda: [order])
    (card,) = server.describe_assets("zG", "zI", 0)
    assert SchemaCard.of(card).renderings == [CANONICAL, JSON_LD, MALLI]
    asset = card["asset"]
    canonical = server.query_items(asset, {})
    assert canonical.items[0].value == {"digest": order.ref.digest, "format": CANONICAL,
                                        "text": connect.canonical_json(ORDER)}
    assert server.query_items(asset, {"format": MALLI}).items[0].value["text"] == schemas.malli(ORDER)
    assert server.query_items(asset, {"format": "xsd"}).error_code == "invalid"
    assert server.query_items(asset, {"limit": "1"}).error_code == "unknown-parameter"
    assert server.query_items("schema.Nobody@1~zI", {}) is None
    unmappable = Schema("Odd", SchemaRef("urn:odd", "1"), {"type": "object", "properties": {"x": {"anyOf": []}}})
    (odd,) = schemas.SchemaServer(lambda: [unmappable]).describe_assets("zG", "zI", 0)
    assert SchemaCard.of(odd).renderings == [CANONICAL], "a rendering that cannot map is left off the card"
