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
"""The default digest check and the conflict state (SPEC §6.1a, "Resolving and trust"; Java's conflict and
digest-reuse rules, ported). ``DataQueryClient.items`` through a card checks a typed result with ``SchemaCards.check`` by default: a
result whose digest no verified schema card publishes is refused, an item that fails its schema is left out, and
``check=False`` (or ``check_schemas=False``) opts out. ``SchemaCards`` counts the digests of the cards live now
whose documents verify, so a conflict clears once the stale card lapses, and an unreadable card raises none. No
sleeps: the in-memory fleet delivers ads and writes in-process, and the conflict tests list cards by hand."""

from agentspaces.capabilities import connect
from agentspaces.capabilities.connect import DataQueryClient, DataResult, Item, SchemaRef, asset_cards
from agentspaces.capabilities.schemas import (UNTRUSTED_RESULT, ConnectorHost, Schema, SchemaCard, SchemaCards,
                                              TypedProvider)
from fleet import fleet

GROUP = "zPySchemaDefaultCheck"
ORDER = {"$id": "urn:example:Order", "type": "object", "required": ["id", "qty"],
         "properties": {"id": {"type": "string"}, "qty": {"type": "integer", "minimum": 0}}}
ORDER_ALT = {**ORDER, "required": ["id"]}
ROWS = [{"id": "1", "qty": 2}, {"id": "2", "qty": 5}]


def _host(peer, conforms_to, rows, name):
    order = Schema("Order", SchemaRef("urn:example:Order", "1"), ORDER, ["id"])
    provider = TypedProvider([{"asset": "orders", "conforms_to": [conforms_to],
                               "items": lambda parameters, schema: [Item(r["id"], "", None, False, dict(r))
                                                                    for r in rows]}], [order])
    return ConnectorHost(peer, provider, name).start(), order


def test_a_forged_digest_is_refused_by_default_and_the_opt_out_lets_it_through():
    host_peer, reader_peer = fleet(GROUP + "-forged", 2)
    forged = SchemaRef("urn:example:Order", "1", connect.schema_digest(ORDER_ALT))
    # the data card pins (and the answer names) a digest the published schema card does not have
    host, order = _host(host_peer, forged, ROWS, "py-forged")
    try:
        (card,) = asset_cards(reader_peer, "orders")
        client = DataQueryClient(reader_peer, "analyst")
        refused = client.items(card, {}, timeout="10s")
        assert refused is not None and refused.result.items == [] and refused.result.errorCode == UNTRUSTED_RESULT
        assert refused.result.error.startswith("the result of orders does not hold: ")
        assert [f.kind for f in refused.findings if f.kind != "unresolved"] == ["digest"]
        assert order.ref.digest in refused.result.error, "the finding names the published digest"
        assert refused.writer is not None and connect.peer_of(refused.writer) == host_peer.identity.peer_id

        opted = client.items(card, {}, timeout="10s", check=False)
        assert opted is not None and [i.key for i in opted.result.items] == ["1", "2"] and opted.findings == []
        unchecked = DataQueryClient(reader_peer, "trusting", check_schemas=False).items(card, {}, timeout="10s")
        assert unchecked is not None and [i.key for i in unchecked.result.items] == ["1", "2"]
    finally:
        host.close()


def test_an_item_that_fails_its_schema_is_left_out_with_a_finding_and_a_clean_result_stands():
    host_peer, reader_peer = fleet(GROUP + "-items", 2)
    honest = SchemaRef("urn:example:Order", "1", connect.schema_digest(ORDER))
    host, _ = _host(host_peer, honest, ROWS + [{"id": "9", "qty": "many"}], "py-items")
    try:
        (card,) = asset_cards(reader_peer, "orders")
        client = DataQueryClient(reader_peer, "analyst")
        fetched = client.items(card, {}, timeout="10s")
        assert fetched is not None and fetched.result.errorCode == "" and fetched.result.error is None
        assert [i.key for i in fetched.result.items] == ["1", "2"], "the failing item is left out"
        assert [(f.kind, f.key) for f in fetched.findings] == [("schema", "9")]
        grouped = client.items(card, {"groupBy": "qty"}, timeout="10s")
        assert grouped is not None and grouped.findings == [], "an aggregate's items are not checked as records"
    finally:
        host.close()


class ListedCards:
    """Cards listed by hand: ``live`` is what the group holds now (a card that lapsed is removed)."""

    def __init__(self, *cards):
        self.live = list(cards)

    def local(self, shape):
        return [c for c in self.live if c.get("shape") == shape]

    def remote(self, shape):
        return self.local(shape)


def _card(issuer, schema):
    return SchemaCard.card_of("zG", issuer, 0, 3600, "Order", "",
                              SchemaRef("urn:example:Order", "1", connect.schema_digest(schema)))


def test_a_conflict_clears_once_the_stale_card_lapses_and_is_reported_again_if_it_returns():
    a, b = _card("zA", ORDER), _card("zB", ORDER_ALT)
    documents = {"zA": connect.canonical_json(ORDER), "zB": connect.canonical_json(ORDER_ALT)}
    cards = ListedCards(a, b)
    resolver = SchemaCards(cards, querier=lambda card, format: documents.get(card["issuer"]))
    unnamed = SchemaRef("urn:example:Order", "1")
    assert resolver.resolve(unnamed) is None
    assert resolver.resolve(unnamed) is None
    assert [f.kind for f in resolver.findings()].count("conflict") == 1, "reported once while it stands"

    cards.live.remove(b)   # the stale card's lease lapsed
    resolved = resolver.resolve(unnamed)
    assert resolved is not None and resolved.card.card["issuer"] == "zA", "the conflict cleared"

    cards.live.append(b)   # it comes back
    assert resolver.resolve(unnamed) is None
    assert [f.kind for f in resolver.findings()].count("conflict") == 2, "reported again"


def test_a_card_that_does_not_verify_raises_no_conflict():
    a, unreadable = _card("zA", ORDER), _card("zC", ORDER_ALT)
    resolver = SchemaCards(ListedCards(a, unreadable),
                           querier=lambda card, format: connect.canonical_json(ORDER) if card["issuer"] == "zA" else None)
    resolved = resolver.resolve(SchemaRef("urn:example:Order", "1"))
    assert resolved is not None and resolved.card.card["issuer"] == "zA"
    assert "conflict" not in [f.kind for f in resolver.findings()]
    # a result naming the unreadable card's digest is judged against the digests that verify: it does not hold
    forged = DataResult("h", "orders", [], None, "s", SchemaRef("urn:example:Order", "1", connect.schema_digest(ORDER_ALT)),
                        [Item("1", "", None, False, {"id": "1", "qty": 1})])
    assert [f.kind for f in resolver.check(forged)] == ["digest"]


def test_a_digest_verified_for_one_iri_is_not_reused_for_another():
    first = _card("zA", ORDER)
    other = SchemaCard.card_of("zG", "zA", 0, 3600, "Invoice", "",
                               SchemaRef("urn:example:Invoice", "1", connect.schema_digest(ORDER)))
    resolver = SchemaCards(ListedCards(first, other),
                           querier=lambda card, format: connect.canonical_json(ORDER) if "Order" in card["asset"] else None)
    assert resolver.verify(first) is not None
    assert resolver.verify(other) is None, "the Invoice card's own document was never read"
