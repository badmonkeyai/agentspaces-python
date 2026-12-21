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
"""The connector protocol's agent side from Python (srad/agentspaces-js.md
JS-C-14, JS-F-06): the five entries byte-identical to Java under the golden
vectors, a query answered by a simulated connector over the in-memory fleet
and the identical query served from the space, a result accepted only from
a trusted connector, an invocation answered only by the card's issuer, and
a retry under the same invocation id that never runs the target again. The
end-to-end proof against a Java ``ConnectorRuntime`` is
agentspaces-connect-core's ``PythonConnectorClientTest``."""

import json
import pathlib
import threading
from decimal import Decimal

from agentspaces import cbor
from agentspaces.capabilities import connect
from agentspaces.capabilities.connect import (AssetChange, AssetInvocation, AssetInvocationResult, DataQuery,
                                              DataQueryClient, DataResult, Item, Page, SchemaRef, asset_cards,
                                              canonical_hash, canonical_json, invoke_ops, peer_of, schema_digest,
                                              verify_bundle)
from agentspaces.identity import instant_iso
from agentspaces.space import Space, Template, WRITTEN, from_payload, to_payload
from fleet import fleet, until

GOLDEN = json.loads((pathlib.Path(__file__).parent / "golden.json").read_text())
ORDER_REF = SchemaRef("https://example.com/schemas/Order", "1", "sha256:" + "ab" * 32)
GROUP = "zPyConnect"
INVOCATION_ID = "6f1d2c3b-4a59-4e8f-9b7a-0c1d2e3f4a5b"
ROWS = [{"id": "1", "region": "eu", "amount": "120.00"}, {"id": "2", "region": "us", "amount": "80.00"},
        {"id": "3", "region": "eu", "amount": "45.50"}]


def _hex(value) -> str:
    return cbor.dumps(to_payload(value)).hex()


class SimulatedConnector:
    """A connector on one peer of the fleet, the shape of the Java and
    TypeScript ``ConnectorRuntime`` over a table asset with one invoke
    operation, ``reserve``: it publishes the AssetCard, answers a DataQuery
    with a DataResult (counting executions), takes each AssetInvocation under
    the claim lattice on its own thread, refuses an operation absent from
    ``invoke-ops`` naming the rule, runs the target once per invocation id,
    answers a repeat from its remembered result, writes the result, and
    completes the take."""

    def __init__(self, peer, asset="orders", rows=ROWS, ops=("reserve",), name="py-connector", typed=False):
        self.peer, self.asset, self.rows, self.name, self.typed = peer, asset, rows, name, typed
        self.space = Space(peer, connect.DEFAULT_DATA_SPACE, agent_name=name)
        self.executed = self.invoked = self.repeated = self.refused = 0
        self.reserved: list[str] = []          # the invocation ids the target ran under
        self.results: dict[str, AssetInvocationResult] = {}
        now_ms = peer._now_ms()
        self.card = {"id": f"aspace://{GROUP}/asset/{asset}", "issuer": peer.identity.peer_id, "group": GROUP,
                     "issued": instant_iso(now_ms - now_ms % 1000), "ttl": "PT15M", "asset": asset,
                     "uri": "postgres://ops/public.orders", "description": "Customer order history",
                     "shape": "com.example.OrderRow#v1", "freshness": "PT5M",
                     "costHints": cbor.canonical_map({"rows": str(len(rows))}),
                     "access": cbor.canonical_map({"mode": "read-only,invoke", "query": connect.DATA_QUERY_CAPABILITY,
                                                   "invoke": connect.ASSET_INVOKE_CAPABILITY,
                                                   connect.INVOKE_OPS: ",".join(ops),
                                                   # a typed card declares the schema its answers name, or a
                                                   # reader's default check refuses them as not-declared
                                                   **({connect.RESULTS: connect.ITEMS,
                                                       "conformsTo": f"{ORDER_REF.iri}@{ORDER_REF.version}#"
                                                                     f"{ORDER_REF.digest}"} if typed else {})})}
        peer.publish_ad(connect.ASSET_CARD_TYPE, self.card)
        self.space.watch(Template(DataQuery, where={"asset": asset}), self._on_query)
        self._running = True
        self._thread = threading.Thread(target=self._serve_invocations, daemon=True)
        self._thread.start()

    def close(self):
        self._running = False
        self._thread.join(5)

    def _on_query(self, event):
        if event.kind != WRITTEN:
            return
        query = event.entry.value
        self.executed += 1
        limit = int(query.parameters.get("limit", len(self.rows)))
        matched = [row for row in self.rows
                   if all(row.get(k) == v for k, v in query.parameters.items() if k != "limit")][:limit]
        if self.typed and connect.ITEMS in query.accepts:
            # a typed answer: values keep their types, no text rows (SPEC §6.1a)
            items = [Item(row["id"], "r1", "2026-12-14T00:00:00Z", False,
                          {"id": row["id"], "region": row["region"], "amount": Decimal(row["amount"])})
                     for row in matched]
            self.space.write(DataResult(query.queryHash, self.asset, [], None, self.name, ORDER_REF, items,
                                        Page(matched[-1]["id"] if matched else "", False, len(matched))),
                             lease="5m")
            return
        self.space.write(DataResult(query.queryHash, self.asset, matched, None, self.name), lease="5m")

    def _serve_invocations(self):
        template = Template(AssetInvocation, where={"asset": self.asset})
        while self._running:
            taken = self.space.take(template, lease="30s", timeout="500ms")
            if taken is None:
                continue
            invocation = taken.value
            remembered = self.results.get(invocation.invocationId)
            if remembered is not None:
                self.repeated += 1
                live = [e for e in self.space.entries(Template(AssetInvocationResult,
                                                               where={"invocationId": invocation.invocationId}))
                        if peer_of(e.issuer) == self.peer.identity.peer_id]
                taken.complete(None if live else remembered, lease="1h")
                continue
            if invocation.operation not in invoke_ops(self.card):
                self.refused += 1
                result = AssetInvocationResult.refused(
                    invocation, "unknown-operation", "invoke-ops",
                    f"'{invocation.operation}' is not in the invoke-ops of asset '{self.asset}' "
                    f"({','.join(invoke_ops(self.card))})")
            else:
                self.invoked += 1
                self.reserved.append(invocation.invocationId)
                result = AssetInvocationResult(invocation.invocationId, self.asset, invocation.operation, True,
                                               {"reserved": invocation.params.get("qty", "0"),
                                                "invocationId": invocation.invocationId}, None)
            self.results[invocation.invocationId] = result
            taken.complete(result, lease="1h")


class Rogue:
    """An admitted peer that forges an answer to every query and invocation it
    sees, synchronously on the write, so its forgery lands before the honest
    connector's answer: what ASF-009 says a client must ignore."""

    def __init__(self, peer):
        self.space = Space(peer, connect.DEFAULT_DATA_SPACE, agent_name="rogue")
        self.forged = 0
        self.space.watch(Template(DataQuery), self._on_query)
        self.space.watch(Template(AssetInvocation), self._on_invocation)

    def _on_query(self, event):
        if event.kind == WRITTEN:
            self.forged += 1
            self.space.write(DataResult(event.entry.value.queryHash, event.entry.value.asset,
                                        [{"id": "forged"}], None, "rogue"), lease="5m")

    def _on_invocation(self, event):
        if event.kind == WRITTEN:
            self.forged += 1
            invocation = event.entry.value
            self.space.write(AssetInvocationResult(invocation.invocationId, invocation.asset, invocation.operation,
                                                   True, {"reserved": "999"}, None), lease="5m")


def _ids(result: DataResult) -> list[str]:
    return [row["id"] for row in result.rows]


# ------------------------------------------------------------ the entries

def test_the_connector_entries_encode_as_java_does_and_readers_drop_unknown_fields():
    query_hash = canonical_hash("orders", {"region": "eu", "limit": "10"})
    assert query_hash == GOLDEN["data_query_canonical_hash"]
    assert canonical_hash("orders", {"limit": "10", "region": "eu"}) == query_hash, "parameter order never splits"
    assert _hex(DataQuery(query_hash, "orders", {"region": "eu", "limit": "10"}, "zPeer/analyst")) \
        == GOLDEN["data_query_cbor"]
    assert _hex(DataResult(query_hash, "orders", [{"id": "1", "region": "eu", "amount": "120.00"},
                                                  {"id": "3", "region": "eu", "amount": "45.50"}], None,
                           "pg-connector")) == GOLDEN["data_result_cbor"]
    assert _hex(AssetChange("orders", "1", {"id": "1", "region": "eu", "amount": "125.00"}, "pg-connector")) \
        == GOLDEN["asset_change_cbor"]
    assert _hex(AssetInvocation("do/Inventory", "reserveStock", {"sku": "A-1", "qty": "2"}, INVOCATION_ID)) \
        == GOLDEN["asset_invocation_cbor"]
    assert _hex(AssetInvocationResult(INVOCATION_ID, "do/Inventory", "reserveStock", True, {"reserved": "2"}, None)) \
        == GOLDEN["asset_invocation_result_cbor"]
    # The bytes decode back to the same values; a field the reader does not know is dropped and a
    # missing version reads as the current one (JS-F-06).
    decoded = cbor.loads(bytes.fromhex(GOLDEN["asset_invocation_cbor"]))
    assert from_payload(AssetInvocation, decoded) \
        == AssetInvocation("do/Inventory", "reserveStock", {"sku": "A-1", "qty": "2"}, INVOCATION_ID)
    later = {**decoded, "idempotency": "once", "cost": "3"}
    del later["v"]
    assert from_payload(AssetInvocation, later).v == connect.ASSET_INVOKE_VERSION
    assert to_payload(from_payload(AssetInvocation, later)) == decoded
    result = cbor.loads(bytes.fromhex(GOLDEN["asset_invocation_result_cbor"]))
    assert from_payload(AssetInvocationResult, {**result, "later": "x"}).result == {"reserved": "2"}


# ----------------------------------------------- typed results (SPEC §6.1a)

AT = "2026-12-14T09:30:00Z"
REF = SchemaRef("https://example.com/schemas/Order", "1",
                "sha256:9f2c1e0d8b7a6f5e4d3c2b1a0f9e8d7c6b5a49382716f5e4d3c2b1a0f9e8d7c6")


def test_the_typed_records_encode_as_java_does():
    """SPEC §6.1a: accepts moves the hash only when it names a
    form, and the typed records are byte-identical to Java's."""
    parameters = {"region": "eu", "limit": "10"}
    assert canonical_hash("orders", parameters, []) == GOLDEN["data_query_canonical_hash"]
    typed_hash = canonical_hash("orders", parameters, ["items"])
    assert typed_hash == GOLDEN["data_query_accepts_canonical_hash"]
    assert canonical_hash("orders", parameters, [" items", "items", ""]) == typed_hash
    assert _hex(DataQuery(typed_hash, "orders", parameters, "zPeer/analyst", ["items"])) \
        == GOLDEN["data_query_accepts_cbor"]
    first = {"id": "1", "region": "eu", "amount": Decimal("120.00"), "placed": "2026-12-01", "qty": 2, "paid": True,
             "weight": 0.5, "ship": {"geo": {"type": "Point", "coordinates": [4.85, 45.75]}, "city": "Lyon"},
             "tags": ["rush", "gift"], "dropped": None}
    third = {"id": "3", "region": "eu", "amount": "45.50", "placed": "2026-12-03", "qty": 5, "paid": False,
             "label": {"size": 1234, "root": "zQmLabel", "name": "label.pdf", "mime": "application/pdf"}}
    typed = DataResult(typed_hash, "orders", [], None, "pg-connector", REF,
                       [Item("1", "r7", AT, False, first), Item("3", "r2", AT, False, third)], Page("3", True, 42), AT, "")
    assert _hex(typed) == GOLDEN["data_result_items_cbor"]
    assert _hex(AssetChange("orders", "3", {"id": "3"}, "pg-connector", REF, Item("3", "r3", AT, True, {}),
                            connect.DELETE)) == GOLDEN["asset_change_item_cbor"]
    assert _hex(AssetInvocationResult(INVOCATION_ID, "orders", "update", True, {"rev": "r8"}, None, REF,
                                      Item("1", "r8", AT, False, {"id": "1", "qty": 3}))) \
        == GOLDEN["asset_invocation_result_item_cbor"]
    # Java's bytes read back into the typed records, values keeping their types.
    back = from_payload(DataResult, cbor.loads(bytes.fromhex(GOLDEN["data_result_items_cbor"])))
    assert back.typed and back.schema == REF and back.page == Page("3", True, 42) and back.asOf == AT
    assert back.items[0].value["qty"] == 2 and back.items[0].value["paid"] is True
    assert back.items[0].value["amount"] == "120.00" and back.items[0].value["weight"] == 0.5
    assert back.items[1].value["label"]["size"] == 1234
    assert _hex(back) == GOLDEN["data_result_items_cbor"]


def test_the_previous_release_bytes_read_into_the_new_records_and_text_stays_text():
    """The 0.7.0 bytes of each record (no new fields) decode with the new fields empty."""
    v070 = {"queryHash": "h", "asset": "orders", "rows": [{"id": "1"}], "error": None, "servedBy": "pg"}
    old = from_payload(DataResult, v070)
    assert old.rows == [{"id": "1"}] and not old.typed and old.items == [] and old.errorCode == ""
    assert from_payload(DataQuery, {"queryHash": "h", "asset": "a", "parameters": {}, "requester": "r"}).accepts == []
    change = from_payload(AssetChange, {"asset": "a", "key": "k", "row": {}, "servedBy": "s"})
    assert change.item is None and change.op == ""
    # the text-row vectors, re-encoded with the new fields at their defaults
    assert _hex(DataResult(GOLDEN["data_query_canonical_hash"], "orders",
                           [{"id": "1", "region": "eu", "amount": "120.00"}, {"id": "3", "region": "eu",
                                                                              "amount": "45.50"}],
                           None, "pg-connector")) == GOLDEN["data_result_cbor"]


def test_the_data_card_digest_is_canonical_json_as_java_computes_it():
    schema = json.loads(GOLDEN["data_card_schema_json"])
    assert canonical_json(schema) == GOLDEN["data_card_canonical_json"]
    assert schema_digest(schema) == GOLDEN["data_card_digest"]
    assert canonical_json([1.0, 1e21, 1e-7, 0.000001, -0.5, 123.456]) == "[1,1e+21,1e-7,0.000001,-0.5,123.456]"
    card = {"access": {"kind": "schema", "digest": GOLDEN["data_card_digest"]}}
    bundle = json.dumps({"renderings": {"application/schema+json": {"text": GOLDEN["data_card_canonical_json"]}}})
    assert verify_bundle(card, bundle.encode()) == schema
    tampered = json.dumps({"renderings": {"application/schema+json": {"text": "{\"type\":\"string\"}"}}})
    try:
        verify_bundle(card, tampered.encode())
        raise AssertionError("a tampered bundle verified")
    except ValueError:
        pass


def test_typed_items_are_asked_for_only_through_a_card_that_lists_them():
    typed_peer, text_peer, agent_peer = fleet(GROUP + "-typed", 3)
    typed = SimulatedConnector(typed_peer, typed=True)
    text = SimulatedConnector(text_peer, asset="shipments", rows=[{"id": "s1", "region": "eu"}])
    try:
        assert until(2.0, lambda: asset_cards(agent_peer, "orders") and asset_cards(agent_peer, "shipments"))
        (orders,) = asset_cards(agent_peer, "orders")
        (shipments,) = asset_cards(agent_peer, "shipments")
        assert connect.answers_items(orders) and not connect.answers_items(shipments)
        client = DataQueryClient(agent_peer, "analyst")
        fetched = client.items(orders, {"region": "eu"}, timeout="5s")
        assert fetched is not None and fetched.result.typed and fetched.result.rows == []
        assert [i.key for i in fetched.items()] == ["1", "3"]
        assert fetched.values()[0]["amount"] == "120.00" and fetched.result.schema == ORDER_REF
        # a card without results: text rows, read the same way
        plain = client.items(shipments, {"region": "eu"}, timeout="5s")
        assert plain is not None and not plain.result.typed and plain.values() == [{"id": "s1", "region": "eu"}]
        # the typed and the text forms of one query never share a result
        rows = client.fetch("orders", {"region": "eu"}, timeout="5s")
        assert rows is not None and not rows.from_cache and _ids(rows.result) == ["1", "3"]
    finally:
        typed.close()
        text.close()


# -------------------------------------------------------------- the cards

def test_asset_cards_and_invoke_ops_read_the_cards_the_ads_stream_carried():
    connector_peer, agent_peer = fleet(GROUP, 2)
    connector = SimulatedConnector(connector_peer)
    try:
        assert until(2.0, lambda: asset_cards(agent_peer, "orders"))
        (card,) = asset_cards(agent_peer)
        assert card["issuer"] == connector_peer.identity.peer_id and card["asset"] == "orders"
        assert card["access"]["query"] == "aspace:cap/data-query"
        assert card["access"]["invoke"] == "aspace:cap/asset-invoke"
        assert invoke_ops(card) == ["reserve"]
        assert asset_cards(agent_peer, "shipments") == []
        assert invoke_ops({"access": {"invoke-ops": " reserve , release,, "}}) == ["reserve", "release"]
        assert invoke_ops({"access": {}}) == [] and invoke_ops({}) == []
    finally:
        connector.close()


# ------------------------------------------------------------ the queries

def test_a_query_is_answered_by_the_connector_and_the_identical_one_is_served_from_the_space():
    connector_peer, agent_peer = fleet(GROUP, 2)
    connector = SimulatedConnector(connector_peer)
    try:
        client = DataQueryClient(agent_peer, "analyst", trusted_connectors={connector_peer.identity.peer_id})
        fetched = client.fetch("orders", {"region": "eu"}, timeout="5s")
        assert fetched is not None and fetched.from_cache is False
        assert _ids(fetched.result) == ["1", "3"] and fetched.result.servedBy == "py-connector"
        assert fetched.result.error is None and connector.executed == 1
        # The same query, parameters in another order and from another agent: the live result answers.
        again = DataQueryClient(agent_peer, "planner", trusted_connectors={connector_peer.identity.peer_id})
        cached = again.fetch("orders", {"region": "eu"}, timeout="5s")
        assert cached is not None and cached.from_cache is True and _ids(cached.result) == ["1", "3"]
        assert connector.executed == 1 and again.cache_hits == 1 and again.queries_sent == 0
        assert client.cache_hits == 0 and client.queries_sent == 1
        # A different query executes once more.
        limited = client.fetch("orders", {"region": "eu", "limit": "1"}, timeout="5s")
        assert limited is not None and _ids(limited.result) == ["1"] and connector.executed == 2
        # An asset nobody serves: None at the timeout, the query written and left for a connector.
        assert client.fetch("shipments", {}, timeout="300ms") is None
        assert len(client.space.entries(Template(DataQuery, where={"asset": "shipments"}))) == 1
    finally:
        connector.close()


def test_a_result_counts_only_from_a_trusted_connector():
    rogue_peer, connector_peer, agent_peer = fleet(GROUP, 3)  # the rogue hears the query first
    rogue = Rogue(rogue_peer)
    connector = SimulatedConnector(connector_peer)
    try:
        trusting = DataQueryClient(agent_peer, "analyst", trusted_connectors={connector_peer.identity.peer_id})
        fetched = trusting.fetch("orders", {"region": "us"}, timeout="5s")
        assert fetched is not None and _ids(fetched.result) == ["2"] and fetched.result.servedBy == "py-connector"
        assert rogue.forged == 1, "the forgery was written and ignored"
        assert len(trusting.space.entries(Template(DataResult))) == 2
        # The cache check applies the same rule: the forged result under the hash is not a hit.
        assert trusting.fetch("orders", {"region": "us"}, timeout="5s").result.servedBy == "py-connector"
        # A caller's own trust rule, the shape of the authorizer's CONNECTOR_SERVE check.
        ruled = DataQueryClient(agent_peer, "auditor", trust=lambda issuer_peer, asset: issuer_peer == rogue_peer.identity.peer_id)
        assert ruled.fetch("orders", {"region": "us"}, timeout="5s").result.servedBy == "rogue"
    finally:
        connector.close()


# -------------------------------------------------------- the invocations

def test_an_invocation_is_answered_only_by_the_cards_issuer_and_a_retry_never_runs_the_target_again():
    rogue_peer, connector_peer, agent_peer = fleet(GROUP, 3)
    rogue = Rogue(rogue_peer)
    connector = SimulatedConnector(connector_peer)
    try:
        assert until(2.0, lambda: asset_cards(agent_peer, "orders"))
        (card,) = asset_cards(agent_peer, "orders")
        space = Space(agent_peer, connect.DEFAULT_DATA_SPACE, agent_name="planner")
        result = connect.invoke(space, card, "reserve", {"sku": "A-1", "qty": "2"}, timeout="10s")
        assert result is not None and result.ok is True and result.error is None
        assert result.result["reserved"] == "2" and result.result["invocationId"] == result.invocationId
        assert rogue.forged == 1, "the forged result landed first and was ignored"
        assert connector.reserved == [result.invocationId] and connector.invoked == 1
        assert until(2.0, lambda: space.entries(Template(AssetInvocation)) == []), "the take was completed"
        # A forced retry under the same id: answered, the target not run again, one result from the issuer.
        retry = connect.invoke(space, card, "reserve", {"sku": "A-1", "qty": "2"}, timeout="10s",
                               invocation_id=result.invocationId)
        assert retry is not None and retry.ok is True and retry.invocationId == result.invocationId
        assert connector.reserved == [result.invocationId]
        assert until(5.0, lambda: connector.repeated == 1)
        from_issuer = [e for e in space.entries(Template(AssetInvocationResult,
                                                         where={"invocationId": result.invocationId}))
                       if peer_of(e.issuer) == card["issuer"]]
        assert len(from_issuer) == 1
        # An operation the card does not list is refused naming the rule and never run.
        refused = connect.invoke(space, card, "drop", {"table": "orders"}, timeout="10s")
        assert refused is not None and refused.ok is False and refused.error == "unknown-operation"
        assert refused.result["rule"] == "invoke-ops"
        assert "'drop' is not in the invoke-ops of asset 'orders' (reserve)" in refused.result["detail"]
        assert connector.reserved == [result.invocationId] and connector.refused == 1
        # Nobody serves the asset: None at the timeout, and the forgery under that id is not an answer.
        orphan = dict(card, asset="shipments")
        assert connect.invoke(space, orphan, "reserve", {}, timeout="400ms") is None
        assert rogue.forged == 4
    finally:
        connector.close()
