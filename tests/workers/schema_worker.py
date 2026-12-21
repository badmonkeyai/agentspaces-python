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
"""The Python worker of the Java cross-language schema card test
(agentspaces-connect-core ``SchemaCardsCrossLanguageTest``; srad/a2ui-remix.md
§6.3.6 L5, §10.21). It dials a Java seed over tcp and joins by the founding.

``read <asset>``: finds the asset's data card, queries typed items through it,
resolves and verifies the schema card the result names by query to its issuer,
checks the result, chooses the data card's second schema through ``accepts``, is
refused an unlisted one, reads the Malli and JSON-LD renderings by query, and
prints one JSON line.

``serve <asset>``: runs a Python ``ConnectorHost`` whose typed asset conforms to
two JSON Schemas and publishes and answers their schema cards; prints ``up`` and
stops on ``stop`` from stdin.

The canonical forms (srad/a2ui-remix.md §6.8, agentspaces-connect-schemas'
``SchemaFormsCrossLanguageTest``), each reading ``request.json`` in a directory the
Java test writes (``vectors``: ``{file, form}``; ``schemas``: ``{name, iri, form, file}``):

- ``forms <dir>`` (no network): one line per vector, its digest, canonical text and
  the JSON Schema it maps to, and the Malli rendering of a JSON Schema document;
- ``read-forms <dir>``: resolves and verifies each schema's card (``<iri>@1``) by query;
- ``serve-forms <dir>``: publishes each schema as a schema card of its form.

    python tests/workers/schema_worker.py <host> <port> <founding> read|serve <asset> [maxSeconds]
    python tests/workers/schema_worker.py <host> <port> <founding> read-forms|serve-forms <dir> [maxSeconds]
    python tests/workers/schema_worker.py forms <dir>

Ads are awaited on the peer's own intake (its ``accept_ad`` wrapped), never by a
timed poll.
"""

import json
import pathlib
import sys
import threading
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[2]))

from agentspaces.capabilities import schema_forms, schemas  # noqa: E402
from agentspaces.capabilities.connect import canonical_json  # noqa: E402
from agentspaces.capabilities.connect import DataQueryClient, Item, SchemaRef, asset_cards  # noqa: E402
from agentspaces.capabilities.schemas import (DataCard, PeerCards, Schema, SchemaCards,  # noqa: E402
                                              TypedProvider, querier_of)
from agentspaces.identity import Identity, group_id_from_founding  # noqa: E402
from agentspaces.peer import Peer  # noqa: E402

ORDER_CENTS = {"$id": "urn:example:OrderCents", "title": "Order in cents", "type": "object",
               "required": ["id", "cents"], "properties": {"id": {"type": "string"}, "cents": {"type": "integer"},
                                                          "placed": {"type": "string", "format": "date"}}}
ORDER = {"$id": "urn:example:Order", "type": "object", "additionalProperties": False, "required": ["id", "amount"],
         "properties": {"id": {"type": "string"}, "amount": {"type": "string", "format": "decimal"},
                        "region": {"enum": ["eu", "us"]}, "qty": {"type": "integer", "minimum": 0}}}
ROWS = [{"id": "1", "amount": "120.00", "region": "eu", "qty": 2}, {"id": "2", "amount": "80.00", "region": "us", "qty": 1},
        {"id": "3", "amount": "45.50", "region": "eu", "qty": 5}]


def out(report: dict) -> None:
    print(json.dumps(report, separators=(",", ":")), flush=True)


def watch_ads(peer) -> threading.Condition:
    """Wraps the peer's ad intake so a waiter wakes on each admitted advertisement."""
    arrived = threading.Condition()
    accept = peer.accept_ad

    def accept_and_signal(stored):
        entry = accept(stored)
        with arrived:
            arrived.notify_all()
        return entry
    peer.accept_ad = accept_and_signal
    return arrived


def await_ads(peer, arrived, check, deadline):
    with arrived:
        while True:
            found = check()
            if found or time.monotonic() >= deadline:
                return found
            arrived.wait(deadline - time.monotonic())


def read(peer, arrived, asset: str, deadline: float) -> int:
    peer.pull_ads()
    card = await_ads(peer, arrived, lambda: next(iter(asset_cards(peer, asset)), None), deadline)
    if card is None:
        out({"ok": False, "reason": f"no {asset} AssetCard in the ads", "ads": len(peer.ads)})
        return 2
    data_card = DataCard.of(card)
    shapes = [r.shape for r in data_card.conforms_to]
    await_ads(peer, arrived, lambda: all(any(c.get("shape") == s for c in asset_cards(peer)) for s in shapes), deadline)
    remaining = lambda: max(1.0, deadline - time.monotonic())  # noqa: E731
    client = DataQueryClient(peer, "py-reader")
    fetched = client.items(card, {"region": "eu"}, timeout=remaining())
    if fetched is None:
        out({"ok": False, "reason": "the typed query was not answered"})
        return 3
    resolver = SchemaCards(PeerCards(peer), querier=querier_of(client, remaining()))
    resolved = resolver.resolve(fetched.result.schema)
    findings = resolver.check(fetched.result, data_card, card["issuer"])
    second = data_card.conforms_to[1] if len(data_card.conforms_to) > 1 else None
    chosen = None if second is None else client.items(card, {"region": "eu"}, timeout=remaining(), schema=second)
    chosen_resolved = None if chosen is None or chosen.result.schema is None else resolver.resolve(chosen.result.schema)
    refused = client.items(card, {"region": "eu"}, timeout=remaining(), schema=SchemaRef("urn:example:Nobody", "1"))
    report = {
        "ok": resolved is not None and fetched.result.typed,
        "conformsTo": [f"{r.iri}@{r.version}" for r in data_card.conforms_to],
        "schema": fetched.result.schema.iri if fetched.result.schema else None,
        "keys": [i.key for i in fetched.result.items],
        "values": fetched.values(),
        "digest": None if resolved is None else resolved.ref.digest,
        "cardIssuer": None if resolved is None else resolved.card.card["issuer"],
        "schemaDocument": None if resolved is None else resolved.schema,
        "findings": [f.kind for f in findings] + [f"{f.kind}:{f.detail}" for f in resolver.findings()],
        "chosenSchema": None if chosen is None or chosen.result.schema is None else chosen.result.schema.iri,
        "chosenValues": None if chosen is None else chosen.values(),
        "chosenDigest": None if chosen_resolved is None else chosen_resolved.ref.digest,
        "chosenFindings": None if chosen is None else [f.kind for f in resolver.check(chosen.result, data_card,
                                                                                         card["issuer"])],
        "refused": None if refused is None else refused.result.errorCode,
        "malli": None if resolved is None else resolver.rendering(resolved, schemas.MALLI),
        "jsonLd": None if resolved is None else resolver.rendering(resolved, schemas.JSON_LD),
    }
    out(report)
    return 0 if report["ok"] else 4


def serve(peer, asset: str, deadline: float) -> int:
    order = Schema("Order", SchemaRef("urn:example:Order", "1"), ORDER, ["id"], "An order")
    cents = Schema("OrderCents", SchemaRef("urn:example:OrderCents", "1"), ORDER_CENTS, ["id"])

    def items(parameters, schema):
        rows = [r for r in ROWS if parameters.get("region", r["region"]) == r["region"]]
        if schema.iri == "urn:example:Order":
            return [Item(r["id"], "r1", None, False, dict(r)) for r in rows]
        if schema.iri == "urn:example:OrderCents":
            return [Item(r["id"], "r1", None, False, {"id": r["id"], "cents": int(round(float(r["amount"]) * 100))})
                    for r in rows]
        return None
    provider = TypedProvider([{"asset": asset, "description": "Orders from Python",
                               "conforms_to": [SchemaRef(order.ref.iri, order.ref.version),
                                               SchemaRef(cents.ref.iri, cents.ref.version)],
                               "items": items}], [order, cents])
    host = schemas.ConnectorHost(peer, provider, "py-orders", poll="500ms").start()
    out({"event": "up", "peerId": peer.identity.peer_id, "orderDigest": order.ref.digest,
         "centsDigest": cents.ref.digest, "cards": [c["asset"] for c in asset_cards(peer)
                                                    if c["issuer"] == peer.identity.peer_id]})
    stop = threading.Event()

    def stdin():
        for line in sys.stdin:
            if line.strip() == "stop":
                break
        stop.set()
    threading.Thread(target=stdin, daemon=True).start()
    stop.wait(max(0.0, deadline - time.monotonic()))
    host.close()
    out({"event": "done", "executed": host.runtime.executed, "typed": host.runtime.typed_answers,
         "refused": host.runtime.refused, "schemaQueries": host.schema_runtime.executed})
    return 0


def _request(directory: str) -> dict:
    return json.loads((pathlib.Path(directory) / "request.json").read_text("utf-8"))


def forms(directory: str) -> int:
    """Each vector's digest, canonical text and JSON Schema, as this port computes them."""
    for v in _request(directory).get("vectors", []):
        text = (pathlib.Path(directory) / v["file"]).read_text("utf-8")
        line = {"file": v["file"], "form": v["form"], "held": schema_forms.holds(v["form"])}
        try:
            line["digest"] = schema_forms.digest(v["form"], text)
            line["canonical"] = schema_forms.canonical_bytes(v["form"], text).decode("utf-8")
        except ValueError as e:
            line["error"] = str(e)
        try:
            line["jsonSchema"] = canonical_json(schema_forms.json_schema(v["form"], text))
        except ValueError:
            line["jsonSchema"] = None
        if v["form"] == schemas.CANONICAL:
            line["malli"] = schemas.malli(json.loads(text))
        out(line)
    out({"event": "done"})
    return 0


def read_forms(peer, arrived, directory: str, deadline: float) -> int:
    wanted = _request(directory).get("schemas", [])
    peer.pull_ads()
    await_ads(peer, arrived, lambda: all(any(c.get("shape") == f"schema:{s['iri']}@1" for c in asset_cards(peer))
                                          for s in wanted), deadline)
    client = DataQueryClient(peer, "py-forms-reader")
    resolver = SchemaCards(PeerCards(peer), querier=querier_of(client, max(1.0, deadline - time.monotonic())))
    cards = []
    for s in wanted:
        resolved = resolver.resolve(SchemaRef(s["iri"], "1"))
        cards.append({"iri": s["iri"], "digest": None if resolved is None else resolved.ref.digest,
                      "form": None if resolved is None else resolved.card.form,
                      "jsonSchema": None if resolved is None else canonical_json(resolved.schema),
                      "text": None if resolved is None else resolver.rendering(resolved, s["form"])})
    ok = all(c["digest"] is not None for c in cards)
    out({"ok": ok, "cards": cards, "findings": [f"{f.kind}:{f.detail}" for f in resolver.findings()]})
    return 0 if ok else 4


def serve_forms(peer, directory: str, deadline: float) -> int:
    given = [Schema.of(s["name"], s["iri"], "1", s["form"], (pathlib.Path(directory) / s["file"]).read_text("utf-8"))
             for s in _request(directory).get("schemas", [])]
    host = schemas.ConnectorHost(peer, TypedProvider([], given), "py-forms", poll="500ms").start()
    out({"event": "up", "peerId": peer.identity.peer_id, "digests": {s.ref.iri: s.ref.digest for s in given}})
    stop = threading.Event()

    def stdin():
        for line in sys.stdin:
            if line.strip() == "stop":
                break
        stop.set()
    threading.Thread(target=stdin, daemon=True).start()
    stop.wait(max(0.0, deadline - time.monotonic()))
    host.close()
    out({"event": "done", "schemaQueries": host.schema_runtime.executed})
    return 0


def main() -> int:
    if sys.argv[1] == "forms":
        return forms(sys.argv[2])
    host, port, founding, mode, asset = sys.argv[1:6]
    max_seconds = float(sys.argv[6]) if len(sys.argv) > 6 else 90.0
    deadline = time.monotonic() + max_seconds
    peer = Peer(Identity.generate(), group_id_from_founding(founding.encode("utf-8")))
    arrived = watch_ads(peer)
    peer.connect(host, int(port))
    try:
        if mode == "read-forms":
            return read_forms(peer, arrived, asset, deadline)
        if mode == "serve-forms":
            return serve_forms(peer, asset, deadline)
        return read(peer, arrived, asset, deadline) if mode == "read" else serve(peer, asset, deadline)
    finally:
        peer.close()


if __name__ == "__main__":
    sys.exit(main())
