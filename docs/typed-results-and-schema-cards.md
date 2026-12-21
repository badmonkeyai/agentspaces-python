# Typed results and schema cards

Written for: Python developers who query typed data, or serve it, with agentspaces-client.

A data query can answer typed records that name their schema (SPEC §6.1a). Data and schema are both assets:

- A **data card** is the AssetCard of a data asset. Its `access.conformsTo` lists the schemas its data conforms to, as
  `<iri>@<version>`, each optionally pinned as `<iri>@<version>#<digest>`.
- A **schema card** is the AssetCard of a schema. Its id and asset are `schema.<name>@<version>~<issuer>`. Its digest
  is `sha256:` over the canonical document's canonical bytes (RFC 8785 canonical JSON for JSON Schema). A reader
  queries it for the document, like any data.

`agentspaces/capabilities/schemas.py` holds both sides. It ports `DataCard`, `SchemaCard`, `SchemaCards` and
`SchemaCards.Server` from agentspaces-connect-core, and adds a small connector host.

## Reading

```python
from agentspaces.capabilities.connect import DataQueryClient, SchemaRef, asset_cards
from agentspaces.capabilities.schemas import DataCard, PeerCards, SchemaCards, querier_of, MALLI

card = asset_cards(peer, "orders")[0]
client = DataQueryClient(peer, "analyst")
fetched = client.items(card, {"region": "eu"})          # typed items when the card lists them, from its issuer only
DataCard.of(card).conforms_to                           # [SchemaRef(iri, version, digest), ...]

schemas = SchemaCards(PeerCards(peer), querier=querier_of(client))
resolved = schemas.resolve(fetched.result.schema)        # read by query from the card's issuer, digest checked
findings = schemas.check(fetched.result, card, card["issuer"])   # [] when the result holds
schemas.rendering(resolved, MALLI)                       # a rendering the issuer derives, by query

# choose one of the card's schemas: accepts names schema:<iri>@<version>
other = client.items(card, {"region": "eu"}, schema=SchemaRef("urn:example:OrderCents", "1"))
other.result.errorCode                                   # "unknown-schema" when the provider cannot answer in it
```

**The check is on by default** (srad/a2ui-remix.md §6.8, Phase C decision 2). `client.items(card, ...)` checks a typed
answer with `SchemaCards.check` (`schemas.checked`): the result entry's verified writer against the card's issuer, the
schema against the card's `conformsTo`, the digest against a verified schema card, and each item against the schema
(an aggregate's items are not checked as records). A result with an `issuer`, `not-declared` or `digest` finding is
refused: no items, `errorCode` `untrusted-result`, the finding's words in `error`. An item that fails its schema is
left out and the others stand. `fetched.findings` holds what was found, and `unresolved` (no schema card can be read)
leaves the result standing. The client builds its resolver over its own peer, trusting every admitted peer's schema
cards; pass `DataQueryClient(peer, name, schema_cards=...)` for another (one that trusts fewer issuers, say).

```python
client.items(card, {"region": "eu"}, check=False)                    # this read as it came
DataQueryClient(peer, "analyst", check_schemas=False)               # every read of this client as it came
```

The findings are Java's:

| Kind | When |
| --- | --- |
| `issuer` | the result came from another peer than the data card's issuer |
| `not-declared` | the result names a schema its data card does not list (or not with the pinned digest); treat it as untrusted |
| `digest` | a document or a result fails the digest a trusted card names |
| `conflict` | one IRI and version is published under two digests; nothing is picked |
| `schema` | an item fails the schema; its key is named and the other items stand |
| `unresolved` | no trusted card could be read; the data stands unchecked |

An aggregate's result (`groupBy` or `metrics` among the parameters) names the record schema it was computed over, but
its items are groups and metrics. Pass `aggregate=schemas.aggregate(parameters)` to `check`, and its items are not
checked as records.

A Python peer holds five canonical forms, with Java's digests and Java's JSON Schema mappings
(`agentspaces.capabilities.schema_forms`): JSON Schema, Malli (canonical EDN), Avro (the Parsing Canonical Form with
each `logicalType`, and a decimal's `precision` and `scale`, kept), Iceberg and CSVW (canonical JSON). It verifies a
card in any of them and checks items through the JSON Schema the form maps to. A host publishes one with
`Schema.of(name, iri, version, form, text)`; its card serves the text as written, the JSON Schema it maps to, and the
renderings derived from that. A card whose canonical form is Parquet or Turtle is `unresolved` here, as it is on a Java
peer whose classpath lacks the form.

## Operations and changes

`ConnectorRuntime` answers `AssetInvocation`s as Java's does. A `TypedProvider` asset declares its operations, and
their `effects` and `hitl` desk go on its card as `effects.<op>` and `hitl.<op>`:

```python
from agentspaces.capabilities import hitl
from agentspaces.capabilities.schemas import ConnectorRuntime, InvokeResult, TypedProvider

provider = TypedProvider([{"asset": "claims", "conforms_to": [claim_ref], "items": claims,
                           "operations": {"pay": {"run": pay, "effects": "write", "hitl": desk_card_id}}}])
gate = hitl.ApprovalGate(lambda: asset_cards(peer), space_of=lambda desk: Space(peer, hitl.space_of(desk)))
ConnectorRuntime(peer, provider, "py-claims", approval_gate=gate).start()
```

- An operation the card's `invoke-ops` does not list is refused with `unknown-operation`, and a requester the
  `authorizer(requester, asset, operation)` refuses with `refused-scope`; neither reaches the provider.
- An operation whose card names a desk in `hitl.<op>` runs only with `approval=<the ask's invocation id>` among its
  parameters, once the desk approved that call's arguments; the refusals are `approval-required`, `approval-pending`,
  `approval-refused`, `approval-mismatch`, `approval-expired` and `approval-used`, as Java's `ApprovalGate` names them.
- An operation runs once per invocation id: a retry is answered from the remembered result. Its claim is renewed at
  half its lease while it runs, and a result whose claim lapsed completes nothing.
- A provider with `materialize(sink)` calls `sink(Change(asset, key, row, schema, item, op))` per source change; each
  becomes an `AssetChange` leased for the asset's freshness window.

## Serving

```python
from agentspaces.capabilities.connect import Item, SchemaRef
from agentspaces.capabilities.schemas import ConnectorHost, Schema, TypedProvider

order = Schema("Order", SchemaRef("urn:example:Order", "1"), ORDER_JSON_SCHEMA, ["id"], "An order")

def items(parameters, schema):          # the items in the schema asked for, or None (then unknown-schema)
    if schema.iri == "urn:example:Order":
        return [Item(r["id"], "r1", None, False, r) for r in rows(parameters)]
    return None

provider = TypedProvider([{"asset": "orders", "conforms_to": [order.ref], "items": items}], [order])
host = ConnectorHost(peer, provider, "py-orders").start()
...
host.close()
```

`ConnectorHost` runs two `ConnectorRuntime`s on the peer's data space:

- One answers the provider's `DataQuery`s. It drops a query whose hash is forged. It answers typed items when the
  asker accepts them, and text rows otherwise. A schema the asker names in `accepts` that the data card does not list is
  refused with `unknown-schema` before the provider runs.
- The other, `<name>-schemas`, publishes a schema card for each of the provider's schemas and answers its queries. With
  no `format` it answers the canonical JSON Schema; with `format` it answers a rendering derived from it. The
  renderings are JSON-LD (`application/ld+json`) and Malli (`application/edn;profile=malli`), the bytes Java's
  `SchemaRenderings` writes.

A `Schema` whose digest is empty computes it; an empty version is the digest's first 12 hex digits.

### Cached answers and withdrawing them

A query's answer stays in the data space for the asset's freshness window, and every identical query (the same
canonical hash) is served by it. These rules match Java's `ConnectorRuntime`:

- **Pull once.** A query whose hash already has a live answer that this runtime wrote is completed by that answer, and
  the provider is not called again (`served_from_space` counts these). A result that another peer wrote never counts,
  so a planted result cannot stop the provider from answering.
- **Withdrawing.** `runtime.withdraw_results(asset)` (CC-L-09) cancels the asset's live answers and returns how many it
  cancelled. Call it on every change to the source, as a records provider does. The next query then reaches the
  source.
- **A change while an answer is read** (srad/a2ui-remix.md §10.22). The runtime counts each asset's changes. It notes
  the count before it reads the source and checks it again after it has written and registered the answer. If the
  count moved, the answer withdraws itself and reads the source again, at most `ANSWER_RETRIES` (3) times.
- **A change that keeps landing** (L12). After the last retry, the last answer stands for at most 2 s
  (`CAPPED_ANSWER_LEASE_MS`), or for the asset's freshness when that is shorter, and the runtime logs one warning.

## Proof

- `tests/test_connector_answer_race.py`: withdrawing, a change while an answer is read, the 2 s cap, pull once,
  and another peer's result that never counts.
- `tests/test_schema_cards.py`: the views, `accepts`, and the renderings against vectors Java wrote
  (`tests/schema_vectors/`). Over the in-memory fleet, a host and a reader exercise every finding.
- agentspaces-connect-core `SchemaCardsCrossLanguageTest`: a Java host and this reader, then this host and a Java reader
  (`tests/workers/schema_worker.py`).
