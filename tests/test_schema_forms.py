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
"""The canonical forms a Python peer holds (srad/a2ui-remix.md §6.8: Malli, Avro with L10, Iceberg
and CSVW beside JSON Schema): every vector in ``schema_vectors/forms/`` digests, canonicalizes and maps
to JSON Schema exactly as Java's ``SchemaForms`` does (``forms.json`` was written by Java), an Avro
logical type reaches the digest, canonical EDN refuses what it must, and over the in-memory fleet a
Python host publishes a card of each form that a reader verifies by query and checks items through.
The cross-language proof against Java is agentspaces-connect-schemas' ``SchemaFormsCrossLanguageTest``.
No sleeps."""

import json
import pathlib

import pytest

from agentspaces.capabilities import connect, schema_forms
from agentspaces.capabilities.connect import DataResult, Item, SchemaRef, asset_cards
from agentspaces.capabilities.schema_forms import AVRO, CSVW, ICEBERG, MALLI, Keyword
from agentspaces.capabilities.schemas import (CANONICAL, JSON_LD, ConnectorHost, PeerCards, Schema, SchemaCard,
                                              SchemaCards, SchemaServer, TypedProvider, querier_of)
from fleet import fleet

FORMS = pathlib.Path(__file__).parent / "schema_vectors" / "forms"
MANIFEST = json.loads((FORMS / "forms.json").read_text())


@pytest.mark.parametrize("vector", MANIFEST["vectors"], ids=lambda v: v["file"])
def test_every_vector_is_digested_and_mapped_as_java_does(vector):
    text = (FORMS / vector["file"]).read_text()
    if not vector["pythonAndTypeScript"]:
        assert not schema_forms.holds(vector["form"]), "Parquet and Turtle stay Java's"
        with pytest.raises(ValueError, match="not a canonical form a Python peer holds"):
            schema_forms.digest(vector["form"], text)
        return
    assert schema_forms.canonical_bytes(vector["form"], text).decode("utf-8") == vector["canonical"]
    assert schema_forms.digest(vector["form"], text) == vector["digest"]
    # the canonical text is a fixed point (the Avro form is not, for a record of no namespace inside one)
    if vector["file"] != "policy.avsc":
        assert schema_forms.digest(vector["form"], vector["canonical"]) == vector["digest"]
    try:
        mapped = connect.canonical_json(schema_forms.json_schema(vector["form"], text))
    except ValueError:
        mapped = None
    assert mapped == vector["jsonSchema"]


def test_an_avro_logical_type_reaches_the_digest():
    order = (FORMS / "order.avsc").read_text()
    digest = schema_forms.digest(AVRO, order)
    for other in (order.replace('"logicalType": "date"', '"logicalType": "time-millis"'),
                  order.replace('{"type": "int", "logicalType": "date"}', '"int"'),
                  order.replace('"precision": 9', '"precision": 10'),
                  order.replace('"scale": 2', '"scale": 3')):
        assert other != order and schema_forms.digest(AVRO, other) != digest
    # docs, aliases, defaults and layout do not; an absent scale is scale 0
    restyled = order.replace('"doc": "the key"', '"doc": "another"').replace('"aliases": ["Purchase"],', "")
    assert schema_forms.digest(AVRO, restyled.replace("\n", " ")) == digest
    assert schema_forms.digest(AVRO, order.replace(', "scale": 2', "")) == \
        schema_forms.digest(AVRO, order.replace('"scale": 2', '"scale": 0'))
    for bad in (order.replace('"precision": 9', '"precision": 0'), order.replace('"precision": 9', '"precision": "9"'),
                order.replace('"scale": 2', '"scale": 10'), order.replace('"precision": 9, ', ""),
                order.replace('"precision": 9', '"precision": 9.0'), '{"type": "record"}', '{"type": "record", "name":'
                '"A", "fields": [{"name": "b", "type": "Missing"}]}'):
        with pytest.raises(ValueError):
            schema_forms.digest(AVRO, bad)


def test_canonical_edn_refuses_what_is_not_edn():
    for bad in ("1/2", "##Inf", "^:meta [1]", "::auto", "{:a 1 :a 2}", "#{1 1}", "[1 2", "1 2", "#?(:clj 1)", "",
                '"\\q"', "01"):
        with pytest.raises(ValueError):
            schema_forms.canonical_edn_bytes(bad)
    assert schema_forms.canonical_edn(schema_forms.read_edn("{:b 1.50M, :a [1N -0.0 2e0] #_ :gone}")) == \
        "{:a [1 0.0 2.0] :b 1.5M}"
    assert schema_forms.read_edn("[:string {:min 1}]")[1].get(Keyword("min")) == 1


def test_a_document_too_deep_or_too_long_is_refused_cleanly():
    """The reader's bounds (srad/a2ui-remix.md §10.37, S5; SPEC §6.1a), the same as Java's ``Edn``: a
    10,000-deep vector, a chain of discards and of tags as deep, and a document past 1 MiB are refused with
    ValueError, never a RecursionError; 64 levels read, 65 do not."""
    assert schema_forms.MAX_DEPTH == 64 and schema_forms.MAX_BYTES == 1_048_576
    for deep in ("[" * 10_000 + "]" * 10_000, "#_" * 10_000 + "1 2", "#t " * 10_000 + "1",
                 "[" * 65 + "]" * 65, "{:a " + "(" * 64 + ")" * 64 + "}"):
        with pytest.raises(ValueError, match="^EDN: nesting deeper than 64 levels"):
            schema_forms.read_edn(deep)
    ok = "[" * 64 + "]" * 64
    assert schema_forms.canonical_edn(schema_forms.read_edn(ok)) == ok
    longest = '"' + "a" * (schema_forms.MAX_BYTES - 2) + '"'
    assert isinstance(schema_forms.read_edn(longest), str)
    for long in (longest + " ", '"' + "\u00e9" * (schema_forms.MAX_BYTES // 2) + '"'):
        with pytest.raises(ValueError, match="^EDN: the document is longer than 1048576 bytes$"):
            schema_forms.read_edn(long)
    value = 1
    for _ in range(10_000):
        value = [value]
    with pytest.raises(ValueError, match="^EDN: nested deeper than 64 levels$"):
        schema_forms.canonical_edn(value)
    with pytest.raises(ValueError, match="^Malli: nested deeper than 64 levels$"):
        schema_forms.json_schema_of_malli(value)
    with pytest.raises(ValueError, match="^EDN: nesting deeper than 64 levels"):
        schema_forms.json_schema(MALLI, "[:vector " * 10_000 + ":int" + "]" * 10_000)
    with pytest.raises(ValueError, match="nested too deep"):
        schema_forms.digest(AVRO, "[" * 100_000 + "]" * 100_000)


def test_a_malli_card_whose_answer_nests_too_deep_is_a_finding():
    claim = _form_schemas()[0]
    card = SchemaCard.card_of("zG", "zI", 0, 3600, "Claim", "", claim.ref, MALLI)
    deep = SchemaCards(PeerCards(None), querier=lambda c, f: "[:vector " * 10_000 + ":int" + "]" * 10_000)
    assert deep.verify(card) is None
    finding = deep.findings()[-1]
    assert finding.kind == "digest" and "nesting deeper than 64 levels" in finding.detail


def test_a_malli_schema_that_says_more_than_json_schema_is_refused_by_path():
    for bad, where in (("[:map [:a [:or :int :string]]]", "#/properties/a"),
                       ("[:map {:registry {}} [:a :int]]", "#"),
                       ("[:map [:a {:doc \"x\"} :int]]", "#/properties/a"),
                       ("(:map [:a :int])", "#")):
        with pytest.raises(ValueError, match=f"Malli: {where}"):
            schema_forms.json_schema(MALLI, bad)


CLAIM_MALLI = (FORMS / "claim.malli.edn").read_text()


def _form_schemas():
    return [Schema.of("Claim", "urn:example:ClaimMalli", "1", MALLI, CLAIM_MALLI, ["claimId"], "A claim in Malli"),
            Schema.of("Order", "urn:example:OrderAvro", "1", AVRO, (FORMS / "order.avsc").read_text(), ["id"]),
            Schema.of("Placed", "urn:example:OrderIceberg", "1", ICEBERG, (FORMS / "order.iceberg.json").read_text()),
            Schema.of("Row", "urn:example:OrdersCsvw", "1", CSVW, (FORMS / "orders.csvm.json").read_text())]


def test_a_schema_of_another_form_is_served_as_java_serves_it():
    by_file = {v["file"]: v for v in MANIFEST["vectors"]}
    claim = _form_schemas()[0]
    assert claim.ref.digest == by_file["claim.malli.edn"]["digest"] and claim.ref.version == "1"
    assert connect.canonical_json(claim.document) == by_file["claim.malli.edn"]["jsonSchema"]
    server = SchemaServer(lambda: [claim])
    (card,) = server.describe_assets("zG", "zI", 0)
    view = SchemaCard.of(card)
    assert view.form == MALLI and view.renderings == [MALLI, CANONICAL], "no $id, so no JSON-LD"
    own = server.query_items(card["asset"], {}).items[0].value
    assert own == {"format": MALLI, "text": CLAIM_MALLI, "digest": claim.ref.digest}, "the publisher's own text"
    derived = server.query_items(card["asset"], {"format": CANONICAL}).items[0].value
    assert derived["text"] == by_file["claim.malli.edn"]["jsonSchema"]
    with pytest.raises(ValueError, match="names the digest"):
        Schema("Claim", SchemaRef("urn:x", "1", "sha256:00"), None, form=MALLI, source=CLAIM_MALLI)


def test_a_forged_answer_of_another_form_is_a_digest_finding():
    claim = _form_schemas()[1]
    card = SchemaCard.card_of("zG", "zI", 0, 3600, "Order", "", claim.ref, AVRO)
    forged = SchemaCards(PeerCards(None), querier=lambda c, f: claim.source.replace('"date"', '"time-millis"'))
    assert forged.verify(card) is None and forged.findings()[-1].kind == "digest"
    garbage = SchemaCards(PeerCards(None), querier=lambda c, f: "not json")
    assert garbage.verify(card) is None and "not a application/vnd.apache.avro+json document" in \
        garbage.findings()[-1].detail
    bundled = SchemaCard.card_of("zG", "zI", 0, 3600, "Order", "", claim.ref, AVRO, root="zRoot", size=1, query=False)
    assert SchemaCards(PeerCards(None)).verify(bundled) is None


def test_a_python_host_publishes_each_form_and_a_reader_verifies_it_and_checks_items():
    host_peer, reader_peer = fleet("zPySchemaForms", 2)
    forms = _form_schemas()
    claim = forms[0]
    provider = TypedProvider([{"asset": "claims", "description": "Claims",
                               "conforms_to": [claim.ref],
                               "items": lambda parameters, schema: [
                                   Item("C-1", "", None, False, {"claimId": "C-1", "amount": "10.00"})]}], forms)
    host = ConnectorHost(host_peer, provider, "py-forms").start()
    try:
        client = connect.DataQueryClient(reader_peer, "checker")
        resolver = SchemaCards(PeerCards(reader_peer), querier=querier_of(client, "10s"))
        by_file = {v["file"]: v for v in MANIFEST["vectors"]}
        for schema, file in zip(forms, ("claim.malli.edn", "order.avsc", "order.iceberg.json", "orders.csvm.json")):
            resolved = resolver.resolve(SchemaRef(schema.ref.iri, "1"))
            assert resolved is not None, resolver.findings()
            assert resolved.ref.digest == by_file[file]["digest"] and resolved.card.form == schema.form
            assert connect.canonical_json(resolved.schema) == by_file[file]["jsonSchema"]
            assert resolver.rendering(resolved, schema.form) == schema.source
            assert resolver.rendering(resolved, CANONICAL) == by_file[file]["jsonSchema"]
        (card,) = asset_cards(reader_peer, "claims")
        good = client.items(card, {}, timeout="10s")
        assert resolver.check(good.result, card, card["issuer"]) == []
        bad = DataResult("h", "claims", [], None, "py-forms", claim.ref,
                         [Item("C-x", "", None, False, {"claimId": "X", "amount": "ten", "extra": 1})])
        (finding,) = resolver.check(bad, card, card["issuer"])
        assert finding.kind == "schema" and finding.key == "C-x"
        assert JSON_LD not in SchemaCard.of([c for c in asset_cards(reader_peer)
                                             if c.get("shape") == claim.ref.shape][0]).renderings
    finally:
        host.close()
