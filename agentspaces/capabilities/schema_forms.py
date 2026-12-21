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
"""The canonical forms of a schema card a Python peer holds (SPEC §6.1a; srad/a2ui-remix.md
§6.3.6 L2, L3 and §6.8 L10), the twins of agentspaces-connect-core's ``SchemaForms`` and
``Edn`` and agentspaces-connect-schemas' ``AvroForm``, ``IcebergForm`` and ``CsvwForm``:

- JSON Schema 2020-12 (``application/schema+json``): canonical JSON (RFC 8785);
- Malli (``application/edn;profile=malli``): canonical EDN, and the JSON Schema a Malli
  schema maps to (``SchemaRenderings.jsonSchemaOfMalli``);
- Avro (``application/vnd.apache.avro+json``): the Parsing Canonical Form with each
  ``logicalType``, and a decimal's ``precision`` and ``scale``, kept (L10), and the JSON
  Schema of the record;
- Iceberg (``application/vnd.apache.iceberg.schema+json``) and CSVW
  (``application/csvm+json``): canonical JSON of the document, and its JSON Schema.

Each gives the same bytes and the same JSON Schema as Java for the same document. Parquet
and Turtle stay Java's: a card in either form is ``unresolved`` on a Python peer, as on a
Java peer whose classpath lacks the form.

    digest("application/vnd.apache.avro+json", text)   # sha256:<hex> of the canonical bytes
    json_schema(MALLI, text)                             # the JSON Schema its items are checked through
"""

from __future__ import annotations

import decimal
import hashlib
import json
import math
import re
import unicodedata
from dataclasses import dataclass

from .connect import canonical_json, _jcs_number

CANONICAL = "application/schema+json"
MALLI = "application/edn;profile=malli"
AVRO = "application/vnd.apache.avro+json"
ICEBERG = "application/vnd.apache.iceberg.schema+json"
CSVW = "application/csvm+json"


# ------------------------------------------------------------------ EDN values

# The reader's bounds (SPEC §6.1a, ``Edn.MAX_DEPTH`` and ``Edn.MAX_BYTES``; srad/a2ui-remix.md §10.37):
# a document past 1 MiB of UTF-8, or nested deeper than 64 levels (each list, vector, map, set, tagged
# element and ``#_`` discard is a level), is refused with ValueError, never a RecursionError.
MAX_DEPTH = 64
MAX_BYTES = 1 << 20

@dataclass(frozen=True)
class Keyword:
    """An EDN keyword, written ``:name`` (``SchemaRenderings.Keyword``)."""
    name: str


@dataclass(frozen=True)
class Symbol:
    """An EDN symbol, written as its name."""
    name: str


@dataclass(frozen=True)
class Char:
    """An EDN character, written ``\\c``."""
    value: str


@dataclass(frozen=True)
class EdnList:
    """An EDN list, written ``(a b c)``; a vector is a plain ``list``."""
    elements: tuple


@dataclass(frozen=True)
class Tagged:
    """A tagged element, written ``#tag value``."""
    tag: str
    value: object


class EdnSet:
    """An EDN set, its elements in reading order."""

    def __init__(self, elements):
        self.elements = list(elements)

    def __eq__(self, other):
        return isinstance(other, EdnSet) and canonical_edn(self) == canonical_edn(other)

    def __hash__(self):
        return hash(canonical_edn(self))


class EdnMap:
    """An EDN map, its entries in reading order; keys are compared by their canonical text, since an EDN
    key may be a vector or a map."""

    def __init__(self, pairs):
        self.pairs = list(pairs)

    def items(self):
        return list(self.pairs)

    def keys(self):
        return [k for k, _ in self.pairs]

    def get(self, key, default=None):
        wanted = canonical_edn(key)
        for k, v in self.pairs:
            if canonical_edn(k) == wanted:
                return v
        return default

    def __len__(self):
        return len(self.pairs)

    def __eq__(self, other):
        return isinstance(other, EdnMap) and canonical_edn(self) == canonical_edn(other)

    def __hash__(self):
        return hash(canonical_edn(self))


_KEYWORD = re.compile(r"[A-Za-z*+!_'?<>=\-][A-Za-z0-9*+!_'?<>=.\-]*(/[A-Za-z0-9*+!_'?<>=.\-]+)?")
_INTEGER = re.compile(r"[+-]?(0|[1-9][0-9]*)N?")
_FLOAT = re.compile(r"[+-]?(0|[1-9][0-9]*)(\.[0-9]*)?([eE][+-]?[0-9]+)?M?")
_LONG = 1 << 63


def _utf16(c: str) -> bool:
    """Java reads text as UTF-16 code units: a character beyond the Basic Multilingual Plane is two
    surrogates there, neither of them a letter, a digit or whitespace."""
    return ord(c) <= 0xFFFF


def _java_whitespace(c: str) -> bool:
    """``Character.isWhitespace``."""
    if c in "\t\n\u000b\f\r\u001c\u001d\u001e\u001f":
        return True
    if c in "   " or not _utf16(c):
        return False
    return unicodedata.category(c) in ("Zs", "Zl", "Zp")


def _java_letter(c: str) -> bool:
    return _utf16(c) and unicodedata.category(c).startswith("L")


def _java_digit(c: str) -> bool:
    return _utf16(c) and unicodedata.category(c) == "Nd"


def _symbol_char(c: str) -> bool:
    return _java_letter(c) or _java_digit(c) or c in ".*+!-_?$%&=<>#:'"


def _symbol_part(part: str) -> bool:
    first = part[0]
    if _java_digit(first) or first in ":#":
        return False
    if first in "-+." and len(part) > 1 and _java_digit(part[1]):
        return False
    return all(_symbol_char(c) for c in part)


def _symbol_text(name: str) -> bool:
    """Whether a text reads back as one symbol (``Edn.symbolText``)."""
    if not name:
        return False
    if name == "/":
        return True
    if name in ("nil", "true", "false"):
        return False
    slash = name.find("/")
    if slash >= 0:
        return (0 < slash < len(name) - 1 and name.find("/", slash + 1) < 0
                and _symbol_part(name[:slash]) and _symbol_part(name[slash + 1:]))
    return _symbol_part(name)


# ------------------------------------------------------------------ canonical EDN

def canonical_edn(value) -> str:
    """The canonical EDN text of a value (``Edn.canonical``, SPEC §6.1a): single spaces, no commas, map
    entries and set elements sorted by their canonical texts as UTF-8 bytes (duplicates refused),
    integers plain, doubles as ECMAScript prints them with ``.0`` added when needed, ``M`` decimals
    without trailing zeros, strings and characters with fixed escapes. ValueError for what EDN cannot
    carry, or a value nested deeper than ``MAX_DEPTH``."""
    _within(value, "EDN")
    out: list[str] = []
    _write(value, out)
    return "".join(out)


def _within(value, what: str) -> None:
    """ValueError for a value nested deeper than ``MAX_DEPTH`` (``Edn.within``), walked without recursion:
    maps, vectors, lists, sets and tagged elements are levels."""
    stack = [(value, 0)]
    while stack:
        v, d = stack.pop()
        if isinstance(v, (EdnMap, dict)):
            children = [x for pair in v.items() for x in pair]
        elif isinstance(v, (list, tuple)):
            children = v
        elif isinstance(v, EdnList):
            children = v.elements
        elif isinstance(v, EdnSet):
            children = v.elements
        elif isinstance(v, Tagged):
            children = (v.value,)
        else:
            continue
        if d + 1 > MAX_DEPTH:
            raise ValueError(f"{what}: nested deeper than {MAX_DEPTH} levels")
        stack.extend((c, d + 1) for c in children)


def canonical_edn_bytes(document: str) -> bytes:
    """The canonical bytes of an EDN document: its one value's canonical text in UTF-8."""
    return canonical_edn(read_edn(document)).encode("utf-8")


def _utf8(text: str) -> bytes:
    return text.encode("utf-8", "surrogatepass")


def _plain_decimal(d: decimal.Decimal) -> str:
    if d.is_nan() or d.is_infinite():
        raise ValueError("EDN: the canonical form holds no NaN or infinity")
    if d == 0:
        return "0"
    text = format(d, "f")
    if "." in text:
        text = text.rstrip("0").rstrip(".")
    return text


def _write(v, out: list) -> None:
    if v is None:
        out.append("nil")
    elif v is True or v is False:
        out.append("true" if v else "false")
    elif isinstance(v, Keyword):
        if not _KEYWORD.fullmatch(v.name) and not _symbol_text(v.name):
            raise ValueError(f"EDN: :{v.name} is not a keyword")
        out.append(":" + v.name)
    elif isinstance(v, Symbol):
        if not _symbol_text(v.name):
            raise ValueError(f"EDN: {v.name} is not a symbol")
        out.append(v.name)
    elif isinstance(v, str):
        _string(v, out)
    elif isinstance(v, Char):
        _character(v.value, out)
    elif isinstance(v, int):
        out.append(str(v))
    elif isinstance(v, decimal.Decimal):
        out.append(_plain_decimal(v) + "M")
    elif isinstance(v, float):
        if v != v or v in (float("inf"), float("-inf")):
            raise ValueError("EDN: the canonical form holds no NaN or infinity")
        text = _jcs_number(v)
        out.append(text if "." in text or "e" in text else text + ".0")
    elif isinstance(v, (EdnMap, dict)):
        entries = {}
        for k, x in v.items():
            key = canonical_edn(k)
            if key in entries:
                raise ValueError(f"EDN: the map holds the key {key} twice")
            entries[key] = canonical_edn(x)
        out.append("{" + " ".join(f"{k} {entries[k]}" for k in sorted(entries, key=_utf8)) + "}")
    elif isinstance(v, EdnSet):
        elements = sorted((canonical_edn(e) for e in v.elements), key=_utf8)
        for a, b in zip(elements, elements[1:]):
            if a == b:
                raise ValueError(f"EDN: the set holds {b} twice")
        out.append("#{" + " ".join(elements) + "}")
    elif isinstance(v, EdnList):
        out.append("(" + " ".join(canonical_edn(e) for e in v.elements) + ")")
    elif isinstance(v, Tagged):
        if not _symbol_text(v.tag) or not _java_letter(v.tag[0]):
            raise ValueError(f"EDN: #{v.tag} is not a tag")
        out.append("#" + v.tag + " ")
        _write(v.value, out)
    elif isinstance(v, (list, tuple)):
        out.append("[" + " ".join(canonical_edn(e) for e in v) + "]")
    else:
        raise ValueError(f"EDN: no form for {type(v).__name__}")


def _string(s: str, out: list) -> None:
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
        elif ord(c) < 0x20 or ord(c) == 0x7F:
            out.append(f"\\u{ord(c):04x}")
        else:
            out.append(c)
    out.append('"')


_CHAR_NAMES = {"\n": "newline", "\r": "return", " ": "space", "\t": "tab", "\f": "formfeed", "\b": "backspace"}


def _character(c: str, out: list) -> None:
    if c in _CHAR_NAMES:
        out.append("\\" + _CHAR_NAMES[c])
    elif ord(c) < 0x20 or ord(c) == 0x7F or _java_whitespace(c) or 0xD800 <= ord(c) <= 0xDFFF:
        out.append(f"\\u{ord(c):04x}")
    else:
        out.append("\\" + c)


# ------------------------------------------------------------------ reading EDN

def read_edn(text: str):
    """Reads one EDN value (``Edn.read``): ``nil`` as None, booleans, integers as ``int``, floating-point
    numbers as ``float``, ``M`` decimals as ``Decimal``, strings, characters as ``Char``, keywords,
    symbols, vectors as ``list``, lists as ``EdnList``, maps as ``EdnMap``, sets as ``EdnSet`` and tagged
    elements as ``Tagged``. Comments, commas and ``#_`` discards are dropped; ratios, ``##Inf``,
    metadata, reader conditionals, ``::`` keywords and duplicate keys are refused (ValueError), as is a
    document past ``MAX_BYTES`` or ``MAX_DEPTH``."""
    if len(text) > MAX_BYTES or len(text.encode("utf-8", "surrogatepass")) > MAX_BYTES:
        raise ValueError(f"EDN: the document is longer than {MAX_BYTES} bytes")
    r = _Reader(text)
    r.skip()
    if r.done():
        raise ValueError("EDN: the document holds no value")
    value = r.value()
    r.skip()
    if not r.done():
        raise ValueError(f"EDN: more than one value (at offset {r.pos})")
    return value


class _Reader:
    def __init__(self, s: str):
        self.s = s
        self.pos = 0
        self.depth = 0

    def enter(self) -> None:
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise self.error(f"nesting deeper than {MAX_DEPTH} levels")

    def done(self) -> bool:
        return self.pos >= len(self.s)

    def error(self, what: str) -> ValueError:
        return ValueError(f"EDN: {what} at offset {self.pos}")

    def skip(self) -> None:
        s = self.s
        while self.pos < len(s):
            c = s[self.pos]
            if _java_whitespace(c) or c == ",":
                self.pos += 1
            elif c == ";":
                while self.pos < len(s) and s[self.pos] != "\n":
                    self.pos += 1
            elif c == "#" and self.pos + 1 < len(s) and s[self.pos + 1] == "_":
                self.enter()   # a discard nests: #_#_#_... recurses as deep as a vector would
                try:
                    self.pos += 2
                    self.skip()
                    if self.done():
                        raise self.error("a discard with nothing after it")
                    self.value()
                finally:
                    self.depth -= 1
            else:
                return

    def value(self):
        c = self.s[self.pos]
        if c not in "[({#":
            return self.form(c)
        self.enter()
        try:
            return self.form(c)
        finally:
            self.depth -= 1

    def form(self, c: str):
        if c == '"':
            return self.string()
        if c == "[":
            self.pos += 1
            return self.elements("]")
        if c == "(":
            self.pos += 1
            return EdnList(tuple(self.elements(")")))
        if c == "{":
            self.pos += 1
            return self.map()
        if c == "\\":
            return self.character()
        if c == ":":
            return self.keyword()
        if c == "#":
            return self.dispatch()
        if c in ")]}":
            raise self.error(f"an unmatched {c}")
        if c in "^@`~'":
            raise self.error(f"the Clojure reader form {c}, which EDN does not have")
        return self.token()

    def elements(self, close: str) -> list:
        out = []
        while True:
            self.skip()
            if self.done():
                raise self.error(f"a collection that never closes with {close}")
            if self.s[self.pos] == close:
                self.pos += 1
                return out
            out.append(self.value())

    def map(self) -> EdnMap:
        at = self.pos
        everything = self.elements("}")
        if len(everything) % 2:
            self.pos = at
            raise self.error("a map with an odd number of forms")
        seen, pairs = set(), []
        for i in range(0, len(everything), 2):
            key = canonical_edn(everything[i])
            if key in seen:
                self.pos = at
                raise self.error(f"a map that holds the key {key} twice")
            seen.add(key)
            pairs.append((everything[i], everything[i + 1]))
        return EdnMap(pairs)

    def dispatch(self):
        if self.pos + 1 >= len(self.s):
            raise self.error("a lone #")
        nxt = self.s[self.pos + 1]
        if nxt == "{":
            at = self.pos
            self.pos += 2
            everything = self.elements("}")
            seen = set()
            for e in everything:
                key = canonical_edn(e)
                if key in seen:
                    self.pos = at
                    raise self.error(f"a set that holds {key} twice")
                seen.add(key)
            return EdnSet(everything)
        if _java_letter(nxt):
            self.pos += 1
            tag = self.token()
            if not isinstance(tag, Symbol):
                raise self.error("a tag that is not a symbol")
            self.skip()
            if self.done():
                raise self.error("a tag with no value")
            return Tagged(tag.name, self.value())
        raise self.error(f"the dispatch #{nxt}, which EDN does not have")

    def string(self) -> str:
        s = self.s
        self.pos += 1
        out = []
        while self.pos < len(s):
            c = s[self.pos]
            self.pos += 1
            if c == '"':
                return "".join(out)
            if c != "\\":
                out.append(c)
                continue
            if self.pos >= len(s):
                break
            e = s[self.pos]
            self.pos += 1
            simple = {'"': '"', "\\": "\\", "n": "\n", "r": "\r", "t": "\t", "b": "\b", "f": "\f"}
            if e in simple:
                out.append(simple[e])
            elif e == "u":
                if self.pos + 4 > len(s):
                    raise self.error("a short \\u escape")
                digits = s[self.pos:self.pos + 4]
                if not re.fullmatch(r"[0-9A-Fa-f]{4}", digits):
                    raise self.error("a malformed \\u escape")
                out.append(chr(int(digits, 16)))
                self.pos += 4
            else:
                raise self.error(f"the string escape \\{e}")
        raise self.error("a string that never closes")

    def _delimited(self) -> str:
        start = self.pos
        while self.pos < len(self.s) and not _delimiter(self.s[self.pos]):
            self.pos += 1
        return self.s[start:self.pos]

    def character(self) -> Char:
        self.pos += 1
        if self.done():
            raise self.error("a lone \\")
        start = self.pos
        self.pos += 1
        while self.pos < len(self.s) and not _delimiter(self.s[self.pos]):
            self.pos += 1
        name = self.s[start:self.pos]
        if len(name) == 1 and _utf16(name):
            return Char(name)
        named = {"newline": "\n", "return": "\r", "space": " ", "tab": "\t", "formfeed": "\f", "backspace": "\b"}
        if name in named:
            return Char(named[name])
        if len(name) == 5 and name[0] == "u" and re.fullmatch(r"[0-9A-Fa-f]{4}", name[1:]):
            return Char(chr(int(name[1:], 16)))
        raise self.error(f"the character \\{name}")

    def keyword(self) -> Keyword:
        self.pos += 1
        if not self.done() and self.s[self.pos] == ":":
            raise self.error("an auto-resolved keyword (::), which EDN does not have")
        start = self.pos
        name = self._delimited()
        if not name or name == "/" or not _symbol_text(name):
            self.pos = start
            raise self.error(f"the keyword :{name}")
        return Keyword(name)

    def token(self):
        start = self.pos
        t = self._delimited()
        if not t:
            raise self.error(f"an unexpected {self.s[self.pos]}")
        if t == "nil":
            return None
        if t == "true":
            return True
        if t == "false":
            return False
        first = t[0]
        if _java_digit(first) or (first in "-+" and len(t) > 1 and _java_digit(t[1])):
            return self.number(t, start)
        if not _symbol_text(t):
            self.pos = start
            raise self.error(f"the symbol {t}")
        return Symbol(t)

    def number(self, t: str, start: int):
        if _INTEGER.fullmatch(t):
            return int(t[:-1] if t.endswith("N") else t)
        if _FLOAT.fullmatch(t):
            if t.endswith("M"):
                return decimal.Decimal(t[:-1])
            d = float(t)
            if d in (float("inf"), float("-inf")):
                self.pos = start
                raise self.error(f"the number {t}, beyond a double")
            return d
        self.pos = start
        raise self.error(f"the number {t} (ratios, radixes and octal are Clojure's, not EDN's)")


def _delimiter(c: str) -> bool:
    return _java_whitespace(c) or c == "," or c in '()[]{}";'


# ------------------------------------------------------------------ Malli to JSON Schema

def json_schema_of_malli(malli) -> dict:
    """The JSON Schema a Malli schema maps to without loss (``SchemaRenderings.jsonSchemaOfMalli``):
    ``[:map ...]`` with ``{:closed true}`` and ``{:optional true}`` keys, the scalars and their
    predicates, ``:min``/``:max``, ``:json-schema/format``, ``[:re ...]``, ``[:and <string> [:re ...]]``,
    ``[:enum ...]``, ``[:= v]``, ``[:vector ...]`` and ``[:maybe ...]``. ValueError, naming the path,
    for anything else, or for a schema nested deeper than ``MAX_DEPTH``."""
    _within(malli, "Malli")
    return _from_malli(malli, "#")


def _name_of(v) -> str:
    return v.name if isinstance(v, (Keyword, Symbol)) else ""


def _scalar(name: str, path: str, out: dict) -> dict:
    types = {"string": "string", "int": "integer", "double": "number", "boolean": "boolean", "nil": "null"}
    if name in types:
        out["type"] = types[name]
    elif name != "any":
        raise ValueError(f"Malli: {path} uses :{name}, which maps to no JSON Schema")
    return out


def _is_number(v) -> bool:
    return isinstance(v, (int, float, decimal.Decimal)) and not isinstance(v, bool)


def _malli_bounds(props: EdnMap, low: str, high: str, path: str, out: dict) -> None:
    for k, v in props.items():
        name = _name_of(k) if isinstance(k, Keyword) else ""
        if name in ("min", "max"):
            if not _is_number(v):
                raise ValueError(f"Malli: {path} has a :{name} that is not a number")
            out[low if name == "min" else high] = float(v) if isinstance(v, decimal.Decimal) else v
    return None


def _json_value(v, path: str):
    if v is None or isinstance(v, (str, bool, int, float)):
        return v
    raise ValueError(f"Malli: {path} holds the value {canonical_edn(v)}, which JSON cannot carry as it is")


def _from_malli(m, path: str) -> dict:
    out: dict = {}
    if isinstance(m, Keyword):
        return _scalar(m.name, path, out)
    if isinstance(m, Symbol):
        predicates = {"string?": "string", "int?": "int", "integer?": "int", "number?": "double", "double?": "double",
                      "boolean?": "boolean", "nil?": "nil", "any?": "any"}
        if m.name not in predicates:
            raise ValueError(f"Malli: {path} uses the predicate {m.name}, which maps to no JSON Schema")
        return _scalar(predicates[m.name], path, out)
    if not isinstance(m, list) or not m:
        raise ValueError(f"Malli: {path} is {canonical_edn(m)}, which is no Malli schema this maps")
    head = m[0]
    op = _name_of(head)
    at = 1
    props = EdnMap([])
    if len(m) > 1 and isinstance(m[1], EdnMap):
        props = m[1]
        at = 2
    children = m[at:]
    if op == "map":
        out["type"] = "object"
        for key in props.keys():
            if not (isinstance(key, Keyword) and key.name == "closed"):
                raise ValueError(f"Malli: {path} has the map property {canonical_edn(key)}, which maps to no JSON Schema")
        if props.get(Keyword("closed")) is True:
            out["additionalProperties"] = False
        properties: dict = {}
        required: list = []
        for child in children:
            if not isinstance(child, list) or not 2 <= len(child) <= 3:
                raise ValueError(f"Malli: {path} has the map entry {canonical_edn(child)}, which is not [key schema]")
            key = child[0]
            name = key.name if isinstance(key, Keyword) else key if isinstance(key, str) else None
            if name is None:
                raise ValueError(f"Malli: {path} has the key {canonical_edn(key)}, which is neither a keyword nor a string")
            optional = False
            if len(child) == 3:
                if not isinstance(child[1], EdnMap):
                    raise ValueError(f"Malli: {path}/properties/{name} has no property map before its schema")
                for k, v in child[1].items():
                    if not (isinstance(k, Keyword) and k.name == "optional"):
                        raise ValueError(f"Malli: {path}/properties/{name} has the entry property {canonical_edn(k)}, "
                                         "which maps to no JSON Schema")
                    optional = v is True
            if name in properties:
                raise ValueError(f"Malli: {path} names the key {name} twice")
            properties[name] = _from_malli(child[-1], f"{path}/properties/{name}")
            if not optional:
                required.append(name)
        if required:
            out["required"] = required
        out["properties"] = properties
        return out
    if op in ("vector", "sequential"):
        if len(children) != 1:
            raise ValueError(f"Malli: {path} is a {op} of {len(children)} schemas")
        out["type"] = "array"
        for key in props.keys():
            if _name_of(key) not in ("min", "max") or not isinstance(key, Keyword):
                raise ValueError(f"Malli: {path} has the property {canonical_edn(key)}, which maps to no JSON Schema")
        _malli_bounds(props, "minItems", "maxItems", path, out)
        item = _from_malli(children[0], path + "/items")
        if item:
            out["items"] = item
        return out
    if op == "enum":
        if len(props):
            raise ValueError(f"Malli: {path} has enum properties, which map to no JSON Schema")
        out["enum"] = [_json_value(v, path) for v in children]
        return out
    if op == "=":
        if len(children) != 1 or len(props):
            raise ValueError(f"Malli: {path} is an [:= ...] of {len(children)} values")
        out["const"] = _json_value(children[0], path)
        return out
    if op == "maybe":
        if len(children) != 1 or len(props):
            raise ValueError(f"Malli: {path} is a [:maybe ...] of {len(children)} schemas")
        inner = _from_malli(children[0], path)
        if isinstance(inner.get("type"), str):
            inner["type"] = [inner["type"], "null"]
        elif isinstance(inner.get("enum"), list):
            inner["enum"] = inner["enum"] + [None]
        else:
            raise ValueError(f"Malli: {path} is a [:maybe ...] of a schema with no single type")
        return inner
    if op == "re":
        if len(children) != 1 or not isinstance(children[0], str) or len(props):
            raise ValueError(f"Malli: {path} is a [:re ...] without one pattern string")
        out["type"] = "string"
        out["pattern"] = children[0]
        return out
    if op == "and":
        if len(children) != 2 or len(props):
            raise ValueError(f"Malli: {path} is an [:and ...] other than a string and its [:re ...]")
        base = _from_malli(children[0], path)
        rex = _from_malli(children[1], path)
        if base.get("type") != "string" or "pattern" in base or not isinstance(rex.get("pattern"), str) or len(rex) != 2:
            raise ValueError(f"Malli: {path} is an [:and ...] other than a string and its [:re ...]")
        base["pattern"] = rex["pattern"]
        return base
    if op in ("string", "int", "double", "boolean", "nil", "any"):
        if children:
            raise ValueError(f"Malli: {path} gives :{op} children")
        _scalar(op, path, out)
        for key in props.keys():
            name = key.name if isinstance(key, Keyword) else ""
            if name not in ("min", "max") and not (op == "string" and name == "json-schema/format"):
                raise ValueError(f"Malli: {path} has the property {canonical_edn(key)}, which maps to no JSON Schema")
        if op == "string":
            _malli_bounds(props, "minLength", "maxLength", path, out)
            fmt = props.get(Keyword("json-schema/format"))
            if isinstance(fmt, str):
                out["format"] = fmt
        elif op in ("int", "double"):
            _malli_bounds(props, "minimum", "maximum", path, out)
        elif len(props):
            raise ValueError(f"Malli: {path} gives :{op} properties")
        return out
    if isinstance(head, Symbol) and not children:
        scalar = _from_malli(head, path)
        kind = str(scalar.get("type"))
        for key in props.keys():
            name = key.name if isinstance(key, Keyword) else ""
            if name not in ("min", "max") or kind not in ("number", "integer"):
                raise ValueError(f"Malli: {path} has the property {canonical_edn(key)} on {head.name}, "
                                 "which maps to no JSON Schema")
        _malli_bounds(props, "minimum", "maximum", path, scalar)
        return scalar
    raise ValueError(f"Malli: {path} uses {op or canonical_edn(head)}, which maps to no JSON Schema")


# ------------------------------------------------------------------ Avro

_AVRO_NAME = re.compile(r"[A-Za-z_][A-Za-z0-9_]*")
_PRIMITIVES = ("null", "boolean", "int", "long", "float", "double", "bytes", "string")


@dataclass
class _Avro:
    """One parsed Avro schema: its type, its full name (named types), its own attributes, and its parts."""
    type: str
    props: dict
    name: str = ""
    fields: list = None        # [(name, _Avro)] of a record
    symbols: list = None       # an enum's
    size: int = 0              # a fixed's
    items: "_Avro" = None      # an array's
    values: "_Avro" = None     # a map's
    branches: list = None      # a union's

    @property
    def short_name(self) -> str:
        return self.name.rsplit(".", 1)[-1]


def _avro_parse(document: str) -> _Avro:
    try:
        value = json.loads(document)
    except json.JSONDecodeError as e:
        raise ValueError(f"not an Avro schema: not JSON: {e.msg}") from e
    return _AvroParser().parse(value, "")


class _AvroParser:
    """Avro's own parse rules as the Java parser applies them: names and namespaces, references to named
    types defined before, and the attributes each type needs."""

    def __init__(self):
        self.named: dict[str, _Avro] = {}

    def _fail(self, what: str) -> ValueError:
        return ValueError(f"not an Avro schema: {what}")

    def _full(self, name, namespace: str | None, space: str) -> tuple[str, str]:
        if not isinstance(name, str) or not name:
            raise self._fail(f"a named type has the name {name!r}")
        if "." in name:
            full, ns = name, name.rsplit(".", 1)[0]
        else:
            ns = space if namespace is None else namespace
            full = f"{ns}.{name}" if ns else name
        for part in full.split("."):
            if not _AVRO_NAME.fullmatch(part):
                raise self._fail(f"the name {full} is not an Avro name")
        return full, ns

    def _define(self, full: str, node: _Avro) -> None:
        if full in self.named or full in _PRIMITIVES:
            raise self._fail(f"can't redefine {full}")
        self.named[full] = node

    def parse(self, v, space: str) -> _Avro:
        if isinstance(v, str):
            if v in _PRIMITIVES:
                return _Avro(v, {})
            full = v if "." in v else (f"{space}.{v}" if space else v)
            found = self.named.get(full) or self.named.get(v)
            if found is None:
                raise self._fail(f"{v} is not a defined name")
            return found
        if isinstance(v, list):
            return _Avro("union", {}, branches=[self.parse(b, space) for b in v])
        if not isinstance(v, dict):
            raise self._fail(f"{json.dumps(v)} is no schema")
        t = v.get("type")
        if not isinstance(t, str):
            raise self._fail("no type")
        reserved = {"type", "name", "namespace", "doc", "aliases", "fields", "symbols", "size", "items", "values",
                    "default", "order"}
        props = {k: x for k, x in v.items() if k not in reserved}
        if t in _PRIMITIVES:
            return _Avro(t, props)
        if t in ("record", "error", "enum", "fixed"):
            namespace = v.get("namespace")
            if namespace is not None and not isinstance(namespace, str):
                raise self._fail("a namespace that is not text")
            full, ns = self._full(v.get("name"), namespace, space)
            if t in ("record", "error"):
                node = _Avro("record", props, full, fields=[])
                self._define(full, node)
                fields = v.get("fields")
                if not isinstance(fields, list):
                    raise self._fail(f"the record {full} has no fields")
                names = set()
                for f in fields:
                    if not isinstance(f, dict) or not isinstance(f.get("name"), str) or "type" not in f:
                        raise self._fail(f"the record {full} has a field with no name or type")
                    if not _AVRO_NAME.fullmatch(f["name"]) or f["name"] in names:
                        raise self._fail(f"the record {full} has the field {f['name']}")
                    names.add(f["name"])
                    node.fields.append((f["name"], self.parse(f["type"], ns)))
                return node
            if t == "enum":
                symbols = v.get("symbols")
                if not isinstance(symbols, list) or not all(isinstance(s, str) and _AVRO_NAME.fullmatch(s) for s in symbols) \
                        or len(set(symbols)) != len(symbols):
                    raise self._fail(f"the enum {full} has the symbols {symbols!r}")
                node = _Avro("enum", props, full, symbols=list(symbols))
                self._define(full, node)
                return node
            size = v.get("size")
            if not isinstance(size, int) or isinstance(size, bool) or size < 0:
                raise self._fail(f"the fixed {full} has the size {size!r}")
            node = _Avro("fixed", props, full, size=size)
            self._define(full, node)
            return node
        if t == "array":
            if "items" not in v:
                raise self._fail("an array with no items")
            return _Avro("array", props, items=self.parse(v["items"], space))
        if t == "map":
            if "values" not in v:
                raise self._fail("a map with no values")
            return _Avro("map", props, values=self.parse(v["values"], space))
        return self.parse(t, space)  # a named type, written as {"type": "<name>"}


def _whole(value, what: str) -> int:
    if isinstance(value, int) and not isinstance(value, bool) and -_LONG <= value < _LONG:
        return value
    raise ValueError(f"not an Avro schema: a decimal's {what} must be an integer, not {value!r}")


def _logical(node: _Avro, out: list) -> None:
    logical_type = node.props.get("logicalType")
    if not isinstance(logical_type, str):
        return
    out.append(',"logicalType":' + canonical_json(logical_type))
    if logical_type == "decimal":
        precision = _whole(node.props.get("precision"), "precision")
        scale = 0 if node.props.get("scale") is None else _whole(node.props.get("scale"), "scale")
        if precision < 1 or scale < 0 or scale > precision:
            raise ValueError(f"not an Avro schema: a decimal has precision {precision} and scale {scale}; the precision "
                             "must be positive and the scale from 0 to it")
        out.append(f',"precision":{precision},"scale":{scale}')


def _avro_build(node: _Avro, named: set, out: list) -> None:
    t = node.type
    if t == "union":
        out.append("[")
        for i, b in enumerate(node.branches):
            if i:
                out.append(",")
            _avro_build(b, named, out)
        out.append("]")
    elif t in ("array", "map"):
        out.append('{"type":"' + t + '"')
        if t == "array":
            out.append(',"items":')
            _avro_build(node.items, named, out)
        else:
            out.append(',"values":')
            _avro_build(node.values, named, out)
        _logical(node, out)
        out.append("}")
    elif t in ("record", "enum", "fixed"):
        if node.name in named:
            out.append('"' + node.name + '"')
            return
        named.add(node.name)
        out.append('{"name":"' + node.name + '","type":"' + t + '"')
        if t == "enum":
            out.append(',"symbols":[' + ",".join('"' + s + '"' for s in node.symbols) + "]")
        elif t == "fixed":
            out.append(f',"size":{node.size}')
        else:
            out.append(',"fields":[')
            for i, (name, f) in enumerate(node.fields):
                if i:
                    out.append(",")
                out.append('{"name":"' + name + '","type":')
                _avro_build(f, named, out)
                out.append("}")
            out.append("]")
        _logical(node, out)
        out.append("}")
    elif isinstance(node.props.get("logicalType"), str):
        out.append('{"type":"' + t + '"')
        _logical(node, out)
        out.append("}")
    else:
        out.append('"' + t + '"')


def avro_canonical(document: str) -> str:
    """The Avro canonical text (``AvroForm.parsingFormWithLogicalTypes``, SPEC §6.1a, L10): the Parsing
    Canonical Form with each ``logicalType``, and a decimal's ``precision`` and ``scale`` (0 when absent),
    kept after the attributes the form keeps. ValueError when the text is not an Avro schema."""
    out: list[str] = []
    _avro_build(_avro_parse(document), set(), out)
    return "".join(out)


def _avro_logical(node: _Avro) -> str | None:
    """The logical type Avro's Java library recognizes on a schema (``LogicalTypes.fromSchemaIgnoreInvalid``,
    Avro 1.12), or None: an unknown or invalid one leaves the underlying type standing."""
    name = node.props.get("logicalType")
    t = node.type
    if name == "decimal":
        p, s = node.props.get("precision"), node.props.get("scale", 0)
        int32 = lambda v: isinstance(v, int) and not isinstance(v, bool) and -(1 << 31) <= v < (1 << 31)  # noqa: E731
        if t not in ("bytes", "fixed") or not int32(p) or not int32(s) or p <= 0 or s < 0 or s > p:
            return None
        if t == "fixed" and p > round(math.floor(math.log10(2) * (8 * node.size - 1))):
            return None
        return name
    valid = {"date": ("int",), "time-millis": ("int",), "time-micros": ("long",),
             "timestamp-millis": ("long",), "timestamp-micros": ("long",), "timestamp-nanos": ("long",),
             "local-timestamp-millis": ("long",), "local-timestamp-micros": ("long",),
             "local-timestamp-nanos": ("long",), "uuid": ("string", "fixed")}
    if name in valid and t in valid[name]:
        if name == "uuid" and t == "fixed" and node.size != 16:
            return None
        return name
    return None


def _scalar_schema(t: str, fmt: str | None = None) -> dict:
    out = {"type": t}
    if fmt:
        out["format"] = fmt
    return out


def _object(properties: dict, required: list) -> dict:
    out: dict = {"type": "object"}
    if required:
        out["required"] = list(required)
    out["properties"] = properties
    return out


def _avro_json(node: _Avro) -> dict:
    logical = _avro_logical(node)
    if logical == "decimal":
        out = _scalar_schema("string", "decimal")
        out["x-precision"] = node.props["precision"]
        out["x-scale"] = node.props.get("scale", 0)
        return out
    formats = {"date": "date", "timestamp-millis": "date-time", "timestamp-micros": "date-time",
               "timestamp-nanos": "date-time", "local-timestamp-millis": "local-date-time",
               "local-timestamp-micros": "local-date-time", "local-timestamp-nanos": "local-date-time",
               "time-millis": "time", "time-micros": "time", "uuid": "uuid"}
    if logical in formats:
        return _scalar_schema("string", formats[logical])
    t = node.type
    if t == "record":
        properties, required = {}, []
        for name, f in node.fields:
            optional = False
            if f.type == "union" and any(b.type == "null" for b in f.branches):
                rest = [b for b in f.branches if b.type != "null"]
                optional = True
                f = rest[0] if len(rest) == 1 else _Avro("union", {}, branches=rest)
            properties[name] = _avro_json(f)
            if not optional:
                required.append(name)
        return _object(properties, required)
    if t == "enum":
        return {"enum": list(node.symbols)}
    if t == "array":
        return {"type": "array", "items": _avro_json(node.items)}
    if t == "map":
        return {"type": "object"}
    if t == "union":
        return {"anyOf": [{"type": "null"} if b.type == "null" else _avro_json(b) for b in node.branches]}
    simple = {"string": "string", "int": "integer", "long": "integer", "float": "number", "double": "number",
              "boolean": "boolean", "null": "null"}
    if t in simple:
        return {"type": simple[t]}
    return {"contentEncoding": "base64"}  # bytes, fixed


def avro_json_schema(document: str) -> dict:
    """The JSON Schema an Avro record maps to (``AvroForm.jsonSchema``): records as objects whose non-null
    fields are required, logical types as the value rules' formats, ``bytes`` and ``fixed`` as binary,
    enums as text choices, maps as objects, other unions as ``anyOf``; titled with the record's name."""
    node = _avro_parse(document)
    if node.type != "record":
        raise ValueError(f"Avro: the schema is a {node.type.upper()}, not a record")
    out = _avro_json(node)
    out["title"] = node.short_name
    return out


# ------------------------------------------------------------------ Iceberg

_DECIMAL = re.compile(r"decimal\(\s*(\d+)\s*,\s*(\d+)\s*\)")
_FIXED = re.compile(r"fixed\[\s*(\d+)\s*]")


def _json_document(document: str) -> dict:
    try:
        value = json.loads(document)
    except json.JSONDecodeError as e:
        raise ValueError(f"not JSON: {e.msg}") from e
    if not isinstance(value, dict):
        raise ValueError("a schema is a JSON object")
    return value


def iceberg_canonical(document: str) -> str:
    """An Iceberg schema's canonical JSON (``IcebergForm``): the document must be a ``struct`` with ``fields``."""
    schema = _json_document(document)
    if schema.get("type") != "struct" or not isinstance(schema.get("fields"), list):
        raise ValueError("an Iceberg schema is a struct with fields")
    return canonical_json(schema)


def _iceberg_struct(struct: dict, path: str) -> dict:
    fields = struct.get("fields")
    if not isinstance(fields, list):
        raise ValueError(f"Iceberg: {path} is a struct with no fields")
    properties, required = {}, []
    for f in fields:
        if not isinstance(f, dict) or not isinstance(f.get("name"), str):
            raise ValueError(f"Iceberg: {path} has a field with no name")
        properties[f["name"]] = _iceberg_type(f.get("type"), f"{path}/{f['name']}")
        if f.get("required") is True:
            required.append(f["name"])
    return _object(properties, required)


def _iceberg_type(t, path: str) -> dict:
    if isinstance(t, dict):
        kind = t.get("type")
        if kind == "struct":
            return _iceberg_struct(t, path)
        if kind == "list":
            element = _iceberg_type(t.get("element"), path + "/element")
            if t.get("element-required") is False and isinstance(element.get("type"), str):
                element["type"] = [element["type"], "null"]
            return {"type": "array", "items": element}
        if kind == "map":
            return {"type": "object"}
        raise ValueError(f"Iceberg: {path} has the type {_java_string(kind)}, which Iceberg does not have")
    name = _java_string(t).strip()
    decimal_type = _DECIMAL.fullmatch(name)
    if decimal_type:
        out = _scalar_schema("string", "decimal")
        out["x-precision"] = int(decimal_type.group(1))
        out["x-scale"] = int(decimal_type.group(2))
        return out
    if _FIXED.fullmatch(name) or name == "binary":
        return {"contentEncoding": "base64"}
    simple = {"boolean": ("boolean", None), "int": ("integer", None), "long": ("integer", None),
              "float": ("number", None), "double": ("number", None), "date": ("string", "date"),
              "time": ("string", "time"), "timestamp": ("string", "local-date-time"),
              "timestamp_ns": ("string", "local-date-time"), "timestamptz": ("string", "date-time"),
              "timestamptz_ns": ("string", "date-time"), "string": ("string", None), "uuid": ("string", "uuid")}
    if name in simple:
        return _scalar_schema(*simple[name])
    if name in ("variant", "unknown"):
        return {}
    raise ValueError(f"Iceberg: {path} has the type {name}, which Iceberg does not have")


def _java_string(v) -> str:
    """``String.valueOf`` of a parsed JSON value, for the names and messages the Java readings write."""
    if v is None:
        return "null"
    if isinstance(v, bool):
        return "true" if v else "false"
    return v if isinstance(v, str) else canonical_json(v)


def iceberg_json_schema(document: str) -> dict:
    """The JSON Schema of an Iceberg struct (``IcebergForm.jsonSchema``)."""
    schema = _json_document(document)
    if schema.get("type") != "struct":
        raise ValueError("Iceberg: # is not a struct")
    return _iceberg_struct(schema, "#")


# ------------------------------------------------------------------ CSVW

_CSVW_CONTEXT = "http://www.w3.org/ns/csvw"
_ENUM_PATTERN = re.compile(r"\^\(\?:(.*)\)\$", re.S)


def _csvw_columns(table: dict) -> list:
    context = table.get("@context")
    csvw = context == _CSVW_CONTEXT or (isinstance(context, list) and context and context[0] == _CSVW_CONTEXT)
    schema = table.get("tableSchema")
    if not csvw or not isinstance(schema, dict) or not isinstance(schema.get("columns"), list):
        raise ValueError("CSVW metadata names the CSVW context and a tableSchema with columns")
    return schema["columns"]


def csvw_canonical(document: str) -> str:
    """CSVW metadata's canonical JSON (``CsvwForm``): it must name the CSVW context and a ``tableSchema``
    with ``columns``."""
    table = _json_document(document)
    _csvw_columns(table)
    return canonical_json(table)


def _enum_of_pattern(pattern: str):
    """``Model.enumOfPattern``: the choices of an ``^(?:a|b)$`` pattern, or None for a real pattern."""
    m = _ENUM_PATTERN.fullmatch(pattern)
    if not m:
        return None
    out, current, body, i = [], [], m.group(1), 0
    while i < len(body):
        c = body[i]
        if c == "\\" and i + 1 < len(body):
            i += 1
            nxt = body[i]
            if nxt not in "\\.[]{}()*+?^$|":
                return None
            current.append(nxt)
        elif c == "|":
            out.append("".join(current))
            current = []
        elif c in "\\.[]{}()*+?^$":
            return None
        else:
            current.append(c)
        i += 1
    out.append("".join(current))
    return out


def _json_number(n):
    """``Model.json``: an integral number as an integer."""
    if isinstance(n, float) and n.is_integer():
        return int(n)
    return n


def _csvw_cell(datatype, path: str) -> dict:
    facets = datatype if isinstance(datatype, dict) else {}
    base = "string" if datatype is None else datatype.get("base") if isinstance(datatype, dict) else datatype
    name = "string" if base is None else _java_string(base)
    strings = ("string", "normalizedString", "token", "anyURI", "language", "Name", "NMTOKEN", "xml", "html")
    integers = ("integer", "int", "long", "short", "byte", "nonNegativeInteger", "positiveInteger",
                "nonPositiveInteger", "negativeInteger", "unsignedLong", "unsignedInt", "unsignedShort", "unsignedByte")
    if name in strings:
        out = _scalar_schema("string")
    elif name in integers:
        out = _scalar_schema("integer")
    elif name == "decimal":
        out = _scalar_schema("string", "decimal")
    elif name in ("double", "float", "number"):
        out = _scalar_schema("number")
    elif name == "boolean":
        out = _scalar_schema("boolean")
    elif name == "date":
        out = _scalar_schema("string", "date")
    elif name == "dateTimeStamp":
        out = _scalar_schema("string", "date-time")
    elif name in ("dateTime", "datetime"):
        out = _scalar_schema("string", "local-date-time")
    elif name == "time":
        out = _scalar_schema("string", "time")
    elif name in ("json", "any"):
        out = {}
    else:
        raise ValueError(f"CSVW: {path} has the datatype {name}, which this reading does not map")
    kind = _java_string(out.get("type"))
    number = lambda v: isinstance(v, (int, float)) and not isinstance(v, bool)  # noqa: E731
    if number(facets.get("minLength")):
        out["minLength"] = _json_number(facets["minLength"])
    if number(facets.get("maxLength")):
        out["maxLength"] = _json_number(facets["maxLength"])
    if kind in ("integer", "number"):
        if number(facets.get("minimum")):
            out["minimum"] = _json_number(facets["minimum"])
        if number(facets.get("maximum")):
            out["maximum"] = _json_number(facets["maximum"])
    text = name in ("string", "normalizedString", "token", "anyURI", "language", "Name", "NMTOKEN")
    if isinstance(facets.get("format"), str) and text:
        choices = _enum_of_pattern(facets["format"])
        if choices is not None:
            out.pop("type", None)
            out["enum"] = choices
        else:
            out["pattern"] = facets["format"]
    return out


def csvw_json_schema(document: str) -> dict:
    """The JSON Schema of CSVW metadata's columns (``CsvwForm.jsonSchema``): one property per column that
    is not virtual, named by ``name`` or its first title, required when the column is."""
    table = _json_document(document)
    properties, required = {}, []
    for column in _csvw_columns(table):
        if not isinstance(column, dict) or column.get("virtual") is True:
            continue
        titles = column.get("titles")
        named = column.get("name") if column.get("name") is not None else \
            titles[0] if isinstance(titles, list) and titles else titles
        if not isinstance(named, str):
            raise ValueError("CSVW: a column has neither a name nor a title")
        properties[named] = _csvw_cell(column.get("datatype"), f"#/{named}")
        if column.get("required") is True:
            required.append(named)
    out = _object(properties, required)
    if isinstance(table.get("@id"), str):
        out = {"$id": table["@id"], **out}
    return out


# ------------------------------------------------------------------ the forms

def _json_schema_canonical(document: str) -> bytes:
    return canonical_json(_json_document(document)).encode("utf-8")


#: Each canonical form a Python peer holds: media type to (canonical bytes, JSON Schema) of a document's text.
FORMS = {
    CANONICAL: (_json_schema_canonical, _json_document),
    MALLI: (canonical_edn_bytes, lambda text: json_schema_of_malli(read_edn(text))),
    AVRO: (lambda text: avro_canonical(text).encode("utf-8"), avro_json_schema),
    ICEBERG: (lambda text: iceberg_canonical(text).encode("utf-8"), iceberg_json_schema),
    CSVW: (lambda text: csvw_canonical(text).encode("utf-8"), csvw_json_schema),
}


def holds(form: str) -> bool:
    """Whether this peer holds a canonical form (Parquet and Turtle are Java's)."""
    return form in FORMS


def canonical_bytes(form: str, document: str) -> bytes:
    """A document's canonical bytes in its form. ValueError when the form is not one this peer holds, or the
    text is not a document of it."""
    if form not in FORMS:
        raise ValueError(f"{form} is not a canonical form a Python peer holds")
    try:
        return FORMS[form][0](document)
    except RecursionError:
        # a JSON form's document nested past Python's own limit (EDN stops at MAX_DEPTH first): a refusal, as in Java
        raise ValueError(f"{form}: the document is nested too deep") from None


def digest(form: str, document: str) -> str:
    """A canonical document's digest: ``sha256:`` and the hex SHA-256 of its canonical bytes."""
    return "sha256:" + hashlib.sha256(canonical_bytes(form, document)).hexdigest()


def json_schema(form: str, document: str) -> dict:
    """The JSON Schema a document of a lossless form maps to, which its items are checked through."""
    if form not in FORMS:
        raise ValueError(f"{form} is not a canonical form a Python peer holds")
    try:
        return FORMS[form][1](document)
    except RecursionError:
        raise ValueError(f"{form}: the document is nested too deep") from None
