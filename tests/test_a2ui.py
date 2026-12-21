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
"""ISSUE-A2uiAppComponents FR-11, FR-12, SR-3 (spiral 6 S6-U-26): the open A2UI records in the Python
client encode to the bytes of the Java vectors of agentspaces-a2ui (copied into tests/a2ui_vectors), each
factory refuses what the Java constructor refuses, the hint rule picks the version, and the builders shape
the six components as the Java Surfaces does."""

import json
import os
import pathlib
import sys

import pytest

from agentspaces import a2ui, cbor
from agentspaces.space import schema_of, to_payload

VECTORS = pathlib.Path(__file__).parent / "a2ui_vectors"


def vector(name):
    return json.loads((VECTORS / f"{name}.json").read_text()), (VECTORS / f"{name}_cbor.hex").read_text().strip()


@pytest.mark.parametrize("name,make", [
    ("chat_message_v1", a2ui.chat_message), ("chat_message_v2", a2ui.chat_message),
    ("chat_message_v3_confirm", a2ui.chat_message), ("chat_message_v3_answer", a2ui.chat_message),
    ("shared_file_v1", a2ui.shared_file), ("shared_file_v2", a2ui.shared_file),
    ("working_on_v1", a2ui.working_on), ("chat_progress_v1", a2ui.chat_progress),
    ("chat_progress_v2_failed", a2ui.chat_progress), ("chat_progress_v2_auth", a2ui.chat_progress),
])
def test_each_record_encodes_to_the_java_vector(name, make):
    fields, hexed = vector(name)
    record = make(**fields)
    assert cbor.dumps(to_payload(record)).hex() == hexed, name + " pins the canonical bytes"
    assert cbor.loads(bytes.fromhex(hexed)) == fields


def test_chat_progress_version_two_takes_the_new_fields_and_states_and_version_one_refuses_them():
    """ChatProgress version 2 (SPEC §6.1a.7): message and code, rejected and auth-required; version 1 keeps the six."""
    at = "2026-11-10T09:00:00Z"
    v1, _ = vector("chat_progress_v1")
    assert "message" not in to_payload(a2ui.chat_progress(**v1)) and "code" not in to_payload(a2ui.chat_progress(**v1)), "a v1 line carries neither"
    for state in ("rejected", "auth-required"):
        assert a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, state=state, schemaVersion=2).state == state
        with pytest.raises(ValueError, match="version 1"):
            a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, state=state)
        with pytest.raises(ValueError, match="A2A task states"):
            a2ui.working_on(agent="a", since=at, state=state)
    bare = a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, schemaVersion=2)
    assert (bare.message, bare.code) == ("", ""), "v2 turns absent into empty"
    with pytest.raises(ValueError, match="version 1"):
        a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, message="why")
    with pytest.raises(ValueError, match="schemaVersion"):
        a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, schemaVersion=3)
    with pytest.raises(ValueError, match="512"):
        a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, schemaVersion=2, message="x" * 513)
    with pytest.raises(ValueError, match="control"):
        a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, schemaVersion=2, message="two\nlines")
    for bad in ("Model_Refused", "model refused", "-x", "a" * 65):
        with pytest.raises(ValueError, match="code"):
            a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, schemaVersion=2, state="rejected", code=bad)
    assert a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, schemaVersion=2, message="x" * 512, code="a" * 64).code == "a" * 64


def test_chat_progress_version_two_needs_the_hint_at_four():
    assert a2ui.HINT_VALUE == "4"
    assert a2ui.latest("ChatProgress") == 2 and a2ui.level("ChatProgress", 2) == 4 and a2ui.level("ChatMessage", 3) == 3
    assert a2ui.version_of("ChatProgress", [{"a2ui.records": "3"}]) == 1, "a reader at 3 would refuse rejected"
    assert a2ui.version_of(a2ui.NAMESPACE + "ChatProgress", [{"a2ui.records": "4"}]) == 2
    assert a2ui.version_of("ChatProgress", []) == 2
    assert a2ui.version_of("ChatMessage", [{"a2ui.records": "3"}]) == 3
    assert a2ui.version_of("ChatMessage", [{"a2ui.records": "4"}, {}]) == 1
    assert a2ui.version_of("SharedFile", [{"a2ui.records": "4"}]) == 2
    assert a2ui.version_of("WorkingOn", [{"a2ui.records": "4"}]) == 1


def test_the_records_name_the_open_iris():
    assert schema_of(a2ui.ChatMessage) == "https://badmonkey.ai/agentspaces/a2ui/v1/ChatMessage"
    assert schema_of(a2ui.WorkingOn) == "https://badmonkey.ai/agentspaces/a2ui/v1/WorkingOn"
    assert "format" not in to_payload(a2ui.chat_message(id="m", key="k", at="2026-11-10T09:00:00Z")), "a version 1 line carries no version 2 field"


def test_a_record_that_breaks_a_bound_is_refused():
    at = "2026-11-10T09:00:00Z"
    with pytest.raises(ValueError, match="path must be relative"):
        a2ui.shared_file(schemaVersion=2, id="f", name="x", at=at, path="a/../b")
    with pytest.raises(ValueError, match="version 1 SharedFile"):
        a2ui.shared_file(id="f", name="x", at=at, path="a")
    with pytest.raises(ValueError, match="at most 16"):
        a2ui.chat_message(schemaVersion=2, id="m", key="k", at=at, cites=[{"file": f"f{i}"} for i in range(17)])
    with pytest.raises(ValueError, match="format"):
        a2ui.chat_message(schemaVersion=2, id="m", key="k", at=at, format="text/html")
    with pytest.raises(ValueError, match="at most 20"):
        a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, steps=[{"label": "s", "kind": "read", "at": at}] * 21)
    with pytest.raises(ValueError, match="A2A task states"):
        a2ui.chat_progress(key="k", inReplyTo="m", agent="a", at=at, state="thinking")
    with pytest.raises(ValueError, match="120 characters"):
        a2ui.working_on(agent="a", since=at, task="x" * 121)


@pytest.mark.parametrize("task, units", [
    ("x" * 120, 120),
    ("\U0001F600" * 60, 120),             # an emoji: one code point, two UTF-16 units
    ("x" * 118 + "\U00020000", 120),      # a non-BMP CJK character ends the line
    ("é" * 60, 120),                # a combining sequence: two code points, two units
])
def test_a_task_line_of_120_utf16_units_is_held(task, units):
    assert cbor.utf16_units(task) == units
    assert a2ui.working_on(agent="a", since="2026-11-10T09:00:00Z", task=task).task == task


@pytest.mark.parametrize("task, units", [
    ("x" * 121, 121),
    ("\U0001F600" * 61, 122),             # 61 code points, but 122 units, as Java and TypeScript count
    ("x" * 119 + "\U0001F600", 121),      # 120 code points, 121 units
    ("x" * 119 + "\U00020000", 121),
    ("é" * 60 + "e", 121),          # 61 visible letters would be wrong both ways: units decide
])
def test_a_task_line_past_120_utf16_units_is_refused(task, units):
    with pytest.raises(ValueError, match=f"a task line is at most 120 characters: {units}$"):
        a2ui.working_on(agent="a", since="2026-11-10T09:00:00Z", task=task)


def test_a_writer_writes_version_two_only_when_every_reader_advertises_the_hint():
    assert a2ui.version_for([{"a2ui.records": "2"}, {"a2ui.records": "3"}]) == 2
    assert a2ui.version_for([{"a2ui.records": "2"}, {}]) == 1
    assert a2ui.version_for([]) == 2


@pytest.mark.parametrize("hint", ["٢", "٣٤", "²", "２", "2 ", "+2", "1234567890"])
def test_a_hint_that_is_not_one_to_nine_ascii_digits_reads_as_version_one(hint):
    # Java's \d{1,9} and TypeScript's /^\d{1,9}$/ match ASCII digits only; str.isdigit also takes
    # Arabic-Indic, full-width and superscript digits, and int() refuses the superscript.
    assert a2ui.version_for([{"a2ui.records": hint}]) == 1


def test_the_builders_shape_the_six_components():
    status = a2ui.title_status("/working", "Agent working", "Ready")
    assert a2ui.title_bar("bar", {"@path": "/app/title"}, "Claims desk", "briefcase", status, [a2ui.title_action("share", "Share", "share", "share")], "barMenu") == {
        "id": "bar", "component": "TitleBar", "title": {"@path": "/app/title"}, "subtitle": "Claims desk", "icon": "briefcase",
        "status": {"from": "/working", "labels": {"working": "Agent working", "idle": "Ready"}},
        "actions": [{"id": "share", "label": "Share", "icon": "share", "action": {"name": "share"}}], "menu": "barMenu"}
    assert list(a2ui.title_bar("bar", "Workbench")) == ["id", "component", "title"]
    items = [a2ui.menu_item("new-chat", "New chat", "chat.new", {"shortcut": "Ctrl+Shift+O"}), a2ui.submenu("share", "Share", [a2ui.menu_item("copy", "Copy link", "share.link")])]
    assert a2ui.menu("more", a2ui.trigger("overflow", "More"), items)["items"][0] == {"id": "new-chat", "label": "New chat", "shortcut": "Ctrl+Shift+O", "action": {"name": "chat.new"}}
    with pytest.raises(ValueError, match="one level"):
        a2ui.submenu("a", "A", [items[1]])
    assert a2ui.split("main", "horizontal", "workbench-main", 720, [a2ui.pane("left", "tree", 0.25, 180, True, "Files"), a2ui.pane("right", "chat", 0.75)]) == {
        "id": "main", "component": "Split", "orientation": "horizontal", "persist": "workbench-main", "stackBelow": 720,
        "panes": [{"id": "left", "child": "tree", "size": 0.25, "min": 180, "collapsible": True, "label": "Files"}, {"id": "right", "child": "chat", "size": 0.75}]}
    with pytest.raises(ValueError, match="two or three"):
        a2ui.split("main", "horizontal", "", 0, [a2ui.pane("a", "x", 1.0)])
    assert a2ui.chat("chat", "workbench", "main", {"attach": True, "controls": ["copy", "stop"], "preview": "preview"}) == {
        "id": "chat", "component": "Chat", "agent": "workbench", "key": "main", "attach": True, "controls": ["copy", "stop"], "preview": "preview"}
    assert list(a2ui.chat("chat", "", "main")) == ["id", "component", "key"]
    with pytest.raises(ValueError, match="controls"):
        a2ui.chat("chat", "a", "main", {"controls": ["delete"]})
    with pytest.raises(ValueError, match="colour"):
        a2ui.chat("chat", "a", "main", {"colour": "red"})
    assert a2ui.file_tree("tree", "/files", {"working": "/working", "upload": True}) == {"id": "tree", "component": "FileTree", "reads": "/files", "upload": True, "working": "/working"}
    with pytest.raises(ValueError, match="actions"):
        a2ui.file_tree("tree", "/files", {"actions": ["burn"]})
    assert a2ui.file_preview("preview", {"@path": "/selected/file"}, {"files": "/files", "csvRows": 500}) == {
        "id": "preview", "component": "FilePreview", "file": {"@path": "/selected/file"}, "csvRows": 500, "files": "/files"}
    with pytest.raises(ValueError, match="16 MiB"):
        a2ui.file_preview("preview", "f-1", {"maxBytes": 17000000})


def test_the_builders_hold_a_component_to_a2ui_one_point_zero():
    # v0.9.1's binding and call are refused wherever they sit, naming the place
    with pytest.raises(ValueError, match=r'TitleBar\.title binds with A2UI 1\.0\'s \{"@path"'):
        a2ui.title_bar("bar", {"path": "/title"})
    with pytest.raises(ValueError, match=r"FilePreview\.file binds"):
        a2ui.file_preview("preview", {"path": "/selected/file"})
    with pytest.raises(ValueError, match=r"Menu\.items\[\]\.checked binds"):
        a2ui.menu_item("pin", "Pin", "pin", {"checked": {"path": "/pinned"}})
    with pytest.raises(ValueError, match=r'context\.row calls a function with A2UI 1\.0\'s \{"@call"'):
        a2ui.menu_item("go", "Go", "go", {"context": {"row": {"call": "now", "args": {}}}})
    # an action's context keys are names: an entry called path with a literal passes, and 1.0's forms pass
    a2ui.menu("more", a2ui.trigger("overflow"), [a2ui.menu_item("go", "Go", "go", {"context": {"path": "/docs/a", "row": {"@path": "/row"}}})])
    # an id is an identifier
    with pytest.raises(ValueError, match=r"not an A2UI 1\.0 identifier.*mainSplit"):
        a2ui.split("main-split", "horizontal", "", 0, [a2ui.pane("a", "x", 0.5), a2ui.pane("b", "y", 0.5)])
    assert a2ui.component_id("bar_menu") == "bar_menu"
    assert a2ui.component_id("Überblick2") == "Überblick2"
    with pytest.raises(ValueError, match="identifier"):
        a2ui.component_id("2fast")
    # the kept keys take their @; a bare one is named, and the @ ones are options every open component takes
    for bare in ("catalogId", "accessibility", "metadata"):
        with pytest.raises(ValueError, match=rf"FileTree\.{bare} is A2UI 1\.0's @{bare} envelope key"):
            a2ui.file_tree("tree", "/files", {bare: {}})
    assert a2ui.file_tree("tree", "/files", {"@accessibility": {"label": "Files"}}) == {
        "id": "tree", "component": "FileTree", "reads": "/files", "@accessibility": {"label": "Files"}}
    # below the top level a single @ is reserved; doubled, it is a literal
    with pytest.raises(ValueError, match=r"context\.row\.@type is a reserved A2UI 1\.0 key.*@@type"):
        a2ui.menu_item("go", "Go", "go", {"context": {"row": {"@type": "Claim"}}})
    a2ui.menu_item("go", "Go", "go", {"context": {"row": {"@@type": "Claim"}}})
    # a Chat's suggestions: strings, or one 1.0 binding to the agent's rows
    assert a2ui.chat("chat", "a", "main", {"suggestions": {"@path": "/followups"}})["suggestions"] == {"@path": "/followups"}
    with pytest.raises(ValueError, match=r"Chat\.suggestions binds"):
        a2ui.chat("chat", "a", "main", {"suggestions": {"path": "/followups"}})
    with pytest.raises(ValueError, match="list of strings or one binding"):
        a2ui.chat("chat", "a", "main", {"suggestions": {"@path": "/followups", "extra": 1}})


def test_version_three_carries_a_request_or_an_answer_and_older_versions_neither():
    """srad/cards.md §8.7 slice 6.4: the chat's confirm block."""
    at = "2026-11-10T09:00:00Z"
    ask = {"invocationId": "inv-7", "question": "Refund 250?"}
    line = a2ui.chat_message(schemaVersion=3, id="m", key="leads", at=at, confirm=ask)
    assert line.confirm["options"] == ["approve", "reject"]
    assert line.confirm["reasons"] == "optional" and line.confirm["quorum"] == 1
    assert "deadline" not in line.confirm
    assert "answer" not in to_payload(line)
    assert "confirm" not in to_payload(a2ui.chat_message(schemaVersion=3, id="m", key="k", at=at))
    with pytest.raises(ValueError, match="version 3"):
        a2ui.chat_message(schemaVersion=2, id="m", key="k", at=at, confirm=ask)
    with pytest.raises(ValueError, match="not both"):
        a2ui.chat_message(schemaVersion=3, id="m", key="k", at=at, confirm=ask, answer={"invocationId": "inv-7", "verdict": "approve"})
    with pytest.raises(ValueError, match="schemaVersion 1, 2 or 3"):
        a2ui.chat_message(schemaVersion=4, id="m", key="k", at=at)
    for bad, words in [({"invocationId": "", "question": "Go?"}, "request"), ({"invocationId": "i", "question": " "}, "question"),
                       ({"invocationId": "i", "question": "Go?", "kind": "vote"}, "kind"), ({"invocationId": "i", "question": "Go?", "options": ["maybe"]}, "options"),
                       ({"invocationId": "i", "question": "Go?", "reasons": "always"}, "reasons"), ({"invocationId": "i", "question": "Go?", "state": "decided"}, "verdict"),
                       ({"invocationId": "i", "question": "Go?", "verdict": "approved"}, "verdict"), ({"invocationId": "i", "question": "x" * 2001}, "2000")]:
        with pytest.raises(ValueError, match=words):
            a2ui.confirm(**bad)
    with pytest.raises(ValueError, match="verdict"):
        a2ui.answer("inv-7", "yes")
    with pytest.raises(ValueError, match="amend"):
        a2ui.answer("inv-7", "approve", amendedArguments="{}")


def test_a_writer_writes_the_lowest_level_its_readers_read():
    assert a2ui.HINT_VALUE == "4"
    assert a2ui.version_at([{"a2ui.records": "3"}], a2ui.latest("ChatMessage")) == 3
    assert a2ui.version_at([{"a2ui.records": "3"}, {"a2ui.records": "2"}], a2ui.latest(a2ui.NAMESPACE + "ChatMessage")) == 2
    assert a2ui.version_at([{"a2ui.records": "3"}], a2ui.latest("SharedFile")) == 2
    assert a2ui.version_at([{"a2ui.records": "3"}, {}], 3) == 1
    assert a2ui.version_at([], 3) == 3


def test_the_work_builders_shape_the_four_components_with_their_catalog_id():
    steps = [a2ui.step("policy", "Policy", [a2ui.field_spec("policyNumber", "text", {"required": True}), a2ui.field_spec("peril", "select", {"options": ["Water", "Fire"]})]),
             a2ui.step("water", "Water", [a2ui.field_spec("waterSource")], {"visibleWhen": {"field": "peril", "eq": "Water"}})]
    assert a2ui.stepper("wizard", steps, "create_record", {"title": "New claim", "values": "/draft"}) == {
        "id": "wizard", "component": "Stepper", "@catalogId": "agentspaces-work", "steps": steps, "submitAction": "create_record", "title": "New claim", "values": "/draft"}
    move = a2ui.event("move_claim", {"id": {"@path": "id"}, "toLane": {"@path": "toLane"}})
    lanes = [a2ui.lane("Intake"), a2ui.lane("Inspecting", "Inspecting", 12)]
    assert a2ui.board("claims", "/rows", "status", lanes, {"titleField": "insuredName", "moveAction": move, "filterBy": ["perilType"]}) == {
        "id": "claims", "component": "Board", "@catalogId": "agentspaces-work", "rows": "/rows", "laneField": "status",
        "lanes": [{"value": "Intake"}, {"value": "Inspecting", "label": "Inspecting", "wip": 12}], "filterBy": ["perilType"], "moveAction": move, "titleField": "insuredName"}
    assert a2ui.calendar("cal", "/rows", "inspectionDate", "insuredName", {"view": "week"})["view"] == "week"
    assert a2ui.rich_editor("notes", "/record/0/notes", "Notes", {"rows": 8}) == {
        "id": "notes", "component": "RichEditor", "@catalogId": "agentspaces-work", "value": "/record/0/notes", "label": "Notes", "rows": 8}
    with pytest.raises(ValueError, match="Calendar.view takes month, week, day, agenda, not year"):
        a2ui.calendar("cal", "/rows", "d", "t", {"view": "year"})
    with pytest.raises(ValueError, match="1 to 12 lanes"):
        a2ui.board("b", "/rows", "status", [])
    with pytest.raises(ValueError, match="wip limit"):
        a2ui.board("b", "/rows", "status", [{"value": "A", "wip": 0}])
    with pytest.raises(ValueError, match="a step has no key next"):
        a2ui.stepper("s", [{"id": "a", "title": "A", "next": "b"}], "go")
    with pytest.raises(ValueError, match="RichEditor.rows is at most 40"):
        a2ui.rich_editor("n", "/x", "Notes", {"rows": 41})
    with pytest.raises(ValueError, match="a field's type is one of"):
        a2ui.field_spec("x", "colour")


def test_client_functions_are_function_calls_and_a_sequence_takes_plain_steps():
    assert a2ui.client_call("toggleFilter", {"field": "perilType", "value": {"@path": "x"}}) == {
        "functionCall": {"@call": "toggleFilter", "args": {"field": "perilType", "value": {"@path": "x"}}}}
    assert a2ui.client_call("closeOverlay") == {"functionCall": {"@call": "closeOverlay"}}
    seq = a2ui.sequence(a2ui.call_step("setValue", {"path": "/_page/selectedId", "value": {"@path": "_key"}}), a2ui.call_step("openPage", {"page": "caseDossier"}),
                        a2ui.event_step("opened", {"key": {"@path": "_key"}}))
    assert seq == {"functionCall": {"@call": "sequence", "args": {"calls": [
        {"call": "setValue", "args": {"path": "/_page/selectedId", "value": {"@path": "_key"}}}, {"call": "openPage", "args": {"page": "caseDossier"}},
        {"event": {"name": "opened", "context": {"key": {"@path": "_key"}}}}]}}}
    # a component holding a sequence passes the 1.0 walk, which refuses a bare {call} anywhere else
    assert a2ui.data_table("cases", [{"key": "claimId", "title": "Claim"}], "/rows", {"activateAction": seq})["component"] == "DataTable"
    for call, args, match in [("setValue", {"path": "/rows/0", "value": 1}, "only"), ("openOverlay", {"surface": "s", "as": "popup"}, "a drawer or a modal"),
                              ("export", {"binding": "/rows", "format": "xlsx"}, "export saves csv or png"), ("toggleFilter", {"field": "x"}, "needs the argument value"),
                              ("copy", {"value": "x", "extra": 1}, "copy has no argument extra")]:
        with pytest.raises(ValueError, match=match):
            a2ui.client_call(call, args)
    # export takes the catalog's chart and filterBy too (completeness 0.8.0 S2)
    assert a2ui.client_call("export", {"binding": "/rows", "format": "png", "chart": "byPeril"}) == \
        {"functionCall": {"@call": "export", "args": {"binding": "/rows", "format": "png", "chart": "byPeril"}}}
    assert a2ui.client_call("export", {"binding": "/rows", "format": "csv", "filterBy": ["severity", "region"]}) == \
        {"functionCall": {"@call": "export", "args": {"binding": "/rows", "format": "csv", "filterBy": ["severity", "region"]}}}
    with pytest.raises(ValueError, match="export's chart is a component id"):
        a2ui.client_call("export", {"binding": "/rows", "format": "png", "chart": "by peril"})
    with pytest.raises(ValueError, match="export's filterBy names at most 16 page filters"):
        a2ui.client_call("export", {"binding": "/rows", "format": "csv", "filterBy": [f"f{i}" for i in range(17)]})
    with pytest.raises(ValueError, match="a sequence runs 1 to 16 steps"):
        a2ui.sequence()
    with pytest.raises(ValueError, match="plain"):
        a2ui.sequence({"@call": "setValue", "args": {"path": "/_page/x"}})
    with pytest.raises(ValueError, match="a step calls one of"):
        a2ui.sequence({"call": "sequence", "args": {}})
    with pytest.raises(ValueError, match="1 to 16 steps"):
        a2ui.sequence(*[a2ui.call_step("closeOverlay") for _ in range(17)])
    with pytest.raises(ValueError, match="client function"):
        a2ui.function_call("toggleFilter")
    with pytest.raises(ValueError, match="renderer runs itself"):
        a2ui.function_call("formatDate")
    assert a2ui.function_call("lookup", {"id": {"@path": "/id"}}) == {"functionCall": {"@call": "lookup", "args": {"id": {"@path": "/id"}}}}
    with pytest.raises(ValueError, match="binds with A2UI 1.0's"):
        a2ui.event("go", {"x": {"path": "/x"}})


def test_the_viz_builders_take_form_v2_marks_table_and_stat_options_and_the_chrome():
    f = a2ui.form("form", "update_record", {"schemaRef": "urn:example:schema:x", "values": "/record/0", "errors": "/errors",
                                            "sections": [a2ui.form_section(["name", a2ui.field_spec("notes", "textarea")], "Details", 2)]})
    assert list(f) == ["id", "component", "submitAction", "errors", "schemaRef", "sections", "values"]
    with pytest.raises(ValueError, match="1 to 3 columns"):
        a2ui.form("form", "go", {"sections": [{"fields": ["a"], "columns": 4}]})
    v = a2ui.visualize("byPeril", "/rows", "donut", "perilType", "count", {
        "markAction": a2ui.client_call("toggleFilter", {"field": "perilType", "value": {"@path": "perilType"}}), "filterBy": ["severity"], "export": ["png"]})
    assert v["mark"] == "donut"
    with pytest.raises(ValueError, match="Visualize.mark takes"):
        a2ui.visualize("v", "/rows", "pie", "x")
    with pytest.raises(ValueError, match="Visualize.export takes csv, png, not pdf"):
        a2ui.visualize("v", "/rows", "bar", "x", "y", {"export": ["pdf"]})
    assert a2ui.stat("total", "Total exposure", {"rows": "/rows", "op": "sum", "field": "estimatedLoss", "filterBy": ["perilType"]}) == {
        "id": "total", "component": "Stat", "label": "Total exposure", "field": "estimatedLoss", "filterBy": ["perilType"], "op": "sum", "rows": "/rows"}
    with pytest.raises(ValueError, match="needs the field"):
        a2ui.stat("s", "S", {"rows": "/rows", "op": "sum"})
    with pytest.raises(ValueError, match="at most 16 filter fields"):
        a2ui.data_table("t", [], "/rows", {"filterBy": [f"f{i}" for i in range(17)]})
    assert a2ui.drawer("edit", "Edit", "editForm", "/_page/editing", {"side": "right"}) == {
        "id": "edit", "component": "Drawer", "title": "Edit", "child": "editForm", "open": "/_page/editing", "side": "right"}
    assert a2ui.filter_bar("filters", [{"field": "perilType", "label": "Peril"}], "/rows") == {
        "id": "filters", "component": "FilterBar", "fields": [{"field": "perilType", "label": "Peril"}], "rows": "/rows"}
    assert a2ui.badge("sev", "High", "danger") == {"id": "sev", "component": "Badge", "text": "High", "tone": "danger"}
    assert a2ui.progress_bar("p", "Done", {"@path": "/done"}, 10) == {"id": "p", "component": "ProgressBar", "label": "Done", "value": {"@path": "/done"}, "max": 10}
    assert len(a2ui.breadcrumb("trail", [{"label": "Cases", "page": "cases"}, {"label": "Claim 42"}])["items"]) == 2
    assert a2ui.empty_state("none", "No claims", "Nothing yet", "", a2ui.client_call("openPage", {"page": "intake"})) == {
        "id": "none", "component": "EmptyState", "title": "No claims", "text": "Nothing yet", "actionLabel": "No claims",
        "action": {"functionCall": {"@call": "openPage", "args": {"page": "intake"}}}}
    assert a2ui.diff_viewer("d", "a", "b", "json", "split") == {"id": "d", "component": "DiffViewer", "before": "a", "after": "b", "format": "json", "mode": "split"}
    with pytest.raises(ValueError, match="Badge.tone takes"):
        a2ui.badge("b", "x", "loud")
    with pytest.raises(ValueError, match="not an A2UI 1.0 identifier"):
        a2ui.drawer("d", "T", "bad-id", "/_page/x")


def test_the_typescript_and_python_builders_shape_the_same_suite_parts():
    """A cross-check of names: the client functions and work components match the TypeScript lists."""
    ts = (pathlib.Path(__file__).resolve().parents[2] / "agentspaces-typescript" / "src" / "a2ui.ts")
    if not ts.exists():
        # r4 item 15: the gate (verify-all.sh) sets AGENTSPACES_CROSS_REQUIRED=1, so a missing TypeScript client
        # fails there; elsewhere the skip is said out loud on stderr as well as in pytest's summary.
        why = f"the TypeScript client is not beside this one ({ts})"
        if os.environ.get("AGENTSPACES_CROSS_REQUIRED"):
            pytest.fail(why + "; AGENTSPACES_CROSS_REQUIRED is set")
        print(f"[SKIPPED] {why} (set AGENTSPACES_CROSS_REQUIRED=1 to fail instead)", file=sys.stderr)
        pytest.skip(why)
    text = ts.read_text()
    for name in a2ui.CLIENT_FUNCTIONS + a2ui.WORK_COMPONENTS + a2ui.MARKS + a2ui.FIELD_TYPES:
        assert f'"{name}"' in text
