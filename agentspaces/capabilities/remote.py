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
"""Remote actions (RemoteActions, RemoteAction) from Python: the actions the
fleet's AgentCards declare, each a take binding (a task space and the
schema it consumes and produces), invoked by writing the input into the
task space and awaiting the correlated result.

Two kinds are invoked here (SPEC §10.6): a ``take``, written untagged, and an
``embabel-action`` that names its space, an addressed take written with the
tag ``aspace.action=<agent>.<action>`` so only the addressed action claims it.
Every input also carries ``aspace.reply=<uuid>``; a result that carries a reply
tag answers this call only when the tag is this call's, and a result without
one (a worker that copies no tags) is matched by shared fields, as before. It
carries ``aspace.caller-peer=<this peer's id>`` too: a served Spring AI Agent
takes cancels and answers for the run only from that peer or its own replicas."""

from __future__ import annotations

import uuid
from dataclasses import dataclass, field

from ..space import Space, Template, entry, to_payload
from ..timesource import SYSTEM

#: How often, at most, an invoke pulls the result space while it waits: the take's settle window.
PULL_EVERY_S = 0.6

#: The kinds an input entry invokes here (SPEC §10.6).
TAKE = "take"
EMBABEL_ACTION = "embabel-action"
#: The reserved tag that addresses an implied take, and the tag that addresses a result to one call.
ACTION_TAG = "aspace.action"
REPLY_TAG = "aspace.reply"
#: The tag naming the calling peer: only it (or the serving's replicas) may cancel or answer the run it starts.
CALLER_PEER_TAG = "aspace.caller-peer"


@entry("ai.badmonkey.agentspaces.agent.remote.Refused#v1")
@dataclass
class Refused:
    """A worker's answer to a call whose result its rule gate refused where it would be written (SPEC §10.6, refused
    calls): the take is finished, so the call is not retried. ``kind`` is the gate's decision kind."""
    v: int = 1
    unit: str = ""
    key: str = ""
    kind: str = ""
    reason: str = ""


class RemoteRefused(Exception):
    """The call was answered with :class:`Refused`: the worker's rule gate refused its result."""

    def __init__(self, refused: Refused):
        super().__init__(f"refused ({refused.kind}): {refused.reason}")
        self.refused = refused


@dataclass(frozen=True)
class RemoteAction:
    card: dict
    name: str
    description: str
    consumes: str
    produces: str
    space: str
    #: The tags every input of this action carries: the address of an implied take, else none.
    tags: dict = field(default_factory=dict)

    @property
    def agent(self) -> str:
        return self.card["agent"]


def actions(peer) -> list[RemoteAction]:
    """Every invocable action the cached cards declare: a declared ``take``, or
    an ``embabel-action`` that names its space, with one consumed and one
    produced schema and a space; or, for a card without declared actions,
    each (consumes, produces, binding) pair."""
    found = []
    for card in peer.cards():
        declared = card.get("actions") or []
        if declared:
            for a in declared:
                kind = a.get("kind")
                if kind in (TAKE, EMBABEL_ACTION) and a.get("space") and len(a.get("consumes") or []) == 1 \
                        and len(a.get("produces") or []) == 1:
                    found.append(RemoteAction(card, a["name"], a.get("description") or card.get("description", ""),
                                              a["consumes"][0], a["produces"][0], a["space"],
                                              address_tags(card, a["name"]) if kind == EMBABEL_ACTION else {}))
            continue
        bindings = card.get("spaceBindings") or {}
        for consumed in card.get("consumes") or []:
            space = bindings.get(consumed)
            for produced in card.get("produces") or []:
                if space:
                    found.append(RemoteAction(card, f"{card['agent'].rsplit('/', 1)[-1]}_{consumed}",
                                              card.get("description", ""), consumed, produced, space))
    return found


def address_tags(card: dict, action_name: str) -> dict:
    """The tag an addressed take claims (SPEC §10.6): ``aspace.action=<agent>.<action>``, the agent's local name
    and the action's name without an overload suffix, as the Java and Rust registries write it."""
    local = card["agent"].rsplit("/", 1)[-1]
    return {ACTION_TAG: f"{local}.{action_name.split('(', 1)[0]}"}


def shared_fields(input_payload: dict, candidate: dict) -> bool:
    """Correlation.sharedFields: every field both carry is equal."""
    return all(candidate.get(k) == v for k, v in input_payload.items() if k in candidate)


def invoke(peer, action: RemoteAction, value, result_type=None, timeout_seconds: float = 30.0,
           result_space: str | None = None, lease="10m", agent=None, agent_name: str = "python"):
    """Writes ``value`` into the action's task space, with the action's address
    tags and a reply tag, and awaits the first result (of the produced schema,
    decoded as ``result_type`` when given) not present before the write that
    carries this call's reply tag, or carries none and matches on shared
    fields; None at the timeout. Raises :class:`RemoteRefused` when the worker answers :class:`Refused`."""
    task_space = Space(peer, action.space, agent=agent, agent_name=agent_name)
    results = Space(peer, result_space or action.space, agent=agent, agent_name=agent_name)
    template = Template(result_type or action.produces)
    input_payload = to_payload(value)
    baseline = {e.entry_id for e in results.entries(template, 1_000)}
    reply = uuid.uuid4().hex
    tags = {**action.tags, REPLY_TAG: reply}
    caller = getattr(getattr(peer, "identity", None), "peer_id", None)
    if caller:
        tags[CALLER_PEER_TAG] = caller
    task_space.write(value, lease=lease, tags=tags)
    # A local period on the peer's monotonic clock, woken by each fold and pulling the result space
    # at most once per settle window (SPEC v0.1.36 §9.5; JS-V-02), where it polled every 100 ms on
    # the wall clock and pulled on every poll.
    source = getattr(peer, "time", SYSTEM)
    deadline = source.monotonic() + timeout_seconds
    while True:
        seen = peer.fold_count
        # a refusal under this call's reply tag ends the call at once (SPEC §10.6, refused calls)
        for e in results.entries(Template(Refused), 100):
            if (e.tags or {}).get(REPLY_TAG) == reply:
                raise RemoteRefused(e.value)
        for e in results.entries(template, 1_000):
            if e.entry_id in baseline:
                continue
            tagged = (e.tags or {}).get(REPLY_TAG)
            if tagged is not None:
                if tagged == reply:
                    return e.value
                continue  # another call's answer
            payload = to_payload(e.value) if not isinstance(e.value, dict) else e.value
            if shared_fields(input_payload, payload):
                return e.value
        remaining = deadline - source.monotonic()
        if remaining <= 0:
            return None
        peer.pull_space_paced(results.name, PULL_EVERY_S)
        peer.await_fold(min(PULL_EVERY_S, remaining), since=seen)
