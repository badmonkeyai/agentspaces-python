"""Two takes by one holder on one peer (srad/model-wire-clients.md, found by the Python model server, 2026-12-06).

Both takes publish a claim of the same holder and epoch; before the fix, each then found "a live claim of my
holder at my epoch" and both won, so two worker threads served one request. A take now wins only when the
winning claim is its own, told apart by its stamp, so exactly one of them takes the entry."""

import threading

from fleet import fleet

TYPE = "T#v1"


def test_two_takes_by_one_holder_on_one_peer_win_once():
    for _ in range(5):
        peer, = fleet("same-holder", 1)
        peer._running = True  # as a connected peer's take runs
        entry_id = peer.write_entry("tasks", TYPE, {"x": 1})
        start = threading.Barrier(2)
        won = []

        def take():
            start.wait()
            won.append(peer.take_entry("tasks", TYPE, agent_name="worker", settle_seconds=0.3, timeout_seconds=1.5))

        threads = [threading.Thread(target=take) for _ in range(2)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        assert sorted(won, key=str) == sorted([entry_id, None], key=str), won
