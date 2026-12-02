"""Live events (T6.10): per-lab sequence numbers, resync, WebSocket, Redis."""
from __future__ import annotations

import asyncio
import os

import pytest

from autopwn.db import Database
from autopwn.server.events import EventBus
from tests.test_server_auth import CID
from tests.test_server_policy import _setup


def test_sequences_are_per_lab_and_gap_free(tmp_path):
    bus = EventBus(Database.open(tmp_path / "e.db"))
    for i in range(3):
        bus.publish("LAB-A", "x", n=i)
    bus.publish("LAB-B", "y")
    bus.publish(None, "z")
    assert [e["seq"] for e in bus.since("LAB-A")] == [1, 2, 3]
    assert [e["seq"] for e in bus.since("LAB-A", 2)] == [3]
    assert bus.last_seq("LAB-B") == 1 and bus.since(None)[0]["lab_id"] == "_server"


def test_subscribe_gives_backlog_then_live_without_duplicates(tmp_path):
    bus = EventBus(Database.open(tmp_path / "e.db"))
    for i in range(3):
        bus.publish("LAB-A", "old", n=i)

    async def run():
        got = []
        sub = bus.subscribe("LAB-A", since=1)
        got.append(await sub.__anext__())
        got.append(await sub.__anext__())
        await asyncio.to_thread(bus.publish, "LAB-A", "new")          # from another thread, like a worker
        got.append(await asyncio.wait_for(sub.__anext__(), 5))
        await sub.aclose()
        return [(e["seq"], e["kind"]) for e in got]

    assert asyncio.run(run()) == [(2, "old"), (3, "old"), (4, "new")]


def test_websocket_stream_and_resync(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    with srv.http.websocket_connect("/api/events") as ws:
        ws.send_json({"token": sup, "client": CID, "lab_id": lab["id"], "since": 0})
        hello = ws.receive_json()
        assert hello["type"] == "hello" and hello["last_seq"] >= 1
        backlog = [ws.receive_json() for _ in range(hello["last_seq"])]
        assert [e["seq"] for e in backlog] == list(range(1, hello["last_seq"] + 1))
        assert any(e["data"].get("action") == "auth.lab_open" for e in backlog)       # the supervisor sees it
        srv.call("POST", "/api/policy/check", tok, json={"technique": "port_scan", "targets": ["8.8.8.8"]})
        live = ws.receive_json()
        assert live["seq"] == hello["last_seq"] + 1 and live["data"]["action"] == "policy.denied"

    last = live["seq"]
    srv.call("POST", "/api/policy/check", tok, json={"technique": "port_scan", "targets": ["8.8.4.4"]})
    missed = srv.call("GET", f"/api/events?lab_id={lab['id']}&since={last}", sup).json()
    assert [e["seq"] for e in missed["events"]] == [last + 1]                      # resync after a disconnect


def test_websocket_access_rules(tmp_path):
    srv, sup, lab, tok = _setup(tmp_path)
    from starlette.websockets import WebSocketDisconnect
    with srv.http.websocket_connect("/api/events") as ws:
        ws.send_json({"token": "nope", "client": CID})
        with pytest.raises(WebSocketDisconnect) as e:
            ws.receive_json()
    assert e.value.code == 4401
    with srv.http.websocket_connect("/api/events") as ws:
        ws.send_json({"token": tok, "client": CID, "lab_id": "LAB-OTHER2"})
        with pytest.raises(WebSocketDisconnect) as e:
            ws.receive_json()
    assert e.value.code == 4403
    assert srv.call("GET", "/api/events?lab_id=LAB-OTHER2", tok).status_code == 403
    with srv.http.websocket_connect("/api/events") as ws:                          # own lab: fine
        ws.send_json({"token": tok, "client": CID})
        assert ws.receive_json()["lab_id"] == lab["id"]


@pytest.mark.skipif(not os.environ.get("AUTOPWN_TEST_REDIS"), reason="set AUTOPWN_TEST_REDIS to a Redis URL")
def test_through_redis(tmp_path):
    import redis
    url = os.environ["AUTOPWN_TEST_REDIS"]
    db = Database.open(tmp_path / "e.db")
    pub = EventBus(db, redis=redis.Redis.from_url(url), redis_url=url)       # e.g. a worker
    sub_bus = EventBus(db, redis_url=url)                                     # another server process
    pub.publish("LAB-R", "old")

    async def run():
        sub = sub_bus.subscribe("LAB-R", since=0)
        first = await sub.__anext__()
        await asyncio.to_thread(pub.publish, "LAB-R", "live")
        second = await asyncio.wait_for(sub.__anext__(), 5)
        await sub.aclose()
        return first["kind"], second["kind"], second["seq"]

    assert asyncio.run(run()) == ("old", "live", 2)
