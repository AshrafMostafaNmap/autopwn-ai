"""Lab list and lab login from the student client (T7.3)."""
from __future__ import annotations

import pytest
from textual.app import App
from textual.widgets import Input, OptionList

from autopwn.client import connect
from autopwn.client.api import ApiClient, ApiError
from autopwn.tui.team import TeamLoginScreen
from tests.server.test_auth import SCOPE, Server


def _class(tmp_path):
    srv = Server(tmp_path)
    sup = srv.supervisor()
    week3 = srv.call("POST", "/api/labs", sup, json={"name": "Week 3", "scope": SCOPE}).json()
    other = srv.call("POST", "/api/labs", sup, json={"name": "Other class", "scope": SCOPE}).json()
    otp = srv.call("POST", "/api/users", sup, json={"username": "ali"}).json()["one_time_pin"]
    srv.call("POST", f"/api/labs/{week3['id']}/members", sup, json={"username": "ali"})
    return srv, sup, week3, other, otp


def test_api_client_lab_list_login_pin_and_refresh(tmp_path):
    srv, sup, week3, other, otp = _class(tmp_path)
    api = ApiClient(http=srv.http)
    # every open lab is listed and membership is never revealed: the PIN check decides
    assert {lab["id"] for lab in api.labs("ali")} == {week3["id"], other["id"]}
    assert all("member" not in lab for lab in api.labs("ali") + api.labs("nobody") + api.labs())
    with pytest.raises(ApiError) as e:
        api.open_lab(other["id"], "ali", otp)
    assert e.value.status == 401 and "attempt(s) left" in str(e.value)
    api.open_lab(week3["id"], "ali", otp)
    assert api.must_change_pin and api.lab["name"] == "Week 3" and api.user["username"] == "ali"
    api.change_pin(otp, "520741")
    assert not api.must_change_pin and api.me()["lab_id"] == week3["id"]
    old_refresh = api.refresh_token
    api.access = "expired-or-garbage"
    assert api.me()["user"]["username"] == "ali"                                # refreshed once, retried
    assert api.refresh_token != old_refresh
    api.logout()
    assert not api.signed_in


def test_supervisor_in_the_student_client_is_sent_to_the_dashboard(tmp_path):
    srv, sup, week3, other, otp = _class(tmp_path)
    api = ApiClient(http=srv.http)
    with pytest.raises(ApiError) as e:
        api.open_lab(week3["id"], "doctor", "a long admin password")
    assert e.value.status == 403 and "web dashboard" in str(e.value)
    with pytest.raises(ApiError) as e:
        api.open_lab(week3["id"], "doctor", "wrong")
    assert e.value.status == 401                                                 # no hint without the password


class Harness(App):
    def __init__(self, screen):
        super().__init__()
        self.screen_obj, self.result = screen, "pending"

    def on_mount(self):
        self.push_screen(self.screen_obj, lambda r: setattr(self, "result", r))


async def _until(pilot, cond, timeout=5.0):
    import time
    end = time.monotonic() + timeout
    while time.monotonic() < end:
        if cond():
            return True
        await pilot.pause(0.05)
    return False


@pytest.mark.parametrize("pinned", [False, True])
async def test_login_screen_end_to_end(tmp_path, monkeypatch, pinned):
    srv, sup, week3, other, otp = _class(tmp_path)
    known = connect.KnownServers(tmp_path / "known.json")
    fake = connect.Probe("10.0.0.5:8443", "10.0.0.5", 8443, "PEM", "AA:BB", pinned=pinned)
    monkeypatch.setattr(connect, "probe", lambda address, k=None: fake)
    pinned_now = []
    monkeypatch.setattr(connect.KnownServers, "pin", lambda self, a, **kw: pinned_now.append(a))
    monkeypatch.setattr(connect, "pinned_context", lambda pem: None)
    screen = TeamLoginScreen(discover=lambda t: [connect.ServerChoice("Lab server", "10.0.0.5:8443")],
                             known=known, api_factory=lambda conn: ApiClient(http=srv.http))
    app = Harness(screen)
    async with app.run_test(size=(110, 40)) as pilot:
        if not pinned:                                    # one server found → probed → asked to confirm
            assert await _until(pilot, lambda: screen.step == "confirm")
            assert "AA:BB" in str(screen.query_one("#fp-text").render())
            await pilot.click("#fp-yes")
        assert await _until(pilot, lambda: screen.step == "lab")
        assert pinned_now == ([] if pinned else ["10.0.0.5:8443"])
        screen.query_one("#lab-user", Input).value = "ali"
        await pilot.press("enter")
        ol = screen.query_one("#lab-list", OptionList)
        assert await _until(pilot, lambda: ol.option_count == 2)
        disabled = {ol.get_option_at_index(i).id: ol.get_option_at_index(i).disabled for i in range(2)}
        assert disabled == {week3["id"]: False, other["id"]: False}
        ol.focus()
        ol.highlighted = next(i for i in range(2) if ol.get_option_at_index(i).id == week3["id"])
        await pilot.press("enter")
        assert await _until(pilot, lambda: screen.step == "pin")
        screen.query_one("#pin-in", Input).value = otp
        await pilot.press("enter")
        assert await _until(pilot, lambda: screen.step == "newpin")
        screen.query_one("#np-1", Input).value = "520741"
        screen.query_one("#np-2", Input).value = "520741"
        screen.query_one("#np-2", Input).focus()
        await pilot.press("enter")
        assert await _until(pilot, lambda: app.result != "pending")
    assert isinstance(app.result, ApiClient) and app.result.lab["id"] == week3["id"]
    assert not app.result.must_change_pin and screen._pin == ""


async def test_a_changed_certificate_stops_at_the_server_step(tmp_path, monkeypatch):
    def mismatch(address, k=None):
        raise connect.PinMismatch("10.0.0.5:8443", "AA", "BB")
    monkeypatch.setattr(connect, "probe", mismatch)
    screen = TeamLoginScreen(address="10.0.0.5", known=connect.KnownServers(tmp_path / "k.json"),
                             discover=lambda t: [], api_factory=lambda c: pytest.fail("must not connect"))
    app = Harness(screen)
    async with app.run_test(size=(110, 40)) as pilot:
        assert await _until(pilot, lambda: "changed" in str(screen.query_one("#team-msg").render()))
        assert screen.step == "server" and screen.api is None
