"""Recon: the allowlisted runner, the target model, network and TLS probes,
the APK inventory and the recon tools."""
from __future__ import annotations

import io
import socket
import threading
import zipfile

import pytest

from autopwn.agent.tools import ToolRegistry
from autopwn.govern import Redactor, Vault
from autopwn.recon import mobile, network, server
from autopwn.recon.registry import register_recon_tools
from autopwn.recon.runner import ALLOWED_BINARIES, available, run, which
from autopwn.recon.target_model import Service, Surface, TargetModel

FAKE_GOOGLE_KEY = "AIza" + "SyA" + "1234567890" * 3 + "1Z"     # shaped like a key, not one

def test_runner_refuses_non_allowlisted_binary():
    res = run("rm", ["-rf", "/"])
    assert res.ok is False and "allowlist" in res.error
    assert "rm" not in ALLOWED_BINARIES

def test_runner_skips_absent_binary():
    # pick an allowlisted binary that isn't installed here
    absent = next(b for b in ALLOWED_BINARIES if which(b) is None)
    res = run(absent, ["--version"])
    assert res.skipped is True and res.ok is False

@pytest.mark.skipif(not available("openssl"), reason="openssl not installed")
def test_runner_runs_present_binary_and_redacts_argv():
    v = Vault.open()
    res = run("openssl", ["version"], vault=v)
    assert res.ok and "OpenSSL" in res.stdout
    assert res.argv_redacted == ["openssl", "version"]


def test_target_model_merges_surfaces():
    tm = TargetModel()
    tm.observe(Surface(host="h", domain="web", tech=["PHP"], server="nginx"))
    merged = tm.observe(Surface(host="h", domain="web", tech=["WordPress"],
                                services=[Service(port=443, name="https")]))
    assert set(merged.tech) == {"PHP", "WordPress"}
    assert merged.server == "nginx"
    assert merged.services[0].port == 443


def test_network_connect_scan_finds_open_port():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.bind(("127.0.0.1", 0))
    srv.listen(1)
    port = srv.getsockname()[1]
    def accept_once():
        srv.settimeout(2.0)
        try:
            c, _ = srv.accept(); c.close()
        except Exception:
            pass
    t = threading.Thread(target=accept_once, daemon=True); t.start()
    try:
        surface, raw = network.scan_host("127.0.0.1", ports=[port], vault=Vault.open(),
                                         prefer_nmap=False)
    finally:
        srv.close()
    assert surface.domain == "network"
    assert any(s.port == port for s in surface.services)


def test_tls_inspect_handles_unreachable():
    surface, tls = server.inspect("127.0.0.1", 1)       # nothing listening on :1
    assert "error" in tls
    assert surface.domain == "server"


def _make_apk() -> io.BytesIO:
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w") as zf:
        zf.writestr("AndroidManifest.xml",
                    b"\x03\x00android.permission.INTERNET android.permission.CAMERA "
                    b"com.example.vulnerableapp")
        zf.writestr("classes.dex",
                    b"dex\n035\x00 some strings https://api.example.com/v1/login "
                    + FAKE_GOOGLE_KEY.encode() + b" key here")
        zf.writestr("lib/arm64-v8a/libnative.so", b"\x7fELF binary blob")
        zf.writestr("assets/config.json", b'{"endpoint":"https://backend.example.com"}')
    buf.seek(0)
    return buf

def test_apk_inventory(tmp_path):
    apk = tmp_path / "app.apk"
    apk.write_bytes(_make_apk().read())
    v = Vault.open()
    surface, raw = mobile.apk_inventory(str(apk), vault=v)
    assert surface.domain == "mobile"
    assert raw["dex"] == 1
    assert any("api.example.com" in u for u in surface.endpoints)
    assert "android.permission.INTERNET" in raw["permissions"]
    # the Google API key was captured into the vault, not surfaced raw
    assert len(v) >= 1
    assert FAKE_GOOGLE_KEY not in str(raw)
    assert FAKE_GOOGLE_KEY not in surface.summary()


def test_register_recon_tools():
    reg = ToolRegistry()
    v = Vault.open()
    register_recon_tools(reg, ctx=None, vault=v, redactor=Redactor(v), target_model=TargetModel())
    for name in ("web_recon", "dns_lookup", "network_scan", "tls_inspect", "apk_inventory"):
        assert name in reg
    # missing required arg → clean structured failure
    from autopwn.llm.provider import ToolCall
    assert reg.dispatch(ToolCall("c", "web_recon", {})).ok is False
