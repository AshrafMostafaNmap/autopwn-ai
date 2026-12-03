"""The engine on the v2 models (T2.6): findings carry their sources, CVEs and
port, and every finding is also kept in the v2 database."""
from __future__ import annotations

from autopwn.core.config import Config, apply_env_overrides
from autopwn.core.findings import Status
from autopwn.core.settings import data_dir
from autopwn.detect.model import Candidate, VerifyResult
from autopwn.detect.pipeline import FindingsPipeline
from autopwn.llm.provider import ToolCall


def test_sessions_open_the_v2_database_in_the_data_folder(make_session):
    s = make_session()
    assert s.repo is not None and s.database.revision() >= "0002"
    assert (data_dir() / "autopwn.db").is_file()


def test_findings_reach_the_v2_database_with_their_sources(make_session):
    s = make_session(targets=["app.lab"])
    s.pipeline.add(Candidate("sqli", host="app.lab", url="http://app.lab/?id=1", param="id", method="manual",
                             source="detect_web"))
    (f,) = s.repo.findings()
    assert f.sources == ["detect_web"] and f.status is Status.DETECTED
    s.registry.dispatch(ToolCall("1", "verify_findings", {}), s.ctx)
    assert s.repo.findings(status=Status.INCONCLUSIVE)[0].id == f.id      # the update is stored too


def test_the_same_issue_from_two_detectors_keeps_both_sources():
    p = FindingsPipeline()
    a = Candidate("template_finding", host="10.0.0.5", url="http://10.0.0.5/", key="mysql-cve", source="nuclei",
                  cve=["CVE-2020-1"], vdata={"port": 3306})
    b = Candidate("template_finding", host="10.0.0.5", url="http://10.0.0.5/", key="mysql-cve",
                  source="cve-matcher", cve=["CVE-2020-1", "CVE-2021-2"])
    p.add(a)
    (f,) = [p.add(b)]
    assert f.sources == ["nuclei", "cve-matcher"] and f.cve == ["CVE-2020-1", "CVE-2021-2"] and f.port == 3306


def test_detector_tools_name_themselves(make_session, monkeypatch):
    import autopwn.detect.web as dweb
    s = make_session(targets=["app.lab"])
    s.set_scope(authorized=True)
    monkeypatch.setattr(dweb, "detect_all", lambda url, **kw: [Candidate("cookie_flags",
                                                                         host="app.lab", url=url)])
    s.registry.dispatch(ToolCall("1", "detect_web", {"url": "http://app.lab/"}), s.ctx)
    assert s.findings()[0].sources == ["detect_web"]


def test_an_unreachable_database_does_not_stop_the_session(make_session, monkeypatch):
    import autopwn.session.engine as eng
    monkeypatch.setattr(eng, "database_target", lambda cfg: "postgresql+nosuchdriver://x@127.0.0.1:1/db")
    s = make_session(targets=["app.lab"])
    assert s.repo is None and s.database is None
    s.pipeline.add(Candidate("sqli", host="app.lab", url="http://app.lab/?id=1", param="id"))
    assert len(s.findings()) == 1
    events = (s.ctx.run_dir / "events.jsonl").read_text()
    assert "db.unavailable" in events


def test_database_url_from_the_environment(monkeypatch):
    monkeypatch.setenv("AUTOPWN_DATABASE_URL", "postgresql+psycopg://autopwn@db/autopwn")
    cfg = Config()
    apply_env_overrides(cfg)
    assert cfg.database.url == "postgresql+psycopg://autopwn@db/autopwn"


def test_verification_updates_flow_to_both_stores(make_session):
    s = make_session(targets=["app.lab"])

    class Yes:
        def verify(self, c):
            return VerifyResult(True, "direct", note="proved")
    s.pipeline.add(Candidate("sqli", host="app.lab", url="http://app.lab/?id=1", param="id", source="detect_web"))
    s.pipeline.verify_all(Yes())
    assert s.repo.findings(status=Status.CONFIRMED)[0].validation["note"] == "proved"
    assert s.ctx.store.reportable_findings(s.ctx.run_id)
