"""Domain classifier (TI.10): explainable, a hint only, always Inconclusive."""
from __future__ import annotations

from autopwn.core.findings import Status
from autopwn.intel import Category, Indicator, IntelStore, Kind, Matcher
from autopwn.intel.classifier import Model, default_model, evaluate, features, pick_threshold, train
from autopwn.intel.pipeline import ThreatIntelMatcher
from autopwn.models import RulesOfEngagement, Scan, ScopeSpec, Service
from autopwn.pipeline import StageContext, run_stage
from autopwn.pipeline.stages.normalize import NormalizeStage
from autopwn.pipeline.stages.validate import ValidateStage
from autopwn.pipeline.stages.vulnscan import VulnScanStage

BENIGN = ["google.com", "wikipedia.org", "github.com", "bbc.co.uk", "amazon.com", "cnn.com", "apple.com",
          "reddit.com", "nytimes.com", "mozilla.org", "python.org", "ubuntu.com", "spotify.com", "zoom.us"] * 20
EVIL = ["paypal-verify-login.xyz", "secure-account-update.top", "x7k2qz9vw3.sbs", "apple-id-unlock.online",
        "login-microsoft-office.site", "wallet-confirm-binance.icu", "verify.secure-paypal.netlify.app",
        "a8d7f6s5d4.top", "update-billing-netflix.click", "chase-alert-login.info"] * 28


def test_features_and_suffixes():
    f = features("paypal-account-verify.co.uk")
    assert f["depth"] == 0 and f["brand_elsewhere"] == 1.0 and f["phish_words"] > 0
    assert features("bbc.co.uk")["depth"] == 0 and features("a.b.example.com")["depth"] == 0.4
    assert features("xn--pypal-4ve.com")["punycode"] == 1.0


def test_train_explain_and_threshold(tmp_path):
    model, metrics = train(BENIGN, EVIL, epochs=10)
    assert metrics["f1"] > 0.9
    ex = model.explain("paypal-login-verify.xyz")
    assert ex["score"] > 0.8 and any(r["pushes"] == "malicious" for r in ex["reasons"])
    assert model.score("python.org") < 0.5
    assert 0.5 <= pick_threshold(model, BENIGN) <= 0.99
    model.save(tmp_path / "m.json")
    assert Model.load(tmp_path / "m.json").score("x7k2qz9vw3.sbs") == model.score("x7k2qz9vw3.sbs")
    assert evaluate(model, [("google.com", 0), ("paypal-verify-login.xyz", 1)])["accuracy"] == 1.0


def test_shipped_model_is_sane():
    m = default_model()
    assert m is not None and m.meta["threshold"] >= 0.5 and m.meta["holdout"]["f1"] > 0.75
    assert m.score("google.com") < m.meta["threshold"] <= m.score("paypal-account-verify-login.xyz")


class Page(ThreatIntelMatcher):
    def fetch_page(self, url, ctx):
        return ('<script src="https://paypal-account-verify-login.xyz/k.js"></script>'
                '<a href="https://www.python.org/">py</a><img src="https://listed.example/p.gif">')


def test_stage4e_hints_are_always_inconclusive(tmp_path):
    st = IntelStore(tmp_path / "i.sqlite")
    st.add([Indicator("listed.example", Kind.DOMAIN, Category.MALWARE, confidence=90)], source="f")
    ctx = StageContext(scan=Scan(["10.0.0.5"]), scope=ScopeSpec(["10.0.0.5"]), intel=Matcher(st),
                       roe=RulesOfEngagement(validation_needs_approval=False))
    m = Page(certs=False, dns=False, ptr=False, classifier=default_model())
    _, out = run_stage(VulnScanStage(adapters=(), matchers=[m]), [Service("10.0.0.5", 80, name="http")], ctx)
    by = {f.scanner: f for f in out.items}
    assert set(by) == {"threat-intel", "domain-classifier"}                # python.org scores low: no hint
    hint = by["domain-classifier"]
    assert "paypal-account-verify-login.xyz" in hint.title and hint.data["ml"]["reasons"]
    _, norm = run_stage(NormalizeStage(), out.items, ctx)
    _, val = run_stage(ValidateStage(), norm.items, ctx)
    ml = next(f for f in val.items if "domain-classifier" in f.sources)
    assert ml.status is Status.INCONCLUSIVE and "never a confirmation" in ml.validation["note"]


def test_service_subdomains_of_real_sites_stay_below_the_alert():
    m = default_model()
    for d in ("docs.google.com", "mail.yahoo.co.jp", "api.github.com", "www.python.org"):
        assert m.score(d) < m.meta["threshold"], d
