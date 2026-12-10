"""Explainable classifier for domains no feed knows yet (TI.10, optional).

Logistic regression on hand-made domain features (length, entropy, digits,
hyphens, depth, TLD, phishing words, brand names outside their own domain,
punycode…). Every score is explained: each feature's weight × value is its
share of the decision. Pure Python, no ML libraries.

Trained on Tranco top sites (benign) vs. OpenPhish / URLhaus hosts
(malicious): `autopwnai intel train`. A score is only a hint: findings from
it are always Inconclusive until something else confirms them.
"""
from __future__ import annotations

import json
import math
import random
import re
from collections import Counter
from dataclasses import dataclass
from pathlib import Path

from .indicators import Kind, normalize

WORDS = ("login", "signin", "verify", "secure", "account", "update", "support", "wallet", "bank", "confirm",
         "billing", "recover", "unlock", "auth", "webmail", "password", "invoice", "payment", "alert", "service")
BRANDS = ("paypal", "apple", "microsoft", "office", "outlook", "google", "amazon", "netflix", "facebook",
          "instagram", "whatsapp", "coinbase", "binance", "metamask", "dhl", "fedex", "usps", "chase", "wellsfargo",
          "linkedin", "dropbox", "docusign", "adobe", "telegram", "steam", "roblox")
RISKY_TLDS = ("xyz", "top", "sbs", "cfd", "icu", "shop", "online", "site", "live", "click", "buzz", "rest", "lol",
              "monster", "quest", "cyou", "bond", "info", "su", "tk", "ml", "ga", "cf", "gq", "zip", "mov")
HOSTING = ("pages.dev", "netlify.app", "vercel.app", "github.io", "web.app", "firebaseapp.com", "framer.website",
           "framer.wiki", "weebly.com", "wixsite.com", "000webhostapp.com", "blogspot.com", "glitch.me",
           "workers.dev", "r2.dev", "ngrok.io", "ngrok-free.app", "duckdns.org", "square.site", "godaddysites.com")
FEATURES = ("length", "entropy", "digit_ratio", "hyphens", "depth", "longest_label", "vowel_ratio",
            "consonant_run", "risky_tld", "phish_words", "brand_elsewhere", "punycode", "free_hosting",
            "digits_in_sld", "is_ip")


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    n = len(s)
    return -sum(c / n * math.log2(c / n) for c in Counter(s).values())


_SECOND = ("co", "com", "ac", "org", "net", "gov", "edu", "or", "ne", "go", "gob", "mil", "nic")


def features(domain: str) -> dict[str, float]:
    d = domain.lower().rstrip(".")
    if d.startswith("www.") and d.count(".") >= 2:              # www. says nothing about the site
        d = d[4:]
    labels = d.split(".")
    if len(labels) >= 3 and len(labels[-1]) == 2 and labels[-2] in _SECOND:     # co.uk, com.eg…: one suffix
        labels = [*labels[:-2], f"{labels[-2]}.{labels[-1]}"]
    sld = labels[-2] if len(labels) >= 2 else labels[0]
    letters = [c for c in d if c.isalpha()]
    run = max((len(m) for m in re.findall(r"[bcdfghjklmnpqrstvwxz]+", d)), default=0)
    brand_elsewhere = any(b in d and sld != b and not d.endswith(f".{b}.com") for b in BRANDS)
    return {
        "length": min(len(d), 80) / 80,
        "entropy": _entropy(d.replace(".", "")) / 5,
        "digit_ratio": sum(c.isdigit() for c in d) / max(len(d), 1),
        "hyphens": min(d.count("-"), 5) / 5,
        "depth": min(len(labels) - 2, 5) / 5,
        "longest_label": min(max(len(x) for x in labels), 40) / 40,
        "vowel_ratio": sum(c in "aeiou" for c in letters) / max(len(letters), 1),
        "consonant_run": min(run, 10) / 10,
        "risky_tld": float(labels[-1].rsplit(".", 1)[-1] in RISKY_TLDS),
        "phish_words": min(sum(w in d for w in WORDS), 3) / 3,
        "brand_elsewhere": float(brand_elsewhere),
        "punycode": float("xn--" in d),
        "free_hosting": float(any(d.endswith("." + h) for h in HOSTING)),
        "digits_in_sld": float(any(c.isdigit() for c in sld)),
        "is_ip": float(bool(re.fullmatch(r"[\d.]+", d))),
    }


@dataclass
class Model:
    weights: dict[str, float]
    bias: float
    meta: dict

    def score(self, domain: str) -> float:
        f = features(domain)
        z = self.bias + sum(self.weights.get(k, 0.0) * v for k, v in f.items())
        return 1 / (1 + math.exp(-max(min(z, 30), -30)))

    def explain(self, domain: str, top: int = 4) -> dict:
        f = features(domain)
        parts = sorted(((k, self.weights.get(k, 0.0) * v) for k, v in f.items() if v), key=lambda t: -abs(t[1]))
        return {"domain": domain, "score": round(self.score(domain), 3),
                "reasons": [{"feature": k, "pushes": "malicious" if c > 0 else "benign", "weight": round(c, 2)}
                            for k, c in parts[:top]]}

    def save(self, path: str | Path) -> None:
        Path(path).write_text(json.dumps({"weights": self.weights, "bias": self.bias, "meta": self.meta}, indent=1))

    @classmethod
    def load(cls, path: str | Path) -> Model:
        d = json.loads(Path(path).read_text())
        return cls(d["weights"], d["bias"], d.get("meta", {}))


def host_of(value: str) -> str:
    norm = normalize(value)
    if norm is None:
        return ""
    kind, v = norm
    if kind is Kind.URL:
        from urllib.parse import urlsplit
        return urlsplit(v).hostname or ""
    return v if kind is Kind.DOMAIN else ""


SERVICE_LABELS = ("mail", "docs", "api", "cdn", "static", "m", "app", "blog", "shop", "news", "images", "help",
                  "dev", "en", "store", "drive", "maps", "web", "media", "assets")


def augment(benign: list[str], share: float = 0.3, seed: int = 3) -> list[str]:
    """Top-site lists hold registered domains only, so a model trained on them
    learns "has a subdomain = bad". Add benign service subdomains
    (mail.example.com, docs.example.com…) to unlearn that."""
    rnd = random.Random(seed)
    return [f"{rnd.choice(SERVICE_LABELS)}.{d}" for d in rnd.sample(benign, int(len(benign) * share))]


def train(benign: list[str], malicious: list[str], *, epochs: int = 30, lr: float = 0.5, l2: float = 1e-4,
          seed: int = 7, holdout: float = 0.2) -> tuple[Model, dict]:
    """Logistic regression by SGD, balanced classes; returns (model, held-out metrics)."""
    rnd = random.Random(seed)
    benign = list(benign) + augment(benign)
    data = [(d, 0) for d in dict.fromkeys(benign)] + [(d, 1) for d in dict.fromkeys(malicious)]
    rnd.shuffle(data)
    cut = int(len(data) * (1 - holdout))
    train_set, test_set = data[:cut], data[cut:]
    pos = sum(y for _, y in train_set) or 1
    neg = (len(train_set) - pos) or 1
    cw = {1: len(train_set) / (2 * pos), 0: len(train_set) / (2 * neg)}
    xs = [(features(d), y) for d, y in train_set]
    w, b = dict.fromkeys(FEATURES, 0.0), 0.0
    for epoch in range(epochs):
        rnd.shuffle(xs)
        step = lr / (1 + epoch * 0.2)
        for f, y in xs:
            z = b + sum(w[k] * v for k, v in f.items())
            p = 1 / (1 + math.exp(-max(min(z, 30), -30)))
            g = (p - y) * cw[y]
            for k, v in f.items():
                if v:
                    w[k] -= step * (g * v + l2 * w[k])
            b -= step * g
    model = Model({k: round(v, 4) for k, v in w.items()}, round(b, 4), {})
    metrics = evaluate(model, test_set)
    model.meta = {"benign": len(benign), "malicious": len(malicious), "holdout": metrics}
    return model, metrics


def pick_threshold(model: Model, benign: list[str], max_fpr: float = 0.01) -> float:
    """The lowest score threshold whose false-positive rate on unseen benign
    domains stays at or under `max_fpr`."""
    scores = sorted((model.score(d) for d in benign), reverse=True)
    if not scores:
        return 0.9
    k = int(len(scores) * max_fpr)
    return round(min(0.99, max(0.5, scores[k] + 1e-3)), 3)


def evaluate(model: Model, labelled: list[tuple[str, int]], threshold: float = 0.5) -> dict:
    tp = fp = tn = fn = 0
    for d, y in labelled:
        p = model.score(d) >= threshold
        tp += p and y == 1
        fp += p and y == 0
        tn += (not p) and y == 0
        fn += (not p) and y == 1
    n = max(tp + fp + tn + fn, 1)
    precision = tp / max(tp + fp, 1)
    recall = tp / max(tp + fn, 1)
    return {"n": n, "accuracy": round((tp + tn) / n, 3), "precision": round(precision, 3), "recall": round(recall, 3),
            "f1": round(2 * precision * recall / max(precision + recall, 1e-9), 3)}


def default_model() -> Model | None:
    """The model trained with `autopwnai intel train` (data/intel-model.json),
    else the one shipped with AutoPwn."""
    from ..core.settings import data_dir
    for p in (data_dir() / "intel-model.json", Path(__file__).with_name("domain_model.json")):
        if p.is_file():
            return Model.load(p)
    return None
