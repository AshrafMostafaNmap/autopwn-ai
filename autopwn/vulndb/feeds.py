"""Downloading (or importing offline) the vulnerability data.

Sources: NVD's JSON 2.0 yearly feeds plus the "modified" feed, CISA's Known
Exploited Vulnerabilities catalogue, and FIRST's EPSS scores. Downloads are
plain HTTPS GETs of public files (nothing about the lab is sent); a server
without internet access imports the same files from a folder instead.
"""
from __future__ import annotations

import time
from collections.abc import Callable
from datetime import date
from pathlib import Path

from .store import VulnDB

NVD_YEAR = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-{year}.json.gz"
NVD_MODIFIED = "https://nvd.nist.gov/feeds/json/cve/2.0/nvdcve-2.0-modified.json.gz"
KEV = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS = "https://epss.empiricalsecurity.com/epss_scores-current.csv.gz"
FIRST_YEAR = 2002


def nvd_sources(years: list[int] | None = None) -> list[tuple[str, str]]:
    years = years or list(range(FIRST_YEAR, date.today().year + 1))
    return [(f"nvd-{y}", NVD_YEAR.format(year=y)) for y in years] + [("nvd-modified", NVD_MODIFIED)]


def fetch(url: str, *, timeout: float = 300.0, retries: int = 3) -> bytes:
    import httpx
    last: Exception | None = None
    for attempt in range(retries):
        try:
            with httpx.Client(follow_redirects=True, timeout=timeout,
                              headers={"User-Agent": "autopwn-vulndb"}) as c:
                r = c.get(url)
                r.raise_for_status()
                return r.content
        except Exception as e:                       # network hiccups: back off and retry
            last = e
            time.sleep(2 ** attempt)
    raise RuntimeError(f"could not download {url}: {last}")


def update(db: VulnDB, *, nvd_years: list[int] | None = None, nvd: bool = True, kev: bool = True,
           epss: bool = True, source_dir: str | Path | None = None,
           progress: Callable[[str], None] = lambda _: None, fetcher: Callable[[str], bytes] = fetch) -> dict:
    """Refresh the chosen feeds. With `source_dir`, read the files from there
    (same names as the URLs' last path segment) instead of downloading."""
    def get(url: str) -> bytes:
        if source_dir is not None:
            return (Path(source_dir) / url.rsplit("/", 1)[-1]).read_bytes()
        return fetcher(url)

    done: dict[str, int | str] = {}
    jobs: list[tuple[str, str, Callable[[bytes], int]]] = []
    if nvd:
        jobs += [(name, url, lambda raw, n=name: db.import_nvd(raw, origin=n)) for name, url in nvd_sources(nvd_years)]
    if kev:
        jobs.append(("kev", KEV, db.import_kev))
    if epss:
        jobs.append(("epss", EPSS, db.import_epss))
    for name, url, load in jobs:
        progress(name)
        try:
            done[name] = load(get(url))
        except FileNotFoundError:
            done[name] = "missing"
        except Exception as e:
            done[name] = f"failed: {e}"[:300]
    return done
