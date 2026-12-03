"""Per-domain methodology playbooks (Markdown), loaded into the prompt by phase."""
from __future__ import annotations

from functools import lru_cache
from pathlib import Path

_DIR = Path(__file__).parent

# domain → playbook file
_FILES = {
    "web": "web.md",
    "network": "network.md",
    "server": "server.md",
    "mobile": "mobile.md",
    "intel": "intel.md",
}


def available() -> list[str]:
    return sorted(_FILES)


@lru_cache(maxsize=8)
def load(domain: str) -> str:
    """Return the playbook text for a domain ('' if none)."""
    fname = _FILES.get((domain or "").lower())
    if not fname:
        return ""
    path = _DIR / fname
    try:
        return path.read_text(encoding="utf-8")
    except OSError:
        return ""
