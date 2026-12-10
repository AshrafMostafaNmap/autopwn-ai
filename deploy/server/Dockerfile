# AutoPwn team server image: one image, two roles (T9.2).
#
#   api     autopwnai server run       FastAPI + the web dashboard, HTTPS on :8443, and the
#                                      students' AI workspaces (their agent runs scanners here)
#   worker  autopwnai server worker    Celery: runs the dashboard's queued scans
#
# Contains every scanner AutoPwn drives (nmap with only the raw-socket capability,
# nuclei + templates, httpx, subfinder, katana, dnsx, naabu, ffuf, gau), a SecLists
# word list for ffuf, Playwright's Chromium for the browser tools, and the server
# extras (PostgreSQL, Celery, Redis, argon2, PDF reports). Runs as a non-root user.
# Every downloaded tool is pinned (build args below) so a rebuild is reproducible;
# `autopwn-server update-feeds` moves the nuclei templates on afterwards.
# Build from the repository root:
#
#   docker build -f deploy/server/Dockerfile -t autopwn-server .
#   docker build --build-arg NUCLEI_VERSION=v3.12.0 ...       # another pinned release
ARG PYTHON_IMAGE=python:3.12-slim-trixie
FROM ${PYTHON_IMAGE}

# Release tags of the Go scanners (GitHub releases, SHA-256 verified) and of the templates.
ARG NUCLEI_VERSION=v3.11.1 \
    NUCLEI_TEMPLATES_VERSION=v10.5.4 \
    HTTPX_VERSION=v1.13.0 \
    SUBFINDER_VERSION=v2.17.0 \
    KATANA_VERSION=v1.9.0 \
    DNSX_VERSION=v1.3.1 \
    NAABU_VERSION=v2.8.0 \
    FFUF_VERSION=v2.3.0 \
    GAU_VERSION=v2.2.4

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

# System scanners, DNS/TLS tools, setcap, and WeasyPrint's native libraries (PDF reports).
# Debian 13 (trixie): nmap 7.95 with its 2024 NSE scripts and service fingerprints.
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap dnsutils openssl curl git ca-certificates libcap2-bin libatomic1 \
      libpango-1.0-0 libpangocairo-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 libffi8 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

# Layers that rarely change come first, AutoPwn's own code last: a code change then
# rebuilds in a minute instead of downloading Chromium and every scanner again.
# 1. The third-party libraries, from pyproject.toml alone (a stub package stands in for
#    the code and is removed again; only its dependencies stay).
WORKDIR /src
COPY pyproject.toml README.md ./
COPY autopwn/__init__.py ./autopwn/__init__.py
RUN pip install ".[server,pdf]" && pip uninstall -y autopwn-ai && rm -rf /src

# Chromium for the browser tools (with its system libraries), readable by the runtime user.
RUN python -m playwright install --with-deps chromium && rm -rf /var/lib/apt/lists/* \
    && chmod -R a+rX "$PLAYWRIGHT_BROWSERS_PATH"

# SYN scans and OS detection without root: nmap gets only CAP_NET_RAW.
RUN setcap cap_net_raw+eip "$(readlink -f /usr/bin/nmap)"

# ffuf's word list on the server: SecLists Web-Content/common.txt (MIT, see wordlists/README).
COPY deploy/server/wordlists/ /usr/share/autopwn/wordlists/

RUN useradd -m -u 10001 -s /usr/sbin/nologin autopwn && mkdir -p /data && chown autopwn:autopwn /data

# The Go scanners from their official releases (SHA-256 verified by AutoPwn's installer)
# and the nuclei templates (a shallow git clone), all at the pinned versions. The
# templates land in the runtime user's home (~/nuclei-templates, its nuclei config in
# ~/.config/nuclei): compose mounts volumes there that are seeded from the image.
# The download runs from the installer's own few modules (/bootstrap), so this layer is
# rebuilt only when the installer or a pinned version changes, not on every code change.
COPY autopwn/__init__.py /bootstrap/autopwn/__init__.py
COPY autopwn/core/settings.py /bootstrap/autopwn/core/settings.py
COPY autopwn/setup/system.py /bootstrap/autopwn/setup/system.py
COPY autopwn/recon/installer.py /bootstrap/autopwn/recon/installer.py
RUN touch /bootstrap/autopwn/core/__init__.py /bootstrap/autopwn/setup/__init__.py \
          /bootstrap/autopwn/recon/__init__.py \
    && HOME=/home/autopwn AUTOPWN_HOME=/tmp/autopwn PYTHONPATH=/bootstrap \
    AUTOPWN_TOOL_VERSIONS="nuclei=$NUCLEI_VERSION httpx=$HTTPX_VERSION subfinder=$SUBFINDER_VERSION \
katana=$KATANA_VERSION dnsx=$DNSX_VERSION naabu=$NAABU_VERSION ffuf=$FFUF_VERSION gau=$GAU_VERSION \
nuclei-templates=$NUCLEI_TEMPLATES_VERSION" \
    python -c "from autopwn.recon import installer as i; \
[print(i.install(n, progress=print)) for n, s in i.SCANNERS.items() if s.downloadable]; \
i.update_nuclei_templates(print)" \
    && mv /tmp/autopwn/data/bin/* /usr/local/bin/ && rm -rf /tmp/autopwn \
    && mkdir -p /home/autopwn/nuclei-templates /home/autopwn/.config/nuclei \
    && chown -R autopwn:autopwn /home/autopwn

USER autopwn
# The build fails rather than ship a scanner with no templates (a second try if the
# clone above failed; it never moves a pinned set to the latest).
RUN AUTOPWN_TOOL_VERSIONS="nuclei-templates=$NUCLEI_TEMPLATES_VERSION" PYTHONPATH=/bootstrap python -c "import sys; \
from autopwn.recon.installer import update_nuclei_templates as update, template_count as count; \
ok = count() > 0 or update(print); print(count(), 'nuclei templates'); sys.exit(0 if ok else 1)" \
    && nuclei -duc -silent -tl -id git-config | grep -q git-config

# 3. AutoPwn itself, last (its dependencies are already installed above).
USER root
COPY pyproject.toml README.md /src/
COPY autopwn /src/autopwn
RUN pip install --no-deps /src && rm -rf /src /bootstrap
USER autopwn

# /data (a volume shared by api and worker) holds the server directory (signing key,
# TLS certificate, llm.json, evidence, workspaces) and AutoPwn's own data
# (AUTOPWN_HOME/data: offline CVE database, threat-intel database).
# AUTOPWN_TOOLS_FROM_PATH: the scanners above win over anything an older install
# left in the data volume, and users are told to ask the administrator for tools.
ENV AUTOPWN_SERVER_DIR=/data/server \
    AUTOPWN_HOME=/data/home \
    AUTOPWN_TOOLS_FROM_PATH=1 \
    AUTOPWN_WORDLIST=/usr/share/autopwn/wordlists/web-content-common.txt \
    AUTOPWN_NMAP_PRIVILEGED=1
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8443

ENTRYPOINT ["autopwnai"]
CMD ["server", "run"]
