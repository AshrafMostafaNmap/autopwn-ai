# AutoPwn team server image: one image, two roles (T9.2).
#
#   api     autopwnai server run       FastAPI + the web dashboard, HTTPS on :8443
#   worker  autopwnai server worker    Celery: the only process that starts scanners
#
# Contains every scanner AutoPwn drives (nmap with only the raw-socket capability,
# nuclei + templates, httpx, subfinder, katana, dnsx, naabu, ffuf, gau), Playwright's
# Chromium for the browser tools, and the server extras (PostgreSQL, Celery, Redis,
# argon2, PDF reports). Runs as a non-root user. Build from the repository root:
#
#   docker build -f deploy/server/Dockerfile -t autopwn-server .
FROM python:3.12-slim-bookworm

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PIP_NO_CACHE_DIR=1 \
    PIP_DISABLE_PIP_VERSION_CHECK=1 \
    PLAYWRIGHT_BROWSERS_PATH=/opt/ms-playwright

# System scanners, DNS/TLS tools, setcap, and WeasyPrint's native libraries (PDF reports).
RUN apt-get update && apt-get install -y --no-install-recommends \
      nmap dnsutils openssl curl git ca-certificates libcap2-bin libatomic1 \
      libpango-1.0-0 libpangocairo-1.0-0 libcairo2 libgdk-pixbuf-2.0-0 libffi8 fonts-dejavu-core \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /src
COPY pyproject.toml README.md ./
COPY autopwn ./autopwn
RUN pip install ".[server,pdf]" && rm -rf /src

# Chromium for the browser tools (with its system libraries), readable by the runtime user.
RUN python -m playwright install --with-deps chromium && rm -rf /var/lib/apt/lists/* \
    && chmod -R a+rX "$PLAYWRIGHT_BROWSERS_PATH"

# The Go scanners from their official releases (SHA-256 verified by AutoPwn's installer).
RUN AUTOPWN_HOME=/tmp/autopwn autopwnai tools install --no-system \
    && mv /tmp/autopwn/data/bin/* /usr/local/bin/ && rm -rf /tmp/autopwn

# SYN scans and OS detection without root: nmap gets only CAP_NET_RAW.
RUN setcap cap_net_raw+eip "$(readlink -f /usr/bin/nmap)"

RUN useradd -m -u 10001 -s /usr/sbin/nologin autopwn \
    && mkdir -p /data && chown autopwn:autopwn /data
USER autopwn
# nuclei templates through AutoPwn's updater (nuclei's own, else a shallow git clone);
# the build fails rather than ship a scanner with no templates.
RUN python -c "import sys; from autopwn.recon.installer import update_nuclei_templates, template_count; \
ok = update_nuclei_templates(print); print(template_count(), 'nuclei templates'); sys.exit(0 if ok else 1)"

# /data (a volume shared by api and worker) holds the server directory (signing key,
# TLS certificate, llm.json, evidence) and AutoPwn's own data (offline CVE database).
ENV AUTOPWN_SERVER_DIR=/data/server \
    AUTOPWN_HOME=/data/home \
    AUTOPWN_RUN_ROOT=/data/runs \
    AUTOPWN_NMAP_PRIVILEGED=1
WORKDIR /data
VOLUME ["/data"]
EXPOSE 8443

ENTRYPOINT ["autopwnai"]
CMD ["server", "run"]
