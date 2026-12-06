#!/bin/sh
# AutoPwn team server installer (T9.3). Normally started by the main installer:
#
#   curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh -s -- --server
#
# which puts the source in /opt/autopwn/src and runs this script from there. It can also
# be run from any checkout: `sudo sh deploy/server/install.sh`.
#
# Options:
#   --yes                 install Docker without asking (when it is missing)
#   --with-lab            also run the isolated cyber range (deploy/lab)
#   --no-lab              stop running the cyber range
#   --build               build the image from this source instead of pulling it
#   --no-auto-update      no weekly feed updates (servers without internet access)
#   --admin-user <name>   the first admin (the password is asked for, or read
#                         from AUTOPWN_SERVER_ADMIN_PASSWORD)
#   --name <text>         the name students see when the client finds the server
#   --port <n>            HTTPS port of the API and dashboard (default 8443)
#   --dir <path>          where settings live (default /opt/autopwn)
#
# Re-running it updates the server and keeps its settings, accounts and data.
set -eu

INSTALL_DIR=/opt/autopwn
YES=0; LAB=""; BUILD=0; ADMIN_USER=""; NAME=""; PORT=""
GREENBONE_URL="https://greenbone.github.io/docs/latest/_static/docker-compose.yml"

if [ -t 1 ]; then
    G="$(printf '\033[32m')"; R="$(printf '\033[31m')"; Y="$(printf '\033[33m')"
    D="$(printf '\033[2m')"; B="$(printf '\033[1m')"; N="$(printf '\033[0m')"
else
    G=""; R=""; Y=""; D=""; B=""; N=""
fi
say()  { printf '%s\n' "$*"; }
step() { printf '%s›%s %s\n' "$G" "$N" "$*"; }
warn() { printf '%s! %s%s\n' "$Y" "$*" "$N"; }
fail() { printf '%s✗ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --yes|-y) YES=1; shift ;;
        --with-lab) LAB=1; shift ;;
        --no-lab) LAB=0; shift ;;
        --build) BUILD=1; shift ;;
        --no-auto-update) AUTO_UPDATE=0; shift ;;
        --admin-user) [ $# -ge 2 ] || fail "--admin-user needs a value"; ADMIN_USER="$2"; shift 2 ;;
        --name) [ $# -ge 2 ] || fail "--name needs a value"; NAME="$2"; shift 2 ;;
        --port) [ $# -ge 2 ] || fail "--port needs a value"; PORT="$2"; shift 2 ;;
        --dir) [ $# -ge 2 ] || fail "--dir needs a value"; INSTALL_DIR="$2"; shift 2 ;;
        -h|--help) sed -n '2,24p' "$0" | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) fail "unknown option: $1 (see --help)" ;;
    esac
done

SRC="$(cd "$(dirname "$0")/../.." && pwd)"
[ -f "$SRC/deploy/server/compose.yaml" ] || fail "run this from an AutoPwn source tree (deploy/server/compose.yaml not found)"
ENV_FILE="$INSTALL_DIR/server.env"

say ""
say "${B}AutoPwn AI — team server${N}"
say ""

# ── 1. the machine ───────────────────────────────────────────────────────────
[ "$(uname -s)" = Linux ] || fail "the team server runs on Linux (Ubuntu, Debian, Fedora, …)"
if [ "$(id -u)" != 0 ]; then
    command -v sudo >/dev/null 2>&1 || fail "run as root (sudo is not installed)"
    step "root is needed for Docker and $INSTALL_DIR — re-running with sudo"
    set -- --dir "$INSTALL_DIR"
    [ "$YES" = 1 ] && set -- "$@" --yes
    [ "$LAB" = 1 ] && set -- "$@" --with-lab
    [ "$LAB" = 0 ] && set -- "$@" --no-lab
    [ "$BUILD" = 1 ] && set -- "$@" --build
    [ "${AUTO_UPDATE:-1}" = 0 ] && set -- "$@" --no-auto-update
    [ -n "$ADMIN_USER" ] && set -- "$@" --admin-user "$ADMIN_USER"
    [ -n "$NAME" ] && set -- "$@" --name "$NAME"
    [ -n "$PORT" ] && set -- "$@" --port "$PORT"
    exec sudo env AUTOPWN_SERVER_ADMIN_PASSWORD="${AUTOPWN_SERVER_ADMIN_PASSWORD:-}" AUTOPWN_REF="${AUTOPWN_REF:-}" sh "$0" "$@"
fi

cpus=$(nproc 2>/dev/null || echo 0)
mem_gb=$(awk '/MemTotal/ {printf "%d", $2/1048576 + 0.5}' /proc/meminfo)
mkdir -p "$INSTALL_DIR"
disk_gb=$(df -Pk /var/lib 2>/dev/null | awk 'NR==2 {printf "%d", $4/1048576}')
step "system: $(. /etc/os-release 2>/dev/null; echo "${PRETTY_NAME:-Linux}") · ${cpus} CPU · ${mem_gb} GB RAM · ${disk_gb} GB free"
[ "$cpus" -ge 4 ] || warn "4+ CPUs recommended (OpenVAS scans are CPU-heavy)"
[ "$mem_gb" -ge 7 ] || warn "8 GB RAM recommended; OpenVAS alone needs about 4 GB"
[ "$disk_gb" -ge 60 ] || warn "60+ GB free disk recommended; the OpenVAS feeds take about 30 GB"

# ── 2. Docker ────────────────────────────────────────────────────────────────
if ! command -v docker >/dev/null 2>&1; then
    if [ "$YES" != 1 ]; then
        [ -r /dev/tty ] || fail "Docker is not installed (re-run with --yes to install it)"
        printf "Docker is not installed. Install it now from get.docker.com? [Y/n] "
        read -r answer </dev/tty || answer=n
        case "$answer" in [nN]*) fail "Docker is required: https://docs.docker.com/engine/install/" ;; esac
    fi
    step "installing Docker (get.docker.com)"
    curl -fsSL https://get.docker.com | sh || fail "Docker installation failed"
fi
systemctl enable --now docker >/dev/null 2>&1 || true
docker info >/dev/null 2>&1 || fail "Docker is installed but not running (systemctl start docker)"
docker compose version >/dev/null 2>&1 || fail "the Docker Compose plugin is missing (package docker-compose-plugin)"
cv=$(docker compose version --short 2>/dev/null | sed 's/^v//')
case "$cv" in 1.*|2.[0-9].*|2.1[0-9].*|2.2[0-3].*) fail "Docker Compose $cv is too old: 2.24 or newer is needed" ;; esac
step "docker $(docker version --format '{{.Server.Version}}' 2>/dev/null) · compose $cv"

# ── 3. settings (kept across updates) ────────────────────────────────────────
rand() { tr -dc 'A-Za-z0-9' </dev/urandom | head -c "${1:-32}"; }
setting() { [ -f "$ENV_FILE" ] && sed -n "s/^$1=//p" "$ENV_FILE" | tail -1; }
set_setting() {
    if grep -q "^$1=" "$ENV_FILE" 2>/dev/null; then
        tmp=$(mktemp); awk -v k="$1" -v v="$2" 'BEGIN{FS=OFS="="} $1==k {print k "=" v; next} {print}' "$ENV_FILE" >"$tmp"
        cat "$tmp" >"$ENV_FILE"; rm -f "$tmp"
    else
        printf '%s=%s\n' "$1" "$2" >>"$ENV_FILE"
    fi
}
if [ ! -f "$ENV_FILE" ]; then
    step "new server: writing $ENV_FILE (random passwords, mode 600)"
    umask 077
    cat >"$ENV_FILE" <<EOF
# AutoPwn team server settings — see deploy/server/env.example. Apply with: autopwn-server up
AUTOPWN_SRC=$SRC
AUTOPWN_IMAGE=ghcr.io/ashrafmostafanmap/autopwn-server:latest
AUTOPWN_SERVER_NAME=AutoPwn server ($(hostname))
AUTOPWN_PORT=8443
AUTOPWN_ANNOUNCE=1
AUTOPWN_PG_PORT=5433
AUTOPWN_PG_PASSWORD=$(rand 32)
AUTOPWN_REDIS_PORT=6380
AUTOPWN_REDIS_PASSWORD=$(rand 32)
GVM_ADMIN_PASSWORD=$(rand 24)
AUTOPWN_LAB=0
EOF
    umask 022
else
    step "existing server: keeping $ENV_FILE"
fi
chmod 600 "$ENV_FILE"
set_setting AUTOPWN_SRC "$SRC"
if [ -n "${AUTOPWN_REF:-}" ]; then
    set_setting AUTOPWN_REF "$AUTOPWN_REF"
    # a release (vX.Y.Z) runs its own image; a branch runs :latest
    case "$AUTOPWN_REF" in v[0-9]*) tag="$AUTOPWN_REF" ;; *) tag=latest ;; esac
    case "$(setting AUTOPWN_IMAGE)" in
        ghcr.io/ashrafmostafanmap/autopwn-server:*) set_setting AUTOPWN_IMAGE "ghcr.io/ashrafmostafanmap/autopwn-server:$tag" ;;
    esac
fi
[ -n "$LAB" ] && set_setting AUTOPWN_LAB "$LAB"
[ -n "$NAME" ] && set_setting AUTOPWN_SERVER_NAME "$NAME"
[ -n "$PORT" ] && set_setting AUTOPWN_PORT "$PORT"
PORT=$(setting AUTOPWN_PORT); LAB=$(setting AUTOPWN_LAB)

# ── 4. the management command ────────────────────────────────────────────────
sed "s#^AUTOPWN_ENV=.*#AUTOPWN_ENV=\"\${AUTOPWN_ENV:-$ENV_FILE}\"#" "$SRC/deploy/server/autopwn-server" >/usr/local/bin/autopwn-server
chmod 755 /usr/local/bin/autopwn-server
step "installed the management command: ${B}autopwn-server${N}"
ap() { /usr/local/bin/autopwn-server "$@"; }

# ── 5. Greenbone's compose file ──────────────────────────────────────────────
gb="$SRC/deploy/openvas/greenbone.yml"
if [ ! -s "$gb" ]; then
    step "downloading Greenbone Community Edition's compose file"
    curl -fsSL "$GREENBONE_URL" -o "$gb" || fail "could not download $GREENBONE_URL"
fi

# ── 6. images ────────────────────────────────────────────────────────────────
image=$(setting AUTOPWN_IMAGE)
if [ "$BUILD" = 1 ]; then
    step "building the AutoPwn image from $SRC  ${D}(first build: ~10 minutes)${N}"
    ap build || fail "the image build failed (output above)"
elif docker pull -q "$image" >/dev/null 2>&1; then
    step "pulled $image"
else
    step "$image is not published yet — building it from source  ${D}(first build: ~10 minutes)${N}"
    ap build || fail "the image build failed (output above)"
fi
step "pulling PostgreSQL, Redis and Greenbone  ${D}(first install: ~6 GB)${N}"
ap compose pull --quiet --ignore-buildable --ignore-pull-failures || warn "some images could not be pulled; compose will retry"

# ── 7. start ─────────────────────────────────────────────────────────────────
step "starting the server$( [ "$LAB" = 1 ] && echo " and the cyber range" )"
ap compose --progress quiet up -d --remove-orphans || fail "docker compose up failed (see above)"
step "waiting for the API"
i=0
until curl -fsk "https://127.0.0.1:$PORT/api/health" >/dev/null 2>&1; do
    i=$((i + 1)); [ $i -le 90 ] || { ap compose logs --tail 40 api; fail "the API did not come up (logs above)"; }
    sleep 2
done
step "API healthy on :$PORT"

# ── 8. the first admin ───────────────────────────────────────────────────────
if ap compose exec -T api autopwnai server users </dev/null 2>/dev/null | grep -qE ' (admin|supervisor) '; then
    step "admin account already exists"
elif [ -n "${AUTOPWN_SERVER_ADMIN_PASSWORD:-}" ] && [ -n "$ADMIN_USER" ]; then
    ap compose exec -T -e AUTOPWN_SERVER_ADMIN_PASSWORD api autopwnai server init --username "$ADMIN_USER" </dev/null \
        || fail "could not create the admin"
elif [ -r /dev/tty ]; then
    say ""
    say "${B}Create the admin account${N} ${D}(signs in to the web dashboard; password: 12+ characters)${N}"
    ap compose exec api autopwnai server init ${ADMIN_USER:+--username "$ADMIN_USER"} </dev/tty >/dev/tty 2>&1 \
        || fail "could not create the admin — run: autopwn-server init"
else
    warn "no terminal to ask for the admin: run ${B}autopwn-server init${N} afterwards"
fi

# ── 9. Greenbone's admin password (the worker signs in with it) ──────────────
step "setting Greenbone's admin password  ${D}(waits for gvmd)${N}"
gvm_pw=$(setting GVM_ADMIN_PASSWORD); i=0
until ap compose exec -T -u gvmd gvmd gvmd --user=admin --new-password="$gvm_pw" </dev/null >/dev/null 2>&1; do
    i=$((i + 1))
    [ $i -le 90 ] || { warn "gvmd is not ready yet: run ${B}autopwn-server gvm-password${N} later"; break; }
    sleep 10
done
[ $i -le 90 ] && step "Greenbone admin password set"

# ── 10. weekly feed updates (T9.5) ───────────────────────────────────────────
if [ "${AUTO_UPDATE:-1}" = 1 ] && command -v systemctl >/dev/null 2>&1; then
    printf '%s\n' "[Unit]" \
        "Description=AutoPwn team server: update scanner templates, CVE data and OpenVAS feeds" \
        "After=docker.service" "Requires=docker.service" "" \
        "[Service]" "Type=oneshot" "ExecStart=/usr/local/bin/autopwn-server update-feeds" \
        >/etc/systemd/system/autopwn-feeds.service
    printf '%s\n' "[Unit]" "Description=Weekly AutoPwn feed update" "" \
        "[Timer]" "OnCalendar=weekly" "RandomizedDelaySec=6h" "Persistent=true" "" \
        "[Install]" "WantedBy=timers.target" \
        >/etc/systemd/system/autopwn-feeds.timer
    systemctl daemon-reload
    systemctl enable --now autopwn-feeds.timer >/dev/null 2>&1 && step "weekly feed updates on (systemd timer autopwn-feeds)"
    # the offline CVE data is not in the image: the first update runs now, in the background
    if [ ! -f "$INSTALL_DIR/.feeds-initialized" ]; then
        systemctl start --no-block autopwn-feeds.service && touch "$INSTALL_DIR/.feeds-initialized"
        step "fetching the offline CVE data in the background"
    fi
elif [ "${AUTO_UPDATE:-1}" = 0 ]; then
    systemctl disable --now autopwn-feeds.timer >/dev/null 2>&1 || true
    step "automatic feed updates off (run 'autopwn-server update-feeds' by hand)"
fi

# ── done ─────────────────────────────────────────────────────────────────────
addr=$(ip -4 route get 1.1.1.1 2>/dev/null | awk '{for (i=1;i<NF;i++) if ($i=="src") print $(i+1)}')
fp=$(ap fingerprint 2>/dev/null || true)
say ""
say "${G}✓${N} ${B}AutoPwn team server is running${N}"
say ""
say "  dashboard     ${B}https://${addr:-<this-server>}:$PORT/${N}"
say "  fingerprint   ${B}${fp:-run: autopwn-server fingerprint}${N}"
say "                ${D}students compare this with what their client shows the first time${N}"
say "  students      ${B}curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh -s -- --client${N}"
say "                then ${B}autopwnai login${N}"
say ""
say "  enrol         ${B}autopwn-server roster class.csv${N}   ${D}(username[,full name] → one-time PINs)${N}"
say "  AI models     ${B}autopwn-server models llm.json${N}   ${D}(provider keys stay on the server)${N}"
say "  status        ${B}autopwn-server status${N}   ·   logs: ${B}autopwn-server logs${N}   ·   help: ${B}autopwn-server help${N}"
say ""
say "${D}OpenVAS loads its vulnerability feeds in the background for the first 30–60 minutes;${N}"
say "${D}'autopwn-server status' shows when it is ready. Settings: $ENV_FILE${N}"
