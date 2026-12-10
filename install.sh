#!/bin/sh
# AutoPwn AI installer — Linux and macOS. AutoPwn is a team platform for
# university labs: a team server runs the AI agent, the scanners and the models;
# each student uses the terminal app to sign in to a lab.
#
#   curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh                 # student
#   curl -fsSL https://raw.githubusercontent.com/AshrafMostafaNmap/autopwn-ai/main/install.sh | sh -s -- --server  # team server
#
# Modes:
#   --client (default)   the student app: no scanners, no models, no keys; then `autopwnai login`
#   --server             the team server (Linux, Docker): API, dashboard, workers, PostgreSQL,
#                        Redis and OpenVAS, managed afterwards with `autopwn-server`
# Server options: --with-lab / --no-lab (the cyber range) · --build (build the image here) ·
#   --no-auto-update (no weekly feed timer: for servers without internet) ·
#   --admin-user <name> · --name <text> · --port <n> · --dir <path> (default /opt/autopwn) ·
#   --yes (install Docker and system packages without asking)
#
# Options (after `sh -s --` when piped):
#   --ref <tag|branch>   install a specific version (default: main)
#   --from <path|url>    install from a local checkout or another git URL
#   --uninstall          remove AutoPwn AI (with --server: the team server)
#
# The client install detects the system, installs uv (https://docs.astral.sh/uv)
# if missing, then the `autopwnai` command into an isolated environment with its
# own Python. Supervisors use the server's web dashboard: nothing to install.
set -eu

REPO="${AUTOPWN_REPO:-https://github.com/AshrafMostafaNmap/autopwn-ai}"
PACKAGE="autopwn-ai"
REF="main"
SOURCE=""
UNINSTALL=0
SYSTEM_PKGS=ask
MODE=""
SRV_LAB=""; SRV_BUILD=""; SRV_NO_UPDATE=""; SRV_ADMIN=""; SRV_NAME=""; SRV_PORT=""; SRV_DIR="/opt/autopwn"

if [ -t 1 ]; then
    G="$(printf '\033[32m')"; R="$(printf '\033[31m')"; D="$(printf '\033[2m')"
    B="$(printf '\033[1m')"; N="$(printf '\033[0m')"
else
    G=""; R=""; D=""; B=""; N=""
fi
say()  { printf '%s\n' "$*"; }
step() { printf '%s›%s %s\n' "$G" "$N" "$*"; }
fail() { printf '%s✗ %s%s\n' "$R" "$*" "$N" >&2; exit 1; }

while [ $# -gt 0 ]; do
    case "$1" in
        --ref) [ $# -ge 2 ] || fail "--ref needs a value"; REF="$2"; shift 2 ;;
        --from) [ $# -ge 2 ] || fail "--from needs a value"; SOURCE="$2"; shift 2 ;;
        --yes|-y) SYSTEM_PKGS=yes; shift ;;
        --uninstall) UNINSTALL=1; shift ;;
        --client) MODE=client; shift ;;
        --server) MODE=server; shift ;;
        --with-lab) SRV_LAB=1; shift ;;
        --no-lab) SRV_LAB=0; shift ;;
        --no-auto-update) SRV_NO_UPDATE=1; shift ;;
        --build) SRV_BUILD=1; shift ;;
        --admin-user) [ $# -ge 2 ] || fail "--admin-user needs a value"; SRV_ADMIN="$2"; shift 2 ;;
        --name) [ $# -ge 2 ] || fail "--name needs a value"; SRV_NAME="$2"; shift 2 ;;
        --port) [ $# -ge 2 ] || fail "--port needs a value"; SRV_PORT="$2"; shift 2 ;;
        --dir) [ $# -ge 2 ] || fail "--dir needs a value"; SRV_DIR="$2"; shift 2 ;;
        -h|--help) sed -n '2,24p' "$0" 2>/dev/null | sed 's/^# \{0,1\}//'; exit 0 ;;
        *) fail "unknown option: $1 (see --help)" ;;
    esac
done

if [ -z "$MODE" ]; then
    MODE=client
    [ "$UNINSTALL" = 1 ] || say "installing the student app (--client); the team server is installed with --server"
fi

case "$(uname -s)" in
    Linux|Darwin) ;;
    *) fail "this installer supports Linux and macOS. On Windows: install uv, then run
   uv tool install git+$REPO" ;;
esac

find_uv() {
    if command -v uv >/dev/null 2>&1; then command -v uv; return 0; fi
    for c in "$HOME/.local/bin/uv" "$HOME/.cargo/bin/uv"; do
        if [ -x "$c" ]; then echo "$c"; return 0; fi
    done
    return 0
}

if [ "$UNINSTALL" = 1 ] && [ "$MODE" = server ]; then
    command -v autopwn-server >/dev/null 2>&1 || fail "no team server installed here (autopwn-server not found)"
    exec autopwn-server uninstall
fi

if [ "$UNINSTALL" = 1 ]; then
    UV="$(find_uv)"
    [ -n "$UV" ] || fail "uv not found — nothing to uninstall"
    "$UV" tool uninstall "$PACKAGE" && say "${G}✓${N} AutoPwn AI removed. Pinned server certificates stay in ~/.config/autopwn (delete it to forget them)."
    exit 0
fi

detect_system() {
    OS_NAME="$(uname -s)"; ARCH="$(uname -m)"; DISTRO=""; PM=""
    if [ "$OS_NAME" = "Darwin" ]; then
        DISTRO="macOS $(sw_vers -productVersion 2>/dev/null || true)"
        command -v brew >/dev/null 2>&1 && PM="brew"
    else
        if [ -r /etc/os-release ]; then
            # shellcheck disable=SC1091
            DISTRO="$(. /etc/os-release && echo "${PRETTY_NAME:-${NAME:-Linux}}")"
        fi
        for m in apt-get dnf pacman zypper apk yum; do
            if command -v "$m" >/dev/null 2>&1; then PM="$m"; break; fi
        done
        [ "$PM" = "apt-get" ] && PM="apt"
    fi
    if [ "$(id -u)" = 0 ]; then PRIV="root"
    elif command -v sudo >/dev/null 2>&1; then PRIV="sudo"
    else PRIV="no sudo"; fi
}

say ""
say "${B}AutoPwn AI${N} ${D}— purple-team labs on a team server${N}"
say ""
detect_system
step "system: ${DISTRO:-$OS_NAME} · $ARCH · ${PM:-no package manager} · $PRIV"

# ── team server: fetch the source, then hand over to deploy/server/install.sh ──
if [ "$MODE" = server ]; then
    [ "$OS_NAME" = Linux ] || fail "the team server runs on Linux; on this computer install the client: --client"
    command -v curl >/dev/null 2>&1 || fail "curl is required"
    if [ "$PRIV" = root ]; then SUDO=""; elif [ "$PRIV" = sudo ]; then SUDO="sudo"; else fail "the server install needs root or sudo"; fi
    if [ -n "$SOURCE" ] && [ -d "$SOURCE" ]; then
        SRC="$(cd "$SOURCE" && pwd)"
        step "using the source tree $SRC"
    else
        [ -n "$SOURCE" ] && REPO="${SOURCE#git+}"
        REPO="${REPO%.git}"
        SRC="$SRV_DIR/src"
        step "downloading AutoPwn AI ($REF) into $SRC"
        $SUDO mkdir -p "$SRV_DIR"
        $SUDO rm -rf "$SRV_DIR/src.new"
        $SUDO mkdir -p "$SRV_DIR/src.new"
        curl -fsSL "$REPO/archive/$REF.tar.gz" | $SUDO tar -xz -C "$SRV_DIR/src.new" --strip-components 1 \
            || fail "could not download $REPO/archive/$REF.tar.gz"
        # keep Greenbone's downloaded compose file across updates
        [ -f "$SRC/deploy/openvas/greenbone.yml" ] && $SUDO cp "$SRC/deploy/openvas/greenbone.yml" "$SRV_DIR/src.new/deploy/openvas/"
        $SUDO rm -rf "$SRC" && $SUDO mv "$SRV_DIR/src.new" "$SRC"
    fi
    [ -f "$SRC/deploy/server/install.sh" ] || fail "$SRC has no deploy/server/install.sh (is $REF too old?)"
    set -- --dir "$SRV_DIR"
    [ "$SYSTEM_PKGS" = yes ] && set -- "$@" --yes
    [ "$SRV_LAB" = 1 ] && set -- "$@" --with-lab
    [ "$SRV_LAB" = 0 ] && set -- "$@" --no-lab
    [ -n "$SRV_NO_UPDATE" ] && set -- "$@" --no-auto-update
    [ -n "$SRV_BUILD" ] && set -- "$@" --build
    [ -n "$SRV_ADMIN" ] && set -- "$@" --admin-user "$SRV_ADMIN"
    [ -n "$SRV_NAME" ] && set -- "$@" --name "$SRV_NAME"
    [ -n "$SRV_PORT" ] && set -- "$@" --port "$SRV_PORT"
    exec $SUDO env AUTOPWN_REF="$REF" AUTOPWN_SERVER_ADMIN_PASSWORD="${AUTOPWN_SERVER_ADMIN_PASSWORD:-}" \
        sh "$SRC/deploy/server/install.sh" "$@"
fi

UV="$(find_uv)"
if [ -z "$UV" ]; then
    step "installing uv (Python package manager) into ~/.local/bin"
    command -v curl >/dev/null 2>&1 || fail "curl is required"
    curl -LsSf https://astral.sh/uv/install.sh | env UV_NO_MODIFY_PATH=1 sh >/dev/null
    UV="$(find_uv)"
    [ -n "$UV" ] || fail "uv installation failed — see https://docs.astral.sh/uv/getting-started/installation/"
fi
step "using $("$UV" --version)"

if [ -n "$SOURCE" ]; then
    case "$SOURCE" in
        http*://*|git+*|ssh://*|git@*) TARGET="git+${SOURCE#git+}" ;;
        *) [ -e "$SOURCE" ] || fail "--from: $SOURCE not found"; TARGET="$(cd "$SOURCE" && pwd)" ;;
    esac
else
    TARGET="git+$REPO@$REF"
fi
step "installing the student app from ${TARGET#git+}"
"$UV" tool install --force --python ">=3.12" "$PACKAGE @ $TARGET" || fail "installation failed (see the output above)"

BIN_DIR="$("$UV" tool dir --bin 2>/dev/null || echo "$HOME/.local/bin")"
APP="$BIN_DIR/autopwnai"
[ -x "$APP" ] || fail "install finished but $APP is missing"

say ""
say "${G}✓${N} installed: $("$APP" --version 2>/dev/null || echo autopwnai)"

case ":$PATH:" in
    *":$BIN_DIR:"*) ON_PATH=1 ;;
    *) ON_PATH=0 ;;
esac
if [ "$ON_PATH" = 0 ]; then
    "$UV" tool update-shell >/dev/null 2>&1 || true
    say "  ${B}$BIN_DIR${N} was added to your PATH — open a new terminal (or run: export PATH=\"$BIN_DIR:\$PATH\")"
fi

say ""
say "  connect:    ${B}autopwnai${N}   ${D}(finds the team server on the LAN; username + PIN)${N}"
say "  one goal:   ${B}autopwnai run --lab <LAB-ID> \"<goal>\"${N}"
say "  servers:    ${B}autopwnai servers${N}   ${D}(found on the LAN · pinned certificates)${N}"
say "  update:     ${B}curl -fsSL <this script> | sh${N}"
say "  uninstall:  ${B}curl -fsSL <this script> | sh -s -- --uninstall${N}"
say ""
say "${D}The scanners, the AI models and every key live on the team server; this computer holds none.${N}"
