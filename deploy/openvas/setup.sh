#!/bin/sh
# Fetch Greenbone's official Community Edition compose file and start it with
# AutoPwn's override (gvmd's GMP socket on the host; scanner on the lab net).
#
#   sh deploy/openvas/setup.sh pull      # download the images (several GB)
#   sh deploy/openvas/setup.sh up        # start; feeds then sync for a long time
#   sh deploy/openvas/setup.sh password  # set the admin password AutoPwn uses
#   sh deploy/openvas/setup.sh down
#
# Greenbone's file is downloaded, not shipped with AutoPwn, so it is always
# their current layout. Needs about 4 CPU / 8 GB RAM / 40 GB disk.
set -eu
here=$(cd "$(dirname "$0")" && pwd)
official="$here/greenbone.yml"
url="https://greenbone.github.io/docs/latest/_static/docker-compose.yml"
[ -f "$official" ] || curl -fsSL "$url" -o "$official"
mkdir -p "$here/run/gvmd"
compose() {
    if docker network inspect autopwn-lab_lab >/dev/null 2>&1; then
        docker compose -p greenbone-community-edition -f "$official" -f "$here/autopwn.override.yml" \
            -f "$here/lab-network.yml" "$@"
    else
        docker compose -p greenbone-community-edition -f "$official" -f "$here/autopwn.override.yml" "$@"
    fi
}
case "${1:-up}" in
  pull)     compose pull ;;
  up)       compose up -d ;;
  down)     compose down ;;
  password) printf "new admin password: "; stty -echo; read -r pw; stty echo; echo
            compose exec -u gvmd gvmd gvmd --user=admin --new-password="$pw"
            echo "export AUTOPWN_GMP_SOCKET=$here/run/gvmd/gvmd.sock AUTOPWN_GMP_PASSWORD=<that password>" ;;
  *)        compose "$@" ;;
esac
