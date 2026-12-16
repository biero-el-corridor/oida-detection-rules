#!/bin/sh
# Régénère toutes les captures de ads/set-state contre ads_mock.py (127.0.0.1:48898).
# À lancer en root (tcpdump sur lo). Les clients tournent sous $RUNAS s'il est défini.
#
#   sudo OIDA=~/oida-venv/bin/oida PY=~/oida-venv/bin/python RUNAS=$USER sh lab/capture.sh
#
# OIDA : binaire oida (testé avec 1.0.6) ; PY : python avec pyads (testé avec 3.6.0).
set -eu
cd "$(dirname "$0")/.."
OIDA=${OIDA:-oida}
PY=${PY:-python3}
RUNAS=${RUNAS:-}

as_user() { if [ -n "$RUNAS" ]; then runuser -u "$RUNAS" -- "$@"; else "$@"; fi; }

# Une capture = un mock neuf (automate en RUN), un tcpdump, un client.
cap() {
  out=$1; shift
  "$PY" lab/ads_mock.py >/dev/null & mock=$!
  tcpdump -i lo -U -w "$out" 'tcp port 48898' 2>/dev/null & td=$!
  sleep 1
  as_user "$@" >/dev/null 2>&1 || echo "client en erreur : $*" >&2
  sleep 1
  kill "$td" "$mock"; wait "$td" "$mock" 2>/dev/null || true
  echo "$out"
}

mkdir -p pcap legit variants

# Attaque : OIDA, un état par capture
for s in STOP RESET CONFIG RECONFIG; do
  cap "pcap/oida_ads_set_state_$(echo "$s" | tr 'A-Z' 'a-z').pcap" \
    "$OIDA" ads 127.0.0.1 --set-state "$s" --confirm
done

# Bénin : doit rester silencieux
cap legit/oida_ads_device_info.pcap   "$OIDA" ads 127.0.0.1 -i
cap legit/oida_ads_set_state_run.pcap "$OIDA" ads 127.0.0.1 --set-state RUN --confirm
cap legit/pyads_supervision.pcap      "$PY" lab/pyads_client.py supervision
cap legit/run_only.pcap               "$PY" lab/ads_scenarios.py run_only

# Variantes : autres clients et autres états
cap variants/pyads_recon_stop.pcap    "$PY" lab/pyads_client.py recon_stop
for s in stop_then_run stop_only stop_nodata shutdown invalid_refused; do
  cap "variants/$s.pcap" "$PY" lab/ads_scenarios.py "$s"
done
