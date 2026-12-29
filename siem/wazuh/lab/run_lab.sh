#!/bin/bash
# Lab SIEM KNX : Wazuh manager + agent sous podman rootless.
# Valide les règles siem/wazuh/rules/knx_suricata_rules.xml de bout en bout :
# pcaps KNX -> Suricata (eve.json) -> agent Wazuh -> manager -> alerts.json.
#
# Prérequis : podman, suricata, et les images
#   docker.io/wazuh/wazuh-manager:4.14.12
#   docker.io/wazuh/wazuh-agent:4.14.12
# Usage : ./run_lab.sh            # monte le lab et injecte les alertes
#         ./run_lab.sh --cleanup  # supprime conteneurs et réseau
#
# Points appris en montant ce lab (valeurs pour la doc) :
# - les règles s'accrochent au pipeline Suricata natif (if_sid 86600), aucun
#   décodeur maison n'est nécessaire ;
# - sur l'agent, les placeholders CHANGE_* du ossec.conf de l'image sont
#   déjà remplacés dans agent-ossec.conf (manager "wazuh-manager", ports
#   1514/1515, agent "knx-sensor") ;
# - eve.json doit être injecté APRÈS l'enrôlement de l'agent : les lignes lues
#   avant la connexion au manager sont perdues (l'offset avance quand même).
set -euo pipefail

LAB_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO="$(cd "$LAB_DIR/../../.." && pwd)"
WORK=/tmp/wazuh-knx-lab
NET=siemlab
MANAGER=wazuh-manager
AGENT=wazuh-agent
VERSION=4.14.12

if [ "${1:-}" = "--cleanup" ]; then
  podman rm -f "$AGENT" "$MANAGER" >/dev/null 2>&1 || true
  podman network rm "$NET" >/dev/null 2>&1 || true
  echo "Lab supprimé."
  exit 0
fi

# 1. Rejouer les pcaps KNX dans Suricata pour produire eve.json
mkdir -p "$WORK"
for t in "knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.pcapng tcp" \
         "knx/nmap-gateway-scan/nmap_knx_nse.pcapng nmap" \
         "knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.pcapng udp"; do
  set -- $t
  rm -rf "$WORK/$2"; mkdir -p "$WORK/$2"
  suricata -r "$REPO/$1" -S "$REPO/oida_detection.rules" -l "$WORK/$2" \
    --runmode single -k none --set app-layer.protocols.enip.enabled=yes >/dev/null 2>&1
done
cat "$WORK/tcp/eve.json" "$WORK/nmap/eve.json" "$WORK/udp/eve.json" \
  | grep '"event_type":"alert"' > "$WORK/eve-alerts.json"
echo "eve.json généré : $(wc -l < "$WORK/eve-alerts.json") alertes Suricata."

# 2. Manager (config par défaut + nos règles)
podman network create "$NET" >/dev/null 2>&1 || true
podman rm -f "$AGENT" "$MANAGER" >/dev/null 2>&1 || true
podman run -d --name "$MANAGER" --network "$NET" \
  "docker.io/wazuh/wazuh-manager:$VERSION" >/dev/null
sleep 40
podman cp "$REPO/siem/wazuh/rules/knx_suricata_rules.xml" \
  "$MANAGER":/var/ossec/etc/rules/knx_suricata_rules.xml
podman exec "$MANAGER" sh -c \
  'chown wazuh:wazuh /var/ossec/etc/rules/knx_suricata_rules.xml &&
   chmod 660 /var/ossec/etc/rules/knx_suricata_rules.xml &&
   /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'

# 3. Agent : template avec l'adresse du manager, eve.json vide monitoré
#    dès le démarrage
podman run -d --name "$AGENT" --network "$NET" \
  "docker.io/wazuh/wazuh-agent:$VERSION" >/dev/null
sleep 10
podman cp "$LAB_DIR/agent-ossec.conf" "$AGENT":/var/ossec/etc/ossec.conf
podman exec "$AGENT" sh -c \
  'chown root:wazuh /var/ossec/etc/ossec.conf && chmod 660 /var/ossec/etc/ossec.conf &&
   mkdir -p /var/ossec/logs/suricata && touch /var/ossec/logs/suricata/eve.json &&
   /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
sleep 35
if [ "$(podman exec "$AGENT" sh -c 'wc -c < /var/ossec/etc/client.keys')" -eq 0 ]; then
  echo "ERREUR : agent non enrôlé." >&2
  exit 1
fi
echo "Agent enrôlé. Injection d'eve.json..."

# 4. Injection APRÈS enrôlement, puis lecture des alertes sur le manager
podman exec -i "$AGENT" sh -c 'cat >> /var/ossec/logs/suricata/eve.json' \
  < "$WORK/eve-alerts.json"
sleep 60
podman exec "$MANAGER" cat /var/ossec/logs/alerts/alerts.json > "$WORK/alerts.json"
python3 - "$WORK/alerts.json" << 'PYEOF'
import json, collections, sys
ids = collections.Counter()
for line in open(sys.argv[1]):
    try:
        d = json.loads(line)
    except Exception:
        continue
    rid = d.get('rule', {}).get('id', '')
    if rid.startswith('1001'):
        ids[rid] += 1
print("Règles KNX déclenchées sur le manager :", dict(sorted(ids.items())) or "aucune")
PYEOF
echo "Pour inspecter : podman exec $MANAGER tail -f /var/ossec/logs/alerts/alerts.json"
echo "Pour nettoyer  : $0 --cleanup"
