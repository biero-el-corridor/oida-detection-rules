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
# - eve.json doit être injecté APRÈS la connexion effective de l'agent au
#   manager : les lignes lues avant sont perdues (l'offset avance quand même) ;
# - le script attend ensuite le nombre exact d'alertes attendues et échoue si
#   une seule manque, au lieu de se fier à un délai fixe ;
# - la règle 100104, dont le SID est absent des pcaps, est couverte par une
#   ligne synthétique marquée "test_synthetic", jamais présentée comme réelle.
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

# 1. Régénérer les règles puis rejouer les pcaps KNX dans Suricata.
make -C "$REPO" rules
mkdir -p "$WORK"
for t in "knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.pcapng tcp" \
         "knx/nmap-gateway-scan/nmap_knx_nse.pcapng nmap" \
         "knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.pcapng udp"; do
  set -- $t
  rm -rf "$WORK/$2"; mkdir -p "$WORK/$2"
  if ! suricata -r "$REPO/$1" -S "$REPO/oida_detection.rules" -l "$WORK/$2" \
    --runmode single -k none --set app-layer.protocols.enip.enabled=yes \
    >"$WORK/$2/suricata.log" 2>&1; then
    cat "$WORK/$2/suricata.log" >&2
    exit 1
  fi
done
cat "$WORK/tcp/eve.json" "$WORK/nmap/eve.json" "$WORK/udp/eve.json" \
  | grep '"event_type":"alert"' > "$WORK/eve-alerts.json"
echo "eve.json généré : $(wc -l < "$WORK/eve-alerts.json") alertes Suricata."

# 2. Manager (config par défaut + nos règles)
podman network create "$NET" >/dev/null 2>&1 || true
podman rm -f "$AGENT" "$MANAGER" >/dev/null 2>&1 || true
podman run -d --name "$MANAGER" --network "$NET" \
  "docker.io/wazuh/wazuh-manager:$VERSION" >/dev/null
manager_ready=0
for _ in $(seq 1 40); do
  status=$(podman exec "$MANAGER" /var/ossec/bin/wazuh-control status 2>/dev/null || true)
  if grep -q 'wazuh-analysisd is running' <<<"$status" &&
     grep -q 'wazuh-remoted is running' <<<"$status"; then
    manager_ready=1
    break
  fi
  sleep 3
done
if [ "$manager_ready" -ne 1 ]; then
  echo "ERREUR : manager Wazuh pas prêt." >&2
  podman logs "$MANAGER" >&2 || true
  exit 1
fi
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
agent_ready=0
for _ in $(seq 1 30); do
  if podman exec "$AGENT" test -x /var/ossec/bin/wazuh-control 2>/dev/null; then
    agent_ready=1
    break
  fi
  sleep 3
done
if [ "$agent_ready" -ne 1 ]; then
  echo "ERREUR : agent Wazuh pas prêt." >&2
  podman logs "$AGENT" >&2 || true
  exit 1
fi
podman cp "$LAB_DIR/agent-ossec.conf" "$AGENT":/var/ossec/etc/ossec.conf
podman exec "$AGENT" sh -c \
  'chown root:wazuh /var/ossec/etc/ossec.conf && chmod 660 /var/ossec/etc/ossec.conf &&
   mkdir -p /var/ossec/logs/suricata && touch /var/ossec/logs/suricata/eve.json &&
   /var/ossec/bin/wazuh-control restart >/dev/null 2>&1'
enrolled=0
for _ in $(seq 1 40); do
  keys_size=$(podman exec "$AGENT" sh -c 'wc -c < /var/ossec/etc/client.keys' 2>/dev/null || echo 0)
  if [ "${keys_size:-0}" -gt 0 ]; then
    enrolled=1
    break
  fi
  sleep 3
done
if [ "$enrolled" -ne 1 ]; then
  echo "ERREUR : agent non enrôlé." >&2
  podman logs "$AGENT" >&2 || true
  exit 1
fi

# 4. Attendre la connexion effective, pas seulement l'enrôlement : les lignes
#    lues avant cette connexion sont perdues alors que l'offset avance.
connected=0
for _ in $(seq 1 30); do
  if podman exec "$AGENT" grep -q "Connected to the server" \
    /var/ossec/logs/ossec.log 2>/dev/null; then
    connected=1
    break
  fi
  sleep 3
done
if [ "$connected" -ne 1 ]; then
  echo "ERREUR : agent enrôlé mais jamais connecté au manager." >&2
  exit 1
fi
# L'attente du nombre exact d'alertes ci-dessous couvre la propagation.

echo "Agent connecté. Injection d'eve.json..."
podman exec -i "$AGENT" sh -c 'cat >> /var/ossec/logs/suricata/eve.json' \
  < "$WORK/eve-alerts.json"

# 5. Attendre toutes les alertes attendues au lieu d'un délai fixe.
expected=$(wc -l < "$WORK/eve-alerts.json")
alerts=0
for _ in $(seq 1 40); do
  alerts=$(podman exec "$MANAGER" grep -c '"id":"1001' \
    /var/ossec/logs/alerts/alerts.json 2>/dev/null || true)
  if [ "${alerts:-0}" -ge "$expected" ]; then
    break
  fi
  sleep 3
done
if [ "${alerts:-0}" -lt "$expected" ]; then
  echo "ERREUR : $alerts alertes KNX reçues sur $expected attendues." >&2
  exit 1
fi
# 6. Le SID 9999964 est absent des pcaps : couvrir la règle 100104 avec une
#    ligne synthétique explicitement marquée, injectée après les vraies alertes.
python3 - "$WORK/eve-alerts.json" "$WORK/eve-synthetic-9999964.json" << 'PYEOF'
import json
import sys

source = None
for line in open(sys.argv[1]):
    event = json.loads(line)
    if event.get('alert', {}).get('signature_id') == 9999965:
        source = event
        break
if source is None:
    raise SystemExit('ERREUR : aucune alerte 9999965 pour construire le test synthétique.')
source['alert']['signature_id'] = 9999964
source['alert']['signature'] = source['alert']['signature'].replace('9999965', '9999964')
source['test_synthetic'] = 'Coverage test for Wazuh rule 100104, not a real capture'
with open(sys.argv[2], 'w') as output:
    output.write(json.dumps(source, separators=(',', ':')) + '\n')
PYEOF
podman exec -i "$AGENT" sh -c 'cat >> /var/ossec/logs/suricata/eve.json' \
  < "$WORK/eve-synthetic-9999964.json"
seen=0
for _ in $(seq 1 20); do
  seen=$(podman exec "$MANAGER" grep -c '"id":"100104"' \
    /var/ossec/logs/alerts/alerts.json 2>/dev/null || true)
  if [ "${seen:-0}" -ge 1 ]; then
    break
  fi
  sleep 3
done
if [ "${seen:-0}" -ne 1 ]; then
  echo "ERREUR : la règle synthétique 100104 ne s'est pas déclenchée." >&2
  exit 1
fi

podman exec "$MANAGER" cat /var/ossec/logs/alerts/alerts.json > "$WORK/alerts.json"
python3 - "$WORK/alerts.json" "$expected" << 'PYEOF'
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
total = sum(ids.values())
expected = int(sys.argv[2])
if len(ids) != 14 or ids.get('100104') != 1:
    raise SystemExit(f"ERREUR : couverture incomplète des 14 règles : {dict(ids)}")
if total != expected + 1:
    raise SystemExit(f"ERREUR : {total} alertes comptées sur {expected + 1} attendues.")
print(f"Validation OK : {expected} alertes pcaps + 1 ligne synthétique = {total}, 14 règles couvertes.")
PYEOF
echo "Pour inspecter : podman exec $MANAGER tail -f /var/ossec/logs/alerts/alerts.json"
echo "Pour nettoyer  : $0 --cleanup"
