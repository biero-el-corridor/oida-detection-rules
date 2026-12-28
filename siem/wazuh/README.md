# Bonus SIEM : règles Wazuh (OpenSearch) pour les alertes Suricata KNX

Wazuh est un SIEM basé sur OpenSearch : les alertes produites par nos règles
Suricata (SIDs 9999960-9999977) remontent dans le dashboard Wazuh/OpenSearch
grâce aux deux fichiers XML de ce dossier.

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `decoders/knx_suricata_decoder.xml` | décodeur JSON pour `eve.json` de Suricata (champs aplatis : `alert.signature_id`, `src_ip`, `dest_ip`...) |
| `rules/knx_suricata_rules.xml` | 14 règles Wazuh (IDs 100100-100113), niveaux 5-12, mapping MITRE ATT&CK ICS sur les corrélations |

## Installation (nœud Wazuh manager)

```bash
# 1. déposer le décodeur et les règles
sudo cp decoders/knx_suricata_decoder.xml /var/ossec/etc/decoders/
sudo cp rules/knx_suricata_rules.xml       /var/ossec/etc/rules/

# 2. collecter le journal eve.json de Suricata (agent Wazuh sur le capteur) :
#    bloc à ajouter dans /var/ossec/etc/ossec.conf de l'agent :
#      <localfile>
#        <log_format>json</log_format>
#        <location>/var/log/suricata/eve.json</location>
#      </localfile>

# 3. valider et redémarrer
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager   # manager ; wazuh-agent sur le capteur
```

## Requête OpenSearch (dashboard Wazuh → Discover)

```text
rule.id: (100100 OR 100105 OR 100109 OR 100113)
```

ou directement sur la signature Suricata :

```text
data.alert.signature_id: 9999969 OR data.alert.signature_id: 9999973 OR data.alert.signature_id: 9999977
```

## Niveaux

- niveau 12 (critique) : les 3 règles de corrélation (9999969 OIDA TCP, 9999973 Nmap, 9999977 OIDA UDP), avec mapping MITRE ATT&CK for ICS (T0840, T0846, T0846.003, T0888) ;
- niveau 9 : les rafales de sondes (9999962, 9999976) ;
- niveau 7 : requêtes atomiques (CONNECT, SEARCH, DESCRIPTION, sondes) ;
- niveau 5 : sonde UDP vide (9999972).

Note rev 2 : les SIDs 9999960 et 9999974 (CONNECT) passent en `noalert` côté
Suricata (xbit seul, pas d'alerte loggée) — les règles Wazuh 100100 et 100110
restent donc dormantes tant que ces SIDs n'émettent pas d'alerte.
