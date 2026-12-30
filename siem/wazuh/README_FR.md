# Bonus SIEM : règles Wazuh (OpenSearch) pour les alertes Suricata KNX

Version française. English version: [`README.md`](README.md).

Wazuh est un SIEM basé sur OpenSearch : les alertes produites par nos règles
Suricata (SIDs 9999960-9999977) remontent dans le dashboard Wazuh/OpenSearch
gâce au XML de règles de ce dossier. Les 14 règles ont été validées de bout en
bout sur un vrai lab Wazuh manager + agent 4.14.12 (voir [Validation](#validation)).

## Fichiers

| Fichier | Rôle |
| --- | --- |
| `rules/knx_suricata_rules.xml` | 14 règles Wazuh (IDs 100101-100115), niveaux 5-12, mapping MITRE ATT&CK ICS sur les corrélations |
| `lab/run_lab.sh` | lab podman rootless reproductible (manager + agent) qui rejoue les pcaps KNX et vérifie les alertes |
| `lab/agent-ossec.conf` | template de config agent pour le lab (adresse du manager, enrôlement, localfile `eve.json`) |

## Raccordement au pipeline Wazuh

Wazuh embarque un pipeline Suricata natif : le décodeur `json` natif extrait les
champs d'`eve.json` (`alert.signature_id`, `src_ip`, `dest_ip`...) et la règle
native 86600 (`0475-suricata_rules.xml`) couvre les messages Suricata. Nos
règles s'y raccrochent par `<if_sid>86600</if_sid>` plus un
`<field name="alert.signature_id">`. Les règles locales sont évaluées avant la
règle native générique 86601 : nos niveaux et notre mapping MITRE s'appliquent.

Aucun décodeur maison n'est nécessaire : un décodeur custom `suricata-json` ne
matche jamais, le décodeur natif `json` étant évalué en premier (vérifié en lab,
otre première version de décodeur était ignorée silencieusement pour cette
raison).

Les SIDs 9999960 et 9999974 (CONNECT) sont en `noalert` côté Suricata (xbit
seul, pas d'alerte loggée) : ils ne produisent aucun événement `eve.json`, donc
ils n'ont pas de règle Wazuh (les anciennes règles 100100 et 100110 ont été
supprimées pour cette raison).

## Installation

```bash
# 1. manager : déposer les règles
sudo cp rules/knx_suricata_rules.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager

# 2. agent sur le capteur Suricata : collecter eve.json
#    bloc à ajouter dans /var/ossec/etc/ossec.conf de l'agent :
#      <localfile>
#        <log_format>json</log_format>
#        <location>/var/log/suricata/eve.json</location>
#      </localfile>
#    puis : sudo systemctl restart wazuh-agent
```

N'injecter ou rejouer des logs qu'une fois l'agent enrôlé et en ligne : les
lignes lues avant la connexion au manager sont perdues (l'offset de lecture
avance quand même).

## Requêtes OpenSearch (dashboard Wazuh → Discover)

Corrélations critiques uniquement :

```text
rule.id: (100105 OR 100109 OR 100113)
```

Toutes les règles KNX :

```text
rule.groups: knx
```

Ou directement sur la signature Suricata :

```text
data.alert.signature_id: 9999969 OR data.alert.signature_id: 9999973 OR data.alert.signature_id: 9999977
```

## Niveaux

- niveau 12 (critique) : les 3 règles de corrélation (100105 / SID 9999969 OIDA
  TCP, 100109 / SID 9999973 Nmap, 100113 / SID 9999977 OIDA UDP), avec mapping
  MITRE ATT&CK for ICS (T0840, T0846, T0846.003, T0888) ;
- niveau 9 : les rafales de sondes (100102 / SID 9999962, 100112 / SID 9999976) ;
- niveau 7 : requêtes atomiques (SEARCH, SEARCH_EXTENDED, DESCRIPTION, sondes bus) ;
- niveau 5 : sonde UDP vide (100108 / SID 9999972).

## Validation

Lab du 2026-12-29 : Wazuh manager + agent 4.14.12 sur podman rootless (réseau
`siemlab`), Suricata 7.0.10 rejouant les 3 pcaps de référence (364 alertes dans
`eve.json`, plus une ligne explicitement synthétique pour la règle 100104).
Chaque règle a été observée dans
`/var/ossec/logs/alerts/alerts.json` du manager :

| Règle Wazuh | SID Suricata | Alertes observées |
| --- | --- | --- |
| 100101 | 9999961 | 261 |
| 100102 | 9999962 | 3 |
| 100103 | 9999963 | 2 |
| 100104 | 9999964 | 1 (ligne synthétique, voir note) |
| 100114 | 9999965 | 3 |
| 100115 | 9999966 | 1 |
| 100105 | 9999969 | 26 |
| 100106 | 9999970 | 2 |
| 100107 | 9999971 | 3 |
| 100108 | 9999972 | 2 |
| 100109 | 9999973 | 2 |
| 100111 | 9999975 | 53 |
| 100112 | 9999976 | 1 |
| 100113 | 9999977 | 5 |

Note : aucun pcap de référence n'émet le SID 9999964 ; la règle 100104 a donc
été validée avec une ligne `eve.json` synthétique (construite depuis une alerte
9999965 réelle avec le `signature_id` modifié). `lab/run_lab.sh` génère et
injecte cette ligne marquée après le rejeu des pcaps. L'indexer et le dashboard
n'ont pas été déployés dans le lab : la validation a été faite sur l'`alerts.json` du
manager ; les requêtes OpenSearch ci-dessus s'appliquent à une stack complète.

Rejouer le lab :

```bash
./lab/run_lab.sh           # montage, injection, comptage des alertes
./lab/run_lab.sh --cleanup # suppression des conteneurs et du réseau
```
