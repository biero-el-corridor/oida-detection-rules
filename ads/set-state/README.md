# Arrêt d'un automate Beckhoff avec OIDA — oida ads <IP> --set-state <ETAT> --confirm

Dans une seule connexion TCP, OIDA lit l'identité de l'automate (ReadDeviceInfo), puis son état (ReadState), puis envoie un `WriteControl` vers l'état demandé. Les règles détectent chaque ordre qui fait sortir l'automate de RUN, état par état, son acceptation par l'automate, et l'arrêt précédé d'une identification. Elles visent ce comportement, pas l'outil : tout client qui agit de même les déclenche.

Référence : OIDA 1.0.6 (`oida-ics`), client pyads, ADS sur TCP/48898.

## États ADS

`WriteControl` (CmdId 5) porte l'état demandé (`AdsState`, 2 octets) à l'offset 38 des données TCP. Valeurs de `ADSSTATE` (TcAdsDef.h) :

| Valeur | État | Envoyé par OIDA | Règle |
|--------|------|-----------------|-------|
| 2 | RESET | `--set-state RESET` | 9999924 |
| 5 | RUN | `--set-state RUN` | 9999927, sans alerte |
| 6 | STOP | `--set-state STOP` | 9999923 |
| 15 | CONFIG | `--set-state CONFIG` | 9999925 |
| 16 | RECONFIG | `--set-state RECONFIG` | 9999925 |
| 0, 1, 3, 4, 7 à 14, 17+ | INVALID, IDLE, INIT, START, SAVECFG, LOADCFG, POWERFAILURE, POWERGOOD, ERROR, SHUTDOWN, SUSPEND, RESUME… | non | 9999926 |

OIDA n'accepte que ces cinq états : `state_map` de `_set_state()` dans `oida/protocols/ads/cli_runner.py` (1.0.6). Il appelle `write_control(état, 0, 0, c_byte)` : DeviceState 0 et un octet de données à 0, comme pyads. 9999926 couvre les autres clients : un SHUTDOWN arrête aussi l'automate.

Effet sur un TwinCAT : STOP arrête le programme de l'automate, RESET réinitialise le runtime, CONFIG et RECONFIG font passer tout le système TwinCAT en mode configuration, ce qui arrête tous les runtimes, pas un seul.

## Règles

[`oida_ads_set_state_detection.rules`](oida_ads_set_state_detection.rules)

| SID | Comportement | Priorité |
|-----|--------------|----------|
| 9999921 | ReadDeviceInfo : pose `ads.devinfo`, sans alerte | — |
| 9999922 | ReadState : pose `ads.readstate`, sans alerte | — |
| 9999923 | WriteControl STOP : pose `ads.stop_req` | 2 |
| 9999924 | WriteControl RESET : pose `ads.stop_req` | 2 |
| 9999925 | WriteControl CONFIG ou RECONFIG : pose `ads.stop_req` | 2 |
| 9999926 | WriteControl vers un autre état hors RUN (SHUTDOWN, IDLE, INVALID…) : pose `ads.stop_req` | 2 |
| 9999927 | WriteControl RUN : efface `ads.stop_req`, sans alerte | — |
| 9999928 | l'automate répond OK et `ads.stop_req` est présent : **arrêt confirmé**, tout client | 1 |
| 9999929 | 9999928 avec `ads.devinfo` et `ads.readstate` dans la même connexion : **séquence d'OIDA** | 1 |

**Priorités.** Même échelle que le reste du dépôt :
- **2** : opération dangereuse envoyée (9999923 à 9999926). L'effet n'est pas encore confirmé : l'automate peut refuser, ou la réponse peut manquer à la capture.
- **1** : l'automate a accepté (9999928, 9999929). Il n'exécute plus son programme, c'est l'impact. 9999929 ajoute l'identification préalable, le schéma d'un outil comme OIDA : à traiter comme un incident.

Un arrêt de maintenance légitime déclenche aussi 9999928 en priorité 1. On le filtre par poste source (postes d'ingénierie autorisés), pas en baissant la priorité : un arrêt depuis un poste inconnu doit rester en tête de file.

**Pourquoi 9999927.** La réponse de l'automate ne contient pas l'état demandé. Sans cette règle, le « OK » d'une remise en RUN qui suit un arrêt dans la même connexion serait pris pour un second arrêt accepté (`variants/stop_then_run.pcap`).

**Pourquoi des flowbits.** Les marqueurs sont liés à la connexion TCP, plutôt que des xbits liés à la paire d'adresses IP comme pour S7 ou EtherNet/IP : OIDA fait tout dans une seule connexion, et deux postes derrière un même NAT ne se mélangent pas.

L'état demandé n'apparaît que dans l'alerte de requête (9999923 à 9999926). Pour savoir quel arrêt a été accepté, relier 9999928 ou 9999929 à la requête par `flow_id` dans `eve.json`.

Suricata n'a pas de module ADS : les règles comparent les octets de l'en-tête AMS à une position fixe, comptée depuis le début des données TCP : 0..1 réservé `00 00`, 22..23 CmdId, 24..25 StateFlags (`04 00` requête, `05 00` réponse), 30..33 ErrorCode, 38..39 AdsState demandé, ou 38..41 Result de la réponse.

## Arrêt par OIDA ou arrêt de maintenance

Indices pour l'analyste, non utilisés par les règles :

| Indice | Arrêt par OIDA (observé) | Arrêt de maintenance (attendu) |
|--------|--------------------------|--------------------------------|
| Vitesse | identification, lecture d'état puis ordre enchaînés sans délai : 0,8 ms entre ReadDeviceInfo et WriteControl, connexion entière en 2 ms (`pcap/oida_ads_set_state_stop.pcap`, loopback) | un opérateur clique : plusieurs secondes entre la connexion et l'ordre |
| Connexion | neuve, InvokeId 1, 2, 3, fermée juste après l'ordre | ouverte en continu par l'outil d'ingénierie |
| Logique | ordre envoyé même si l'automate est déjà dans cet état | arrêt d'un automate en RUN |
| Cibles | `oida ads <plage> --set-state STOP` arrête plusieurs automates en parallèle | un automate à la fois |
| Source | n'importe quel poste, parfois après une découverte (`--udp-discovery`, UDP 48899), un ajout de route (`--add-route`) ou une énumération (`oida ads -e`). Ces actions préalables ne sont pas détectées par ces règles. | poste d'ingénierie connu, route AMS configurée de longue date |
| Moment | n'importe quand | fenêtre de maintenance, ticket de changement |
| Port AMS source | 30001 sur les 6 captures OIDA (pyads sous Linux : 30000) | TwinCAT XAE sous Windows : port attribué par le routeur TwinCAT, hors plage 30000 (non vérifié sur un vrai poste) |

**Empreinte propre à OIDA : quasi nulle.** OIDA est construit sur pyads (`pyads.open_port()` puis `pyads.Connection`, `oida/protocols/ads/scanner.py`). Ses requêtes ReadDeviceInfo, ReadState et WriteControl sont identiques octet pour octet à celles de pyads (`variants/pyads_recon_stop.pcap`), sauf le port AMS source : 30001 au lieu de 30000. Explication probable, non vérifiée dans le code de la bibliothèque : l'`open_port()` explicite d'OIDA prend le port 30000 de la bibliothèque ADS de Beckhoff, et la connexion prend le suivant. C'est un indice faible : un script pyads qui fait le même appel a le même port, et OIDA sous Windows passerait par le routeur TwinCAT. Il n'est donc pas utilisé dans les règles.

## Captures

Toutes faites en loopback (`tcpdump -i lo`) contre le serveur ADS simulé [`lab/ads_mock.py`](lab/ads_mock.py), port 48898, un serveur neuf (automate en RUN) par capture. Les règles ne regardent que l'en-tête AMS et les champs ADS standard, pas le contenu propre au simulateur.

**Attaque, OIDA 1.0.6** ([`pcap/`](pcap/)) : `oida ads 127.0.0.1 --set-state <ETAT> --confirm`

| Capture | État | SIDs attendus |
|---------|------|---------------|
| `oida_ads_set_state_stop.pcap` | STOP | 9999923, 9999928, 9999929 |
| `oida_ads_set_state_reset.pcap` | RESET | 9999924, 9999928, 9999929 |
| `oida_ads_set_state_config.pcap` | CONFIG | 9999925, 9999928, 9999929 |
| `oida_ads_set_state_reconfig.pcap` | RECONFIG | 9999925, 9999928, 9999929 |

**Bénin, doit rester silencieux** ([`legit/`](legit/)) :

| Capture | Trafic |
|---------|--------|
| `oida_ads_device_info.pcap` | `oida ads 127.0.0.1 -i` : identification seule |
| `oida_ads_set_state_run.pcap` | `oida ads 127.0.0.1 --set-state RUN --confirm` : remise en RUN |
| `pyads_supervision.pcap` | pyads : 10 ReadState puis WriteControl RUN |
| `run_only.pcap` | client brut : identification puis WriteControl RUN |

**Variantes, autres clients et autres états** ([`variants/`](variants/)) :

| Capture | Trafic | SIDs attendus |
|---------|--------|---------------|
| `pyads_recon_stop.pcap` | pyads : read_device_info, read_state, write_control(STOP) | 9999923, 9999928, 9999929 |
| `stop_then_run.pcap` | identification, STOP puis RUN dans la même connexion | 9999923, 9999928, 9999929 (une fois chacun) |
| `stop_only.pcap` | STOP seul, sans identification | 9999923, 9999928 |
| `stop_nodata.pcap` | STOP sans données (longueur 0) | 9999923, 9999928, 9999929 |
| `shutdown.pcap` | identification puis SHUTDOWN (12), état qu'OIDA n'envoie pas | 9999926, 9999928, 9999929 |
| `invalid_refused.pcap` | état INVALID (0), refusé par l'automate (erreur 0x712) | 9999926 seul : ordre vu, pas d'arrêt confirmé |

Les fast.log de chaque rejeu sont dans [`evidence/`](evidence/). Les SIDs attendus sont dans [`expected_sids.txt`](expected_sids.txt).

## Reproduire

Rejouer toutes les captures et comparer aux SIDs attendus, depuis la racine du dépôt :

```bash
make test-ads
```

Une capture seule, avec le fichier de règles du protocole :

```bash
suricata -r pcap/oida_ads_set_state_stop.pcap -S oida_ads_set_state_detection.rules -l logs --runmode single -k none
cat logs/fast.log
```

Régénérer les captures (root pour tcpdump ; OIDA 1.0.6 et pyads 3.6.0 testés) :

```bash
sudo OIDA=$(which oida) PY=$(which python3) RUNAS=$USER sh lab/capture.sh
```

[`lab/`](lab/) contient le serveur simulé, le client brut des variantes (`ads_scenarios.py`) et le client pyads (`pyads_client.py`).

Résultats détaillés, Suricata 7 et 8, ablation : [`resultats_tests.txt`](resultats_tests.txt).

## Limites assumées

- Un arrêt de maintenance légitime, par exemple depuis TwinCAT XAE, déclenche 9999923 à 9999928, et 9999929 si l'outil lit l'identité et l'état avant (`variants/pyads_recon_stop.pcap`). En production, filtrer les postes d'ingénierie autorisés.
- Position fixe, paquet par paquet : un message AMS n'est vu que s'il commence au début d'un segment TCP et y tient en entier. Plusieurs messages regroupés dans un segment, ou un message découpé sur plusieurs segments, ne déclenchent aucune règle (testé). OIDA et pyads envoient une requête par segment ; un client forgé à la main peut contourner les règles. Le corriger demande un module ADS dans Suricata.
- Port 48898 en dur. Adapter si le routeur AMS écoute ailleurs.
- Secure ADS (TLS, port 8016) : trafic chiffré, non couvert.
- Captures faites contre un serveur simulé, pas un vrai TwinCAT : la forme des réponses suit la spécification ADS, mais un vrai automate peut répondre plus lentement ou refuser certains états.
