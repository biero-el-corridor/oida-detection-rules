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

Effet sur un TwinCAT : STOP arrête le programme de l'automate, RESET réinitialise le runtime. CONFIG et RECONFIG servent normalement à faire passer tout le système TwinCAT en mode configuration, ce qui arrête tous les runtimes ; cet ordre est adressé au service système (port AMS 10000, `PORT_SYSTEMSERVICE` dans pyads). OIDA, lui, l'envoie au port du runtime PLC (851 par défaut) : l'effet sur un vrai TwinCAT n'est pas vérifié (voir « Pistes non analysées »).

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

## Empreintes étudiées

### 1. Les états ADS : traité, un SID par état

C'est la piste proposée en revue. Chaque valeur de `ADSSTATE` a sa règle (table « États ADS » plus haut) : l'alerte dit quel état a été demandé, et un état qu'OIDA n'envoie pas (SHUTDOWN, IDLE…) tombe dans 9999926 au lieu de passer inaperçu.

### 2. Analysé, pas retenu pour une règle

OIDA est construit sur pyads : `pyads.open_port()`, `pyads.set_local_address()` puis `pyads.Connection` (`oida/protocols/ads/scanner.py`, lignes 182 à 187). Il hérite donc du format des requêtes de pyads. Comparaison de `pcap/oida_ads_set_state_stop.pcap` avec `variants/pyads_recon_stop.pcap` :

| Indice | OIDA | pyads | Pourquoi pas de règle |
|--------|------|-------|-----------------------|
| Contenu des requêtes ReadDeviceInfo, ReadState, WriteControl | identique octet pour octet à pyads, sauf le port source | — | rien ne distingue OIDA |
| WriteControl : DeviceState 0, 1 octet de données à 0 | oui (`write_control(état, 0, 0, c_byte)`) | oui, avec les mêmes arguments | mêmes octets que pyads ; `variants/stop_nodata.pcap` montre qu'un autre client peut envoyer 0 octet, donc la règle ne doit pas en dépendre |
| Port AMS source | 30001 (6 captures sur 6) | 30000 | indice faible. Explication probable, non vérifiée dans le code de la bibliothèque : l'`open_port()` explicite d'OIDA prend 30000, la connexion prend le suivant. Un script pyads qui fait le même appel a aussi 30001, et OIDA sous Windows passerait par le routeur TwinCAT avec d'autres ports |
| NetId AMS | source = IP source + `.1.1`, cible = IP cible + `.1.1`, sauf `--local-netid` / `--ams-netid` (`scanner.py`, lignes 130 à 149) | choisi par l'utilisateur | Suricata ne sait pas comparer un octet des données à l'adresse IP du paquet sans script Lua, désactivé par défaut. Et un poste TwinCAT a souvent un NetId en IP + `.1.1` lui aussi |
| InvokeId 1, 2, 3 sur une connexion neuve | oui | oui | compteur de la bibliothèque ADS, le même pour tout client neuf |
| Vitesse | WriteControl 1,5 ms après l'ouverture de la connexion | 1,0 ms en script | mesurable (voir ci-dessous), mais ne sépare pas OIDA d'un script pyads : les deux sont en millisecondes. Elle sépare en revanche un outil qui ouvre une connexion pour arrêter tout de suite d'un poste d'ingénierie dont la connexion reste ouverte |

**Mesurer le délai avec Suricata.** Deux méthodes, testées sous Suricata 8.0.3 sur `pcap/oida_ads_set_state_stop.pcap`, `variants/pyads_recon_stop.pcap` et une copie de la capture OIDA où le WriteControl arrive 5 s après l'ouverture (`editcap` + `mergecap`) :

| Méthode | Précision | OIDA | pyads | OIDA ralenti (5 s) |
|---------|-----------|------|-------|--------------------|
| `flow.age:<1;` (âge de la connexion, mot-clé natif de Suricata 8) | la seconde | `< 1` | `< 1` | `>= 1` |
| script Lua : horodatage du paquet moins début de la connexion (`p:timestamp()`, `f:timestamps()`) | la microseconde | 1,5 ms | 1,0 ms | 5 001,5 ms |

`threshold` et `detection_filter` comptent des alertes par fenêtre de secondes ; ils ne mesurent pas un délai entre deux paquets. Les règles Lua demandent que Suricata ait été compilé avec Lua et que `security.lua.allow-rules` ne soit pas désactivé. Zeek (déjà utilisé pour Modbus dans ce dépôt) mesure aussi ce délai avec `network_time()`, non testé ici.

Pas ajouté aux règles pour l'instant : le délai ne distingue pas OIDA de pyads. Il pourrait servir à séparer « connexion neuve puis arrêt immédiat » d'un poste TwinCAT XAE qui garde sa connexion ouverte, mais nous n'avons pas de capture XAE pour fixer le seuil.

Conclusion : le meilleur signe d'OIDA reste la séquence identification → lecture d'état → ordre dans une seule connexion (9999929). Elle signale aussi un script pyads qui fait la même chose, et c'est voulu : le comportement est dangereux quel que soit l'outil.

### 3. Pistes non analysées, et pourquoi

| Piste | Ce qu'elle détecterait | Pourquoi pas dans cette PR |
|-------|------------------------|----------------------------|
| Arrêt de plusieurs automates en rafale | `oida ads <plage> --set-state STOP` arrête plusieurs automates en parallèle depuis une seule source. Règle possible : `threshold` sur 9999928, par exemple 2 arrêts en 10 s depuis la même IP | le lab n'a qu'un automate simulé ; il faut plusieurs serveurs pour capturer le comportement réel avant de fixer un seuil |
| CONFIG / RECONFIG envoyé au port 851 | un changement de mode TwinCAT normal vise le service système (port AMS 10000) ; OIDA vise le runtime PLC (851). Ce serait un signe d'outil, octets 12..13 de l'en-tête | notre serveur simulé accepte tout. Il faut un vrai TwinCAT pour savoir si le runtime refuse ou exécute cet ordre, et ce qu'envoie TwinCAT XAE |
| Ordre vers l'état où l'automate est déjà | OIDA envoie STOP même si ReadState a répondu STOP ; un opérateur ne le fait pas | il faudrait un marqueur par état lu et par état demandé, donc une vingtaine de règles pour un cas rare et un indice faible |
| Étapes avant l'arrêt | découverte UDP 48899 (`--udp-discovery`), ajout de route (`--add-route`), énumération (`oida ads -e`) | ce sont d'autres commandes OIDA, à traiter dans leurs propres dossiers |
| Empreinte TCP (options SYN, fenêtre) | le système d'exploitation du poste source | elle désigne Linux, pas OIDA, et nos captures en loopback ne sont pas représentatives d'un vrai réseau |
| Secure ADS (TLS, port 8016) | — | trafic chiffré, rien à voir sans déchiffrement |

## En images

L'attaque : OIDA 1.0.6 lit l'automate simulé (état RUN), l'arrête, puis le relit (état STOP).

![oida ads --set-state STOP](img/oida_ads_set_state_stop.png)

La détection : Suricata 8.0.3 sur la capture de cette attaque. Les lignes `W:` sont des avertissements de l'installation Suricata de test, sans lien avec les règles. L'horodatage et la classification sont retirés des alertes pour la lisibilité.

![Suricata sur oida_ads_set_state_stop.pcap](img/suricata_ads_set_state_stop.png)

Le test complet : `make test-ads` rejoue les 14 captures et vérifie les SIDs obtenus.

![make test-ads](img/make_test_ads.png)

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
