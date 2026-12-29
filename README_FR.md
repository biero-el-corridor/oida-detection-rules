# OIDA Detection Rules — version française (section KNX)

> Version française de la section KNXnet/IP de [`README.md`](README.md).
> Les autres protocoles (S7comm, OPC UA, CoAP, EtherNet/IP) sont documentés en
> anglais dans `README.md` et dans leurs dossiers respectifs — leurs auteurs en
> sont responsables, cette version française ne couvre que le périmètre KNX.

## KNXnet/IP — OIDA `--gateway-scan` (TCP et UDP) et Nmap NSE

Trois empreintes KNXnet/IP, dossiers sous [`knx/`](knx/) :

| Empreinte | Dossier | SIDs | Transport |
| --- | --- | --- | --- |
| OIDA `--gateway-scan --tcp` | [`knx/oida-gateway-scan-tcp/`](knx/oida-gateway-scan-tcp/) | 9999960-9999969 | tunnel TCP/3671, balayage 255 adresses |
| OIDA `--gateway-scan --no-nat` (UDP) | [`knx/oida-gateway-scan-udp/`](knx/oida-gateway-scan-udp/) | 9999974-9999977 | tunnel UDP, lab bridge podman `knxlab`, port data éphémère |
| Nmap NSE `knx-gateway-discover`/`info` | [`knx/nmap-gateway-scan/`](knx/nmap-gateway-scan/) | 9999970-9999973 | 2 requêtes core UDP (SEARCH multicast + DESCRIPTION) |

Rev 3 (durcissement anti-FP) : le `content` de chaque règle inclut la longueur
totale exacte de la trame (CONNECT 00 1A, sonde 00 14, SEARCH/DESCRIPTION 00 0E),
ce qui élimine les faux positifs sur des payloads non-KNX commençant par les
mêmes octets.

Rev 2 (retour de revue) : ports libérés (`any any`, ancrage sur la signature
payload `06 10` + service, car KNXnet/IP peut tourner sur un port autre que
3671) ; les règles CONNECT (9999960, 9999974) passent en `noalert` (pose le xbit
sans logger d'alerte, une ouverture de flux seule étant un signal faible) ;
SEARCH conserve l'IP multicast 224.0.23.12 (fixée par la spec) mais port libre.
La règle 9999972 (sonde UDP vide) reste volontairement scopee sur 3671 : en
`any any` elle alerterait sur tout datagramme UDP vide du réseau.

Fenêtre de rafale de 600 s (9999962, 9999976) : justifiée par la durée mesurée
des scans — capture TCP = 1539 s (255 adresses avec timeouts), capture UDP =
304 s pour 30 adresses. Une fenêtre de 60 s raterait le balayage réel.

Validation : `make test-knx`, `make test-knx-nmap`, `make test-knx-udp` (rejeu
des captures de référence via le jeu global). Détails, dialogues client-serveur
et spécificités UDP dans les README de chaque dossier (chaque dossier a son
`README.md` en anglais et son `README_FR.md` en français).

Bonus SIEM : [`siem/wazuh/`](siem/wazuh/) contient 13 règles Wazuh/OpenSearch
(IDs 100101-100114, niveaux 5-12, mapping MITRE ATT&CK for ICS sur les
corrélations), raccrochées au pipeline Suricata natif de Wazuh, plus un lab
podman reproductible (`lab/run_lab.sh`) qui a validé les 13 règles de bout en
bout sur Wazuh manager + agent 4.14.12.

## Couverture KNX (extrait de la table du README principal)

| Protocole | Dossier | Commande empreintée | Statut |
| --- | --- | --- | --- |
| KNXnet/IP | [`knx/`](knx/) → [`oida-gateway-scan-tcp/`](knx/oida-gateway-scan-tcp/), [`oida-gateway-scan-udp/`](knx/oida-gateway-scan-udp/), [`nmap-gateway-scan/`](knx/nmap-gateway-scan/) | `oida knx <IP> -p 3671 --gateway-scan --tcp` et `--no-nat` (UDP, lab bridge) ; Nmap NSE `knx-gateway-discover`/`knx-gateway-info` | règles + captures de référence |

## Plages de SIDs KNX (conventions du dépôt)

- KNXnet/IP (OIDA TCP) : `9999960`–`9999969`
- KNXnet/IP (Nmap NSE) : `9999970`–`9999973`
- KNXnet/IP (OIDA UDP) : `9999974`–`9999977`

Le jeu global [`oida_detection.rules`](oida_detection.rules) contient 46 règles :
31 des autres protocoles + 15 KNXnet/IP (7 OIDA TCP + 4 Nmap NSE + 4 OIDA UDP).
