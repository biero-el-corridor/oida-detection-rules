# KNXnet/IP - empreinte OIDA `--gateway-scan`

Contenu de détection pour le balayage de passerelles effectué par OIDA :

```bash
oida knx 127.0.0.1 -p 3671 --gateway-scan --tcp
```

Référence : OIDA 1.0.6 (`oida-ics[knx]`, xknx), contre le mock KNXnet/IP OIDA
(Calimero) sur 127.0.0.1:3671, avec les BCU émulés 1.1.1 à 1.1.5 et 1.1.10.
Capture de référence : `oida_knx_gateway_scan.pcapng` (3256 paquets, capturés
sur `lo`, linktype EN10MB afin que Suricata puisse la relire hors ligne).

Périmètre de la capture : OIDA envoie aussi des SEARCH_REQUEST_EXTENDED et
SEARCH_REQUEST multicast pendant la découverte, mais ils partent par une autre
interface et ne figurent pas dans ce pcap `lo`. La séquence ci-dessous décrit
le comportement de la commande.

Capture complémentaire de découverte : `oida_knx_tcp_discovery.pcapng` (10
paquets UDP sur l'`eth0` du conteneur attaquant, EN10MB) et
`oida_knx_tcp_discovery.txt`. Elle a été enregistrée sur `knxlab` avec
`oida knx 10.99.0.2 -p 3671 --gateway-scan --tcp -r 1.1.1-1.1.1 --timeout 2`
(attaquant 10.99.0.10, mock 10.99.0.2). Elle contient les deux types de
requêtes multicast, DESCRIPTION_REQUEST et les réponses de la passerelle.

Pour la surface de commande complète d'`oida knx`, voir la carte des
capacités du protocole dans [`../README.md`](../README.md). Cette page ne
couvre que l'empreinte `--gateway-scan` et ses règles Suricata.

## Ce que fait `--gateway-scan`

1. Ouvre un **tunnel TCP** KNXnet/IP vers la passerelle : `CONNECT_REQUEST`
   (0x0205), `CONNECT_RESPONSE` (0x0206), puis les keepalives
   `CONNECTIONSTATE` (0x0207/0x0208).
2. Balaye **255 adresses individuelles** (1.1.1 à 1.1.255) à travers le tunnel :
   un `TUNNELING_REQUEST` (0x0420) par adresse, portant une trame cEMI
   `L_Data.req` avec l'APCI `0x0080` (`A_DeviceDescriptor_Read`).
3. Interroge la passerelle elle-même avec `DESCRIPTION_REQUEST` (0x0203) :
   nom, adresse MAC, numéro de série, adresse KNX, services supportés.
4. Cherche les passerelles KNX/IP par **multicast** :
   `SEARCH_REQUEST_EXTENDED` (0x020B) et `SEARCH_REQUEST` (0x0201) vers
   224.0.23.12:3671.

KNX n'a ni chiffrement ni authentification : chaque trame est en clair, le
comportement complet est donc visible sur le fil.

## Dialogue client-serveur

`--gateway-scan` est un **dialogue client-serveur** entre OIDA (le client) et
la passerelle KNXnet/IP (le serveur), en quatre phases. La passerelle accuse
chaque requête, l'échange est donc totalement déterministe :

1. **Infos passerelle** : `DESCRIPTION_REQUEST` en unicast pour apprendre nom,
   MAC, n° de série et services supportés.
2. **Découverte des passerelles** : `SEARCH_REQUEST` en multicast pour que
   chaque passerelle du segment réponde.
3. **Ouverture du tunnel** : `CONNECT_REQUEST`/`CONNECT_RESPONSE` en TCP/3671,
   puis keepalives `CONNECTIONSTATE`.
4. **Balayage du bus** : un `TUNNELING_REQUEST` par adresse individuelle,
   chacun accusé par un `TUNNELING_ACK`.

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA (--gateway-scan --tcp)
    participant G as Passerelle KNXnet/IP

    Note over O,G: 1. Infos passerelle (UDP/3671)
    O->>G: DESCRIPTION_REQUEST (0x0203)
    G-->>O: DESCRIPTION_RESPONSE (0x0204) nom, MAC, serie, services

    Note over O,G: 2. Découverte des passerelles (UDP multicast)
    O->>G: SEARCH_REQUEST_EXTENDED (0x020B) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE_EXTENDED (0x020C)
    O->>G: SEARCH_REQUEST (0x0201) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE (0x0202)

    Note over O,G: 3. Tunnel TCP sur le port 3671
    O->>G: CONNECT_REQUEST (0x0205)
    G-->>O: CONNECT_RESPONSE (0x0206) id de canal
    O->>G: CONNECTIONSTATE_REQUEST (0x0207)
    G-->>O: CONNECTIONSTATE_RESPONSE (0x0208)

    Note over O,G: 4. Balayage du bus, une sonde par adresse
    loop 1.1.1 à 1.1.255
        O->>G: TUNNELING_REQUEST (0x0420) cEMI L_Data.req APCI 0x0080
        G-->>O: TUNNELING_ACK (0x0421)
    end
```

## Séquence de trames observée

### Anatomie de l'en-tête KNXnet/IP (6 octets, toujours identique)

```text
offset  octets   champ
──────  ───────  ─────────────────────────────────────────────────────
0       06       longueur de l'en-tête : 6 octets (champ auto-descriptif)
1       10       version du protocole : 0x10 = version 1.0 (nibbles 1 et 0)
2-3     xx xx    type de service (16 bits) : octet haut = famille, octet bas = service
4-5     xx xx    longueur totale de la trame, en-tête compris (16 bits, big-endian)
```

Familles de services (octet haut du type de service) : `02 xx` = **core**
(découverte, description, connexion), `03 xx` = gestion des appareils,
`04 xx` = tunneling (transport du bus), `05 xx` = routage. Exemples :
`02 01` SEARCH_REQUEST, `02 03` DESCRIPTION_REQUEST, `02 05` CONNECT_REQUEST,
`04 20` TUNNELING_REQUEST.

| Service | Code | Rôle |
| --- | --- | --- |
| SEARCH_REQUEST | `0x0201` | découverte des passerelles, UDP multicast 224.0.23.12:3671 |
| DESCRIPTION_REQUEST | `0x0203` | informations sur la passerelle (UDP unicast dans cette capture) |
| CONNECT_REQUEST | `0x0205` | ouverture du tunnel TCP |
| CONNECTIONSTATE_REQ/RESP | `0x0207`/`0x0208` | keepalive du tunnel |
| TUNNELING_REQUEST | `0x0420` | une par adresse balayée (sonde de scan) |
| TUNNELING_ACK | `0x0421` | accusé de réception de chaque requête |

Sonde de scan (`flow:to_server`, TCP/3671), octets depuis le début de la trame
KNXnet/IP :

```text
06 10 04 20              en-tête KNXnet/IP, service TUNNELING_REQUEST
04 <canal> <seq> 00       en-tête de tunneling (4 octets), puis cEMI :
11 00 B0 60              offset 10 : cEMI L_Data.req (0x11), drapeaux 0xB060
60 11 01 11 <NN>         corps du cEMI : contrôle 0x60, src 1.1.1, dst 1.1.<NN> (balayée)
00 80                    offset 18 : APCI 0x0080 A_DeviceDescriptor_Read
```

## Règles

| SID | Correspondance | Priorité | Alertes sur la capture de référence |
| --- | --- | --- | --- |
| `9999960` | CONNECT_REQUEST `06 10 02 05 00 1A`, port libre ; `noalert` (xbit seul) ; pose `xbits knx_tcp_connect` | 3 | 0 (noalert) |
| `9999961` | sonde de scan : TUNNELING_REQUEST `06 10 04 20 00 14`, cEMI `11 00 B0 60`, APCI `00 80`, port libre ; pose `xbits knx_scan_probe` | 3 | 261 |
| `9999962` | même sonde avec `threshold` : >= 20 sondes en 600 s depuis une source | 2 | 3 |
| `9999963` | SEARCH_REQUEST `06 10 02 01 00 0E` vers 224.0.23.12, port libre (UDP multicast) ; pose `xbits knx_search` | 3 | absent de la capture `lo` |
| `9999966` | SEARCH_REQUEST_EXTENDED `06 10 02 0B 00 14` + HPAI `08 01` + SRP `06 04 01 02 06 07`, multicast, port libre | 3 | 0 sur le pcap `lo` ; 1 sur les pcaps de découverte UDP et TCP |
| `9999964` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` TCP, port libre | 3 | 0 (cette capture utilise l'UDP) |
| `9999965` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` UDP, port libre | 3 | 1 |
| `9999969` | corrélation : `knx_tcp_connect` ET `knx_scan_probe` pour la même paire IP, limitée à 1 alerte / 60 s | 1 | 26 |

Validation (Suricata 7.0.10, rejeu hors ligne de la capture de référence) :

```bash
cat knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.rules \
  knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.rules \
  knx/nmap-gateway-scan/nmap_knx_nse.rules > /tmp/oida-knx.rules
rm -rf /tmp/suri-knx && mkdir -p /tmp/suri-knx
suricata -r knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.pcapng \
  -S /tmp/oida-knx.rules \
  -l /tmp/suri-knx --runmode single -k none
grep -oE '99999(6[0-9]|7[0-9])' /tmp/suri-knx/eve.json | sort | uniq -c
```

Obtenu (règles actuelles, jeu KNX complet) : `9999961` x261,
`9999962` x3, `9999965` x1, `9999969` x26, plus la règle Nmap `9999971` x1
(même forme de DESCRIPTION_REQUEST). `9999960` ne logge plus (noalert, xbit
seul). Les compteurs sont élevés parce qu'une capture sur `lo` contient les
deux sens de chaque paquet. La corrélation 9999969 est limitée à 1 alerte /
60 s par paire IP : 26 alertes sur les 1539 s de capture. La fenêtre de 600 s
sur `9999962` est justifiée par la durée mesurée du scan (255 adresses balayées
avec leurs timeouts), donc une fenêtre de 60 s raterait le balayage réel.

## Validation de la capture complémentaire

`make test-knx-discovery` rejoue la capture `eth0` de 10 paquets avec le jeu
global. Obtenu : `9999963` x1, `9999965` x1, `9999966` x1, `9999970` x1,
`9999971` x1, `9999973` x1. Cette capture prouve les deux types de requêtes
multicast en mode TCP et exerce la nouvelle règle 9999966.

## Faux positifs

- Les outils d'ingénierie (ETS) envoient aussi des SEARCH_REQUEST et des
  DESCRIPTION_REQUEST ; les règles atomiques multicast/description seules sont
  des signaux faibles.
- La valeur de l'empreinte est la **combinaison** : un tunnel TCP plus des
  centaines de DeviceDescriptorRead vers des adresses balayées (9999962) et
  l'alerte corrélée 9999969. Une lecture unique par un IHM n'atteint pas le
  seuil.
- `9999963` ne tire que si la capture inclut une vraie interface
  (`tcpdump -i <interface>`, pas `-i lo`) : le multicast part sur l'interface
  externe.

## Correspondance ATT&CK for ICS

[`attack_navigator_layer.json`](attack_navigator_layer.json) est une couche
MITRE ATT&CK Navigator prête à importer (matrice ICS) :

| Technique | Pourquoi |
| --- | --- |
| T0840 Network Connection Enumeration | le tunnel et le balayage du bus cartographient les communications |
| T0846 Remote System Discovery | balayage DeviceDescriptorRead sur 1.1.1-1.1.255 |
| T0846.003 Multicast Discovery | SEARCH_REQUEST_EXTENDED et SEARCH_REQUEST vers 224.0.23.12:3671 |
| T0888 Remote System Information Discovery | DESCRIPTION_REQUEST en UDP (nom, MAC, série, services) |

Les requêtes multicast partent par une autre interface et ne figurent pas
dans le pcap TCP sur `lo`. Elles sont présentes dans la capture TCP
complémentaire de découverte et dans la capture UDP sur `eth0`. La règle 9999963
est absente du pcap TCP principal ; la règle 9999966 tire une fois sur chacun
des deux pcaps de découverte.

## Notes de lab (échecs conservés comme preuves de travail)

- Le tunneling UDP vers 127.0.0.1 est refusé par la cible (« retry with --tcp ») ;
  `--tcp` fonctionne. Pourquoi : en UDP il n'y a pas de connexion, la
  passerelle doit renvoyer ses réponses à l'adresse inscrite dans le champ
  HPAI de la requête, et sur loopback cette adresse (127.0.0.1) n'est jamais
  une adresse distante valide : la passerelle refuse donc le tunnel. En TCP,
  c'est la connexion elle-même qui porte l'adresse du client, aucun champ du
  payload n'a besoin d'être routable.
- `xknx` doit être installé d'abord (`pip install "oida-ics[knx]"`), sinon OIDA
  s'interrompt avec « xknx library required ».
- Une première capture sur `any` (LINUX_SLL2, linktype 276) ne peut pas être
  relue par Suricata 7 hors ligne (« datalink type 276 not supported ») ;
  recapture sur `-i lo` (EN10MB).
- Un premier fichier de capture, écrasé par des essais ratés, ne contenait que
  5 paquets UDP ; il a été retiré du dépôt.

## Perspectives

Le refus de l'UDP vient du loopback, pas d'une limite du protocole KNXnet/IP.
Plusieurs labs permettraient de valider le tunneling UDP de bout en bout :

- **Deux conteneurs sur un bridge dédié** (par exemple
  `podman network create knxlab`) : le mock dans l'un, OIDA dans l'autre.
  Le tunnel UDP passe alors par de vraies adresses IP routables, le champ HPAI
  est valide.
- **Deux VM sur un réseau privé** (VirtualBox, incus) : même principe.
- **Un vrai routeur KNX/IP** (par exemple Siemens N146 ou MDT SCN-IP100)
  sur un segment Ethernet dédié, avec un poste d'ingénierie sous ETS.
- **Un Raspberry Pi équipé d'une interface KNX IP**, servant de passerelle
  sur le bus réel.
- **En local sans conteneur** : lancer le mock sur l'adresse réelle de
  l'interface (par exemple celle de `wlo1`) et tester
  `oida knx <ip-de-wlo1> --gateway-scan --no-nat`, pour que le champ HPAI
  contienne une adresse routable au lieu de 127.0.0.1.

Dans chacun de ces cas, refaire la capture sur l'interface concernée et
rejouer les règles : le SID 9999963 (SEARCH_REQUEST multicast), absent de notre
capture `lo`, devrait enfin apparaître.

## Méthode de comptage

Les alertes sont comptées dans `eve.json` (champ `signature_id`) après
`make test-knx` avec le jeu global. Sur `lo`, chaque paquet est vu dans les
deux sens : ne pas additionner les directions. Les trames 0420 gateway->client
(indications bus, cEMI 2E) ne matchent pas la règle de sonde client (cEMI 11).
