# KNXnet/IP - empreinte Nmap NSE (`knx-gateway-discover`, `knx-gateway-info`)

Version française. English version: [`README.md`](README.md).

Contenu de détection pour les **scripts NSE standard** de Nmap 7.95
(`/usr/share/nmap/scripts/`), exécutés depuis un conteneur attaquant sur le
bridge podman `knxlab` contre le mock KNXnet/IP OIDA (Calimero) en `10.99.0.2` :

```bash
# mock : 10.99.0.2, attaquant : 10.99.0.9, même réseau podman knxlab
# montage du bridge : voir ../oida-gateway-scan-udp/
nmap -n -Pn -sU -p 3671 \
  --script knx-gateway-discover,knx-gateway-info 10.99.0.2
```

Les deux scripts fabriquent leur requête avec la même fonction utilitaire
(`knx.query()` dans `knx.lua`), qui produit toujours une trame KNXnet/IP de
**14 octets**. Anatomie de l'en-tête KNXnet/IP (6 octets, identique à toute
trame KNXnet/IP) :

```text
offset  octets        champ
──────  ─────────────  ──────────────────────────────────────────────
0       06            longueur de l'en-tête : 6 octets
1       10            version du protocole : 0x10 = version 1.0
2-3     <service:2>   type de service 16 bits : octet haut = famille (02 = core),
                      octet bas = service (01 = SEARCH_REQUEST, 03 = DESCRIPTION_REQUEST)
4-5     00 0E         longueur totale : 14 octets (taille fixe de la spec pour ces requêtes)
6       08            longueur de la structure HPAI : 8 octets
7       01            protocole hôte de la HPAI : 0x01 = UDP
8-11    <ip src:4>    adresse IP du client inscrite dans la HPAI
12-13   <port src:2>  port du client inscrit dans la HPAI
```

Capture de référence : `nmap_knx_nse.pcapng` (6 paquets sur l'`eth0` du
conteneur attaquant, linktype EN10MB), avec les requêtes **et les réponses de
la passerelle**. Sorties nmap : `nmap_knx_nse_info.txt` et
`nmap_knx_nse_discover.txt`, extraites de la même exécution.

## Dialogue client-serveur

Les deux scripts NSE forment un **dialogue client-serveur** entre Nmap et la
passerelle KNXnet/IP, **sans tunnel** : les deux envoient de simples requêtes
core en UDP. Dans ce lab, le mock répond aux deux requêtes.

```mermaid
sequenceDiagram
    autonumber
    participant N as Nmap (scripts NSE)
    participant G as Passerelle KNXnet/IP

    Note over N,G: knx-gateway-discover (script de pré-scan, multicast)
    N->>G: SEARCH_REQUEST 06 10 02 01 00 0E 08 01 <ip> <port> UDP -> 224.0.23.12:3671
    G->>N: SEARCH_RESPONSE (0x0202) nom, adresse KNX, serie, MAC, services

    Note over N,G: Préambule du balayage de ports UDP (-sU -p 3671)
    N->>G: sondes UDP vides -> port 3671 (x2)

    Note over N,G: knx-gateway-info (règle de port 3671/udp)
    N->>G: DESCRIPTION_REQUEST 06 10 02 03 00 0E 08 01 <ip> <port> UDP/3671
    G->>N: DESCRIPTION_RESPONSE (0x0204) nom, adresse KNX, serie, MAC, services
```

## Trames observées

```text
10.99.0.9.34966 > 224.0.23.12.3671  UDP len 14  <- SEARCH_REQUEST 06 10 02 01 00 0E 08 01 ...
10.99.0.2.3671 > 10.99.0.9.38613    UDP len 78  <- SEARCH_RESPONSE 06 10 02 02 ...
10.99.0.9.45812 > 10.99.0.2.3671    UDP len 0   <- sonde UDP vide nmap (-sU)
10.99.0.9.45814 > 10.99.0.2.3671    UDP len 0   <- sonde UDP vide nmap (-sU)
10.99.0.9.45736 > 10.99.0.2.3671    UDP len 14  <- DESCRIPTION_REQUEST 06 10 02 03 00 0E 08 01 ...
10.99.0.2.3671 > 10.99.0.9.45736    UDP len 136 <- DESCRIPTION_RESPONSE 06 10 02 04 ...
```

- `knx-gateway-info` a une règle de port UDP (3671/udp `efcp`) ; son action
  hérite du socket **UDP**, la DESCRIPTION_REQUEST (0x0203) part donc en
  UDP/3671, pas en TCP.
- `knx-gateway-discover` est un script de pré-scan (root requis) : il envoie
  une SEARCH_REQUEST (0x0201) vers le groupe multicast 224.0.23.12:3671.
- Les deux requêtes partent de la même IP attaquante, `10.99.0.9`. C'est
  nécessaire pour la corrélation même source 9999973.
- La capture est faite sur l'`eth0` du conteneur (EN10MB), pas sur `any`
  (LINUX_SLL2, non relisible par Suricata 7 hors ligne).

## Règles

Rev 3 : content ancré sur service + longueur exacte de trame (anti-FP).
Rev 2 (retour de revue) : ports libérés (`any any`) sur 9999970/9999971/9999973 ;
9999972 reste scopee sur 3671 volontairement (sinon alerte sur tout datagramme
UDP vide du réseau). SEARCH conserve l'IP multicast 224.0.23.12, port libre.

| SID | Correspondance | Priorité | Alertes sur la capture de référence |
| --- | --- | --- | --- |
| `9999970` | SEARCH_REQUEST `06 10 02 01 00 0E` + `08 01` @6 vers 224.0.23.12:3671 ; pose `xbits knx_nmap_search` | 3 | 1 |
| `9999971` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` + `08 01` @6 en UDP/3671 ; pose `xbits knx_nmap_desc` | 3 | 1 |
| `9999972` | datagramme UDP vide vers le port 3671 (`dsize:0`) - préambule `nmap -sU` | 4 | 2 |
| `9999973` | >= 2 requêtes KNX de découverte depuis une même source en 60 s (SEARCH + DESCRIPTION) | 1 | 1 |

Validation (Suricata 7.0.10, rejeu hors ligne) :

```bash
cat knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.rules \
  knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.rules \
  knx/nmap-gateway-scan/nmap_knx_nse.rules > /tmp/oida-knx.rules
rm -rf /tmp/suri-nmap && mkdir -p /tmp/suri-nmap
suricata -r knx/nmap-gateway-scan/nmap_knx_nse.pcapng \
  -S /tmp/oida-knx.rules \
  -l /tmp/suri-nmap --runmode single -k none
grep -oE '99999(6[0-9]|7[0-9])' /tmp/suri-nmap/eve.json | sort | uniq -c
```

Obtenu avec le jeu KNX complet : `9999963` x1, `9999965` x1, `9999970` x1,
`9999971` x1, `9999972` x2, `9999973` x1. Les quatre règles Nmap tirent ;
9999963 et 9999965 sont des déclenchements croisés des règles génériques OIDA
(voir Faux positifs). SEARCH et DESCRIPTION partagent l'IP source `10.99.0.9` :
le seuil `by_src` atteint donc deux requêtes en 60 secondes. Les réponses de la
passerelle ne matchent pas les règles de requêtes (`flow:to_server`).

Note de syntaxe Suricata : en UDP, les règles `xbits` exigent `flow:to_server`
et n'acceptent que `track ip_pair` (`by_src` + `to_server` = erreur de parse),
d'où une corrélation par `threshold` sur `by_src` plutôt que deux xbits.

## Faux positifs

- La forme `00 0E 08 01` est la taille **fixée par la spec** pour
  SEARCH/DESCRIPTION_REQUEST : la capture OIDA de la PR 1 déclenche elle-même
  `9999971` (sa requête description a la même forme), et réciproquement la
  capture Nmap déclenche aussi `9999963`/`9999965` de la PR 1. Les règles
  "trame complète" ne font qu'éliminer les variantes malformées, elles ne
  séparent pas les outils à elles seules.
- La valeur spécifique de Nmap est **comportementale** : `9999972` (sondes
  `-sU` vides vers 3671) + requêtes de découverte **sans CONNECT/tunnel** +
  corrélation même source `9999973` (priorité 1).
- `9999972` seule est faible : elle tire sur tout balayage de ports UDP de 3671.

## Correspondance ATT&CK for ICS

[`attack_navigator_layer.json`](attack_navigator_layer.json) (matrice ICS,
tactique Discovery TA0102) : T0846 (Remote System Discovery), T0846.003
(Multicast Discovery), T0888 (Remote System Information Discovery).

## Notes de lab

- `knx-gateway-discover` est un script de pré-scan : sans root, il ne fait
  silencieusement rien ; `knx-gateway-info` exige un balayage `-sU` pour
  correspondre à sa règle de port UDP.
- Exécuter les deux scripts depuis la même IP attaquante. Des IP sources
  différentes pour l'unicast et le multicast empêchent la corrélation `by_src`
  9999973 de tirer.
- Sur le bridge podman, le multicast fonctionne sans ajouter de route sur `lo`.
  Capturer sur l'`eth0` du conteneur pour garder un pcapng EN10MB relisible
  hors ligne.
