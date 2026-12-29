# KNXnet/IP - empreinte Nmap NSE (`knx-gateway-discover`, `knx-gateway-info`)

Contenu de détection pour les **scripts NSE standard** de Nmap 7.95
(`/usr/share/nmap/scripts/`), exécutés contre le mock KNXnet/IP OIDA
(Calimero) sur 127.0.0.1:3671 :

```bash
nmap -n -Pn -sU -p 3671 --script knx-gateway-info 127.0.0.1
# multicast forcé via lo pour garder une capture EN10MB lisible par Suricata :
sudo ip route replace 224.0.23.12/32 dev lo
nmap -n -Pn -e lo --script knx-gateway-discover 127.0.0.1
sudo ip route del 224.0.23.12/32 dev lo
```

Les deux scripts fabriquent leur requête avec la même fonction utilitaire (`knx.query()`
dans `knx.lua`), qui produit toujours une trame KNXnet/IP de **14 octets**.
Anatomie de l'en-tête KNXnet/IP (6 octets, identique à toute trame KNXnet/IP) :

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

La capture de référence : `nmap_knx_nse.pcapng` (4 paquets, sur `lo`,
linktype EN10MB). Sorties nmap : `nmap_knx_nse_info.txt`,
`nmap_knx_nse_discover.txt`.

## Dialogue client-serveur

Les deux scripts NSE forment un **dialogue client-serveur** entre Nmap et la
passerelle KNXnet/IP, **sans tunnel** : les deux envoient de simples requêtes
core en UDP. Dans ce lab, le mock (netns du conteneur podman) n'a pas répondu,
la capture ne contient donc que le côté client - les réponses sont montrées en
pointillés pour référence.

```mermaid
sequenceDiagram
    autonumber
    participant N as Nmap (scripts NSE)
    participant G as Passerelle KNXnet/IP

    Note over N,G: Préambule du balayage de ports UDP (-sU -p 3671)
    N->>G: sondes UDP vides -> port 3671 (x2)

    Note over N,G: knx-gateway-info (règle de port 3671/udp)
    N->>G: DESCRIPTION_REQUEST 06 10 02 03 00 0E 08 01 <ip> <port> UDP/3671
    G-->>N: DESCRIPTION_RESPONSE (0x0204) nom, adresse KNX, serie, MAC, services

    Note over N,G: knx-gateway-discover (script de pré-scan, multicast)
    N->>G: SEARCH_REQUEST 06 10 02 01 00 0E 08 01 <ip> <port> UDP -> 224.0.23.12:3671
    G-->>N: SEARCH_RESPONSE (0x0202) de chaque passerelle
```

## Trames observées

```text
127.0.0.1.56960 > 127.0.0.1.3671  UDP len 0     <- sonde UDP vide nmap (-sU)
127.0.0.1.56962 > 127.0.0.1.3671  UDP len 0     <- sonde UDP vide nmap (-sU)
127.0.0.1.41102 > 127.0.0.1.3671  UDP len 14    <- 06 10 02 03 00 0E 08 01 7F 00 00 01 A0 8E
10.188.58.50.60110 > 224.0.23.12.3671 UDP len 14 <- 06 10 02 01 00 0E 08 01 7F 00 00 01 CA A0
```

- `knx-gateway-info` a une règle de port UDP (3671/udp `efcp`) ; son action hérite
  du socket **UDP**, la DESCRIPTION_REQUEST (0x0203) part donc en UDP/3671,
  pas en TCP.
- `knx-gateway-discover` est un script de pré-scan (root requis) : il envoie une
  SEARCH_REQUEST (0x0201) vers le groupe multicast 224.0.23.12:3671.
- Le mock n'a répondu à aucune des deux requêtes dans ce lab (netns du
  conteneur podman, multicast non publié) : la capture ne contient que les
  requêtes - c'est ce que les règles détectent.
- La SEARCH_REQUEST multicast quitte normalement par l'interface externe
  (radiotap/SLL2, non relisible par Suricata 7 hors ligne) ; la route ponctuelle
  `224.0.23.12/32 dev lo` la force sur `lo` (EN10MB) pour la capture.

## Règles

Rev 3 : content ancré sur service + longueur exacte de trame (anti-FP).
Rev 2 (retour de revue) : ports libérés (`any any`) sur 9999970/9999971/9999973 ;
9999972 reste scopee sur 3671 volontairement (sinon alerte sur tout datagramme UDP
vide du réseau). SEARCH conserve l'IP multicast 224.0.23.12, port libre.


| SID | Correspondance | Priorité | Alertes sur la capture de référence |
| --- | --- | --- | --- |
| `9999970` | SEARCH_REQUEST `06 10 02 01 00 0E` + `08 01` @6 vers 224.0.23.12:3671 ; pose `xbits knx_nmap_search` | 3 | 1 |
| `9999971` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` + `08 01` @6 en UDP/3671 ; pose `xbits knx_nmap_desc` | 3 | 1 |
| `9999972` | datagramme UDP vide vers le port 3671 (`dsize:0`) - préambule `nmap -sU` | 4 | 2 |
| `9999973` | >= 2 requêtes KNX de découverte depuis une même source en 60 s (SEARCH + DESCRIPTION) | 1 | 0 sur la capture `lo` (voir ci-dessous) |

Validation (Suricata 7.0.10, rejeu hors ligne) :

```bash
suricata -r knx/nmap-gateway-scan/nmap_knx_nse.pcapng \
  -S knx/nmap-gateway-scan/nmap_knx_nse.rules \
  -l /tmp/suri-nmap --runmode single -k none
grep -o '999997.' /tmp/suri-nmap/eve.json | sort | uniq -c
```

Obtenu : `9999970` x1, `9999971` x1, `9999972` x2. `9999973` ne tire pas sur
cette capture car les deux requêtes Nmap partent avec des IP source différentes
(127.0.0.1 pour la requête unicast, 10.188.58.50 pour le multicast). Sur un vrai
réseau, le scanner a une seule IP et la corrélation tire ; vérifié sur une
capture synthétique même source (`9999973` x1).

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
- Sans la route multicast `dev lo`, la SEARCH_REQUEST part sur l'interface `wlo1` et ne
  peut pas être relue par Suricata 7 hors ligne.
- Le balayage TCP par défaut de Nmap a tourné en parallèle du pré-scan (1000 ports) ;
  il est filtré hors de la capture par `tcpdump ... port 3671`.
