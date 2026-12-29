# KNXnet/IP - OIDA `--gateway-scan` en tunnel UDP (lab bridge dédié)

Variante **UDP** de l'empreinte `oida knx --gateway-scan` de
[`../oida-gateway-scan-tcp/`](../oida-gateway-scan-tcp/) (qui utilisait `--tcp` sur loopback).

```bash
oida knx 10.99.0.2 -p 3671 --no-nat --gateway-scan -r 1.1.1-1.1.30
```

## Pourquoi un lab dédié

Sur `127.0.0.1`, le tunnel UDP est refusé : en UDP il n'y a pas de connexion,
la passerelle renvoie ses réponses à l'adresse inscrite dans le champ HPAI de
la requête, et `127.0.0.1` n'est jamais une adresse distante valide. En TCP,
c'est la connexion elle-même qui porte l'adresse du client, d'où le `--tcp`.

Le lab qui marche : un **bridge podman dédié** (`knxlab`, 10.99.0.0/24), le mock
Calimero en conteneur avec IP fixe (10.99.0.2), et OIDA lancé depuis un second
conteneur du même réseau avec `--no-nat` : le HPAI contient alors une adresse
routable (10.99.0.9), la passerelle accepte le tunnel UDP. Résultat : le scan
trouve les 25 devices émulés (1.1.1 à 1.1.30 balayées).

```bash
podman network create knxlab --subnet 10.99.0.0/24
podman run -d --name knx-udp-lab --network knxlab --ip 10.99.0.2 \
  -v ~/oida/docker/mocks/services/knx/server-config.xml:/config/server-config.xml:ro \
  -v ~/oida/docker/mocks/services/knx/datapoints.xml:/config/datapoints.xml:ro \
  calimeroproject/knxserver:latest /config/server-config.xml
# attaquant (conteneur python:3.13, venv OIDA monté, tcpdump pour la capture) :
podman run --rm --network knxlab --cap-add NET_RAW \
  -v /home/yfa/venv-oida:/home/yfa/venv-oida:ro -v <sortie>:/out \
  docker.io/library/python:3.13-slim sh -c 'apt-get install -y tcpdump && \
  export PYTHONPATH=/home/yfa/venv-oida/lib/python3.13/site-packages && \
  tcpdump -i eth0 port 3671 -w /out/oida_knx_gateway_scan_udp.pcapng & \
  python3 -u -m oida knx 10.99.0.2 -p 3671 --no-nat --gateway-scan -r 1.1.1-1.1.30'
```

Capture de référence : `oida_knx_gateway_scan_udp.pcapng` (764 paquets, `eth0` du
conteneur, linktype EN10MB donc relisible par Suricata 7 hors ligne). Sortie
OIDA : `oida_knx_udp_scan.txt`.

## Dialogue client-serveur (UDP)

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA (10.99.0.9, --no-nat, UDP)
    participant G as Passerelle Calimero (10.99.0.2:3671)

    Note over O,G: 1. Découverte (UDP)
    O->>G: SEARCH_REQUEST (0x0201) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE (0x0202)
    O->>G: DESCRIPTION_REQUEST (0x0203) UDP/3671
    G-->>O: DESCRIPTION_RESPONSE (0x0204)

    Note over O,G: 2. Tunnel UDP (port 3671)
    O->>G: CONNECT_REQUEST (0x0205)
    G-->>O: CONNECT_RESPONSE (0x0206) + port data (ephemere, ici 33484)
    O->>G: CONNECTIONSTATE_REQUEST (0x0207)
    G-->>O: CONNECTIONSTATE_RESPONSE (0x0208)

    Note over O,G: 3. Balayage du bus via le port data
    loop 1.1.1 à 1.1.30
        G-->>O: TUNNELING_REQUEST (0x0420) cEMI 2e 00 B0 60 APCI 0x0080
        G-->>O: TUNNELING_ACK (0x0421)
    end
    O->>G: DISCONNECT_REQUEST (0x020b)
```

## Règles (SIDs 9999974-9999977)

| SID | Correspondance | Priorité | Alertes sur la capture |
| --- | --- | --- | --- |
| `9999974` | CONNECT_REQUEST `06 10 02 05` UDP, port libre, `flow:to_server` ; `noalert` (xbit seul) ; pose `xbits knx_udp_connect` | 3 | 0 (noalert) |
| `9999975` | sonde TUNNELING_REQUEST `06 10 04 20` + cEMI `2E 00 B0 60` @10 + APCI `00 80` @18, tout port UDP, `flow:to_client` ; pose `xbits knx_udp_probe` | 3 | 53 |
| `9999976` | même sonde avec `threshold` : >= 20 sondes en 600 s depuis une source | 2 | 1 |
| `9999977` | corrélation : `knx_udp_connect` ET `knx_udp_probe` sur la même paire IP, 1 alerte / 60 s | 1 | 2 |

Spécificités UDP observées : le port data du tunnel est éphémère (ici 33484), donc
les sondes sont matchées sur tout port UDP ; en tunnel UDP les TUNNELING_REQUEST
apparaissent côté client en `to_client` ; le cEMI de la sonde est `2E 00 B0 60`
(`11 00 B0 60` en TCP).

Validation (Suricata 7.0.10, hors ligne) :

```bash
suricata -r knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.pcapng \
  -S knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.rules \
  -l /tmp/suri-udp --runmode single -k none
grep -o '999997.' /tmp/suri-udp/eve.json | sort | uniq -c
```

Obtenu (rev 2, jeu global `make test-knx-udp`) : `9999975` x53, `9999976` x1,
`9999977` x2. `9999974` ne logge plus (noalert, xbit seul). Les règles
génériques de la PR 1 tirent aussi sur cette capture : `9999963` (SEARCH_REQUEST
multicast, enfin présent car capturé sur eth0) et `9999965` (DESCRIPTION_REQUEST
UDP).

La fenêtre de 600 s sur `9999976` est justifiée par la durée mesurée : cette
capture dure 304 s pour seulement 30 adresses balayées ; le scan TCP complet
(255 adresses) dure 1539 s. Une fenêtre de 60 s raterait le balayage réel.

## Faux positifs

- En UDP, tout le trafic du tunnel (y compris les réponses du bus) passe par
  des ports éphémères : ne pas filtrer sur le port 3671 pour les sondes 0420.
- ETS et les IHM envoient aussi SEARCH/DESCRIPTION en UDP ; la combinaison
  CONNECT + rafale de sondes (9999977) reste le signal fort.

Méthode de comptage : alertes comptées dans `eve.json` (champ `signature_id`) après `make test-knx*` avec le jeu global. Sur `lo`, chaque paquet est vu dans les deux sens : ne pas additionner les directions. Les trames 0420 gateway->client (indications bus, cEMI 2E) ne matchent pas la règle de sonde client (cEMI 11).

## MITRE ATT&CK ICS

[`attack_navigator_layer.json`](attack_navigator_layer.json) (matrice ICS,
tactique Discovery) : T0840 (ouverture du tunnel UDP + balayage du bus), T0846
(balayage DeviceDescriptorRead des adresses 1.1.1-1.1.255), T0846.003
(SEARCH_REQUEST multicast de la phase de découverte), T0888 (DESCRIPTION_REQUEST,
informations de la passerelle). À importer dans ATT&CK Navigator.
