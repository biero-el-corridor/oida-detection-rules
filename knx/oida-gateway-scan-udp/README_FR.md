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
# attaquant (conteneur Python 3.13, venv OIDA et script de capture montés) :
podman run --rm --network knxlab --cap-add NET_RAW \
  -v /home/yfa/venv-oida:/home/yfa/venv-oida:ro \
  -v "$PWD/knx/oida-gateway-scan-udp/capture_udp.py:/capture_udp.py:ro" \
  -v <sortie>:/out \
  docker.io/library/python:3.13-slim sh -c '
    export PYTHONPATH=/home/yfa/venv-oida/lib/python3.13/site-packages
    rm -f /out/.capture-stop
    python3 /capture_udp.py /out/oida_knx_gateway_scan_udp.pcapng 3600 /out/.capture-stop &
    capture_pid=$!
    python3 -u -m oida knx 10.99.0.2 -p 3671 --no-nat --gateway-scan -r 1.1.1-1.1.30
    scan_rc=$?
    touch /out/.capture-stop
    wait "$capture_pid"
    capture_rc=$?
    rm -f /out/.capture-stop
    if [ "$capture_rc" -ne 0 ]; then
      exit "$capture_rc"
    fi
    exit "$scan_rc"
  '
```

`capture_udp.py` écrit chaque paquet immédiatement dans un fichier pcapng et
s'arrête via un fichier marqueur, ce qui évite les restrictions de signaux de
`tcpdump` en rootless. La durée de 3600 secondes n'est qu'une limite de
sécurité : la capture s'arrête à la fin d'OIDA.

Capture de référence : `oida_knx_gateway_scan_udp.pcapng` (764 paquets, `eth0` du
conteneur, linktype EN10MB donc relisible par Suricata 7 hors ligne). Elle
contient un SEARCH_REQUEST_EXTENDED (0x020B), détecté par la règle 9999966.
Sortie OIDA : `oida_knx_udp_scan.txt`.

## Dialogue client-serveur (UDP)

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA (10.99.0.9, --no-nat, UDP)
    participant G as Passerelle Calimero (10.99.0.2:3671)

    Note over O,G: 1. Découverte (UDP)
    O->>G: SEARCH_REQUEST_EXTENDED (0x020B) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE_EXTENDED (0x020C)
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
    O->>G: DISCONNECT_REQUEST (0x0209)
```

## Règles (SIDs 9999974-9999977)

| SID | Correspondance | Priorité | Alertes sur la capture |
| --- | --- | --- | --- |
| `9999974` | CONNECT_REQUEST `06 10 02 05` UDP, port libre, `flow:to_server` ; `noalert` (xbit seul) ; pose `xbits knx_udp_connect` | 3 | 0 (noalert) |
| `9999975` | sonde TUNNELING_REQUEST `06 10 04 20` + cEMI `2E 00 B0 60` @10 + APCI `00 80` @18, tout port UDP, `flow:to_client` ; pose `xbits knx_udp_probe` | 3 | 53 |
| `9999976` | même sonde avec `threshold` : >= 20 sondes en 600 s depuis une source | 2 | 1 |
| `9999977` | corrélation : `knx_udp_connect` ET `knx_udp_probe` sur la même paire IP, 1 alerte / 60 s | 1 | 5 |

Spécificités UDP observées : le port data du tunnel est éphémère (ici 33484), donc
les sondes sont matchées sur tout port UDP ; en tunnel UDP les TUNNELING_REQUEST
apparaissent côté client en `to_client` ; le cEMI de la sonde est `2E 00 B0 60`
(`11 00 B0 60` en TCP).

Validation (Suricata 7.0.10, hors ligne) :

```bash
cat knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.rules \
  knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.rules \
  knx/nmap-gateway-scan/nmap_knx_nse.rules > /tmp/oida-knx.rules
rm -rf /tmp/suri-udp && mkdir -p /tmp/suri-udp
suricata -r knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.pcapng \
  -S /tmp/oida-knx.rules \
  -l /tmp/suri-udp --runmode single -k none
grep -oE '99999(6[0-9]|7[0-9])' /tmp/suri-udp/eve.json | sort | uniq -c
```

Obtenu (règles actuelles, jeu KNX complet) : `9999975` x53,
`9999976` x1, `9999977` x5. `9999974` ne logge plus (noalert, xbit seul).
Les règles de découverte tirent aussi sur cette capture : `9999963` x1,
`9999965` x1, `9999966` x1, `9999970` x1, `9999971` x1 et la corrélation Nmap
`9999973` x1 (mêmes trames core de découverte). La corrélation 9999977 est limitée à 1
alerte / 60 s par paire IP : 5 alertes sur les 304 s de capture.

La fenêtre de 600 s sur `9999976` est justifiée par la durée mesurée : cette
capture dure 304 s pour seulement 30 adresses balayées ; le scan TCP complet
(255 adresses) dure 1539 s. Une fenêtre de 60 s raterait le balayage réel.

## Faux positifs

- En UDP, tout le trafic du tunnel (y compris les réponses du bus) passe par
  des ports éphémères : ne pas filtrer sur le port 3671 pour les sondes 0420.
- ETS et les IHM envoient aussi SEARCH/DESCRIPTION en UDP ; la combinaison
  CONNECT + rafale de sondes (9999977) reste le signal fort.

## Méthode de comptage

Les alertes sont comptées dans `eve.json` (champ `signature_id`) après
`make test-knx-udp` avec le jeu global. La capture de référence est faite sur
l'`eth0` du conteneur. Le port data du tunnel est éphémère et les sondes sont
détectées avec `flow:to_client`, le cEMI `2E 00 B0 60` et l'APCI `00 80`. Les
compteurs ne sont pas obtenus en additionnant les directions de paquets.

## MITRE ATT&CK ICS

[`attack_navigator_layer.json`](attack_navigator_layer.json) (matrice ICS,
tactique Discovery) : T0840 (ouverture du tunnel UDP + balayage du bus), T0846
(balayage DeviceDescriptorRead des adresses 1.1.1-1.1.255), T0846.003
(SEARCH_REQUEST_EXTENDED et SEARCH_REQUEST multicast de la découverte), T0888 (DESCRIPTION_REQUEST,
informations de la passerelle). À importer dans ATT&CK Navigator.
