# KNXnet/IP - OIDA `--gateway-scan` over a UDP tunnel (dedicated bridge lab)

English version. French version: [`README_FR.md`](README_FR.md).

**UDP** variant of the `oida knx --gateway-scan` fingerprint of
[`../oida-gateway-scan-tcp/`](../oida-gateway-scan-tcp/) (which used `--tcp`
on loopback).

```bash
oida knx 10.99.0.2 -p 3671 --no-nat --gateway-scan -r 1.1.1-1.1.30
```

## Why a dedicated lab

On `127.0.0.1`, the UDP tunnel is refused: in UDP there is no connection, the
gateway sends its replies to the address written in the request's HPAI field,
and `127.0.0.1` is never a valid remote address. In TCP, the connection itself
carries the client address, hence `--tcp`.

The lab that works: a **dedicated podman bridge** (`knxlab`, 10.99.0.0/24), the
Calimero mock in a container with a fixed IP (10.99.0.2), and OIDA launched
from a second container on the same network with `--no-nat`: the HPAI then
contains a routable address (10.99.0.9) and the gateway accepts the UDP tunnel.
Result: the scan finds the 25 emulated devices (1.1.1 to 1.1.30 swept).

```bash
podman network create knxlab --subnet 10.99.0.0/24
podman run -d --name knx-udp-lab --network knxlab --ip 10.99.0.2 \
  -v ~/oida/docker/mocks/services/knx/server-config.xml:/config/server-config.xml:ro \
  -v ~/oida/docker/mocks/services/knx/datapoints.xml:/config/datapoints.xml:ro \
  calimeroproject/knxserver:latest /config/server-config.xml
# attacker (python:3.13 container, OIDA venv mounted, tcpdump for the capture):
podman run --rm --network knxlab --cap-add NET_RAW \
  -v /home/yfa/venv-oida:/home/yfa/venv-oida:ro -v <output>:/out \
  docker.io/library/python:3.13-slim sh -c 'apt-get install -y tcpdump && \
  export PYTHONPATH=/home/yfa/venv-oida/lib/python3.13/site-packages && \
  tcpdump -i eth0 port 3671 -w /out/oida_knx_gateway_scan_udp.pcapng & \
  python3 -u -m oida knx 10.99.0.2 -p 3671 --no-nat --gateway-scan -r 1.1.1-1.1.30'
```

Reference capture: `oida_knx_gateway_scan_udp.pcapng` (764 packets, container
`eth0`, EN10MB linktype so replayable by Suricata 7 offline). OIDA output:
`oida_knx_udp_scan.txt`.

## Client-server dialogue (UDP)

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA (10.99.0.9, --no-nat, UDP)
    participant G as Calimero gateway (10.99.0.2:3671)

    Note over O,G: 1. Discovery (UDP)
    O->>G: SEARCH_REQUEST (0x0201) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE (0x0202)
    O->>G: DESCRIPTION_REQUEST (0x0203) UDP/3671
    G-->>O: DESCRIPTION_RESPONSE (0x0204)

    Note over O,G: 2. UDP tunnel (port 3671)
    O->>G: CONNECT_REQUEST (0x0205)
    G-->>O: CONNECT_RESPONSE (0x0206) + data port (ephemeral, here 33484)
    O->>G: CONNECTIONSTATE_REQUEST (0x0207)
    G-->>O: CONNECTIONSTATE_RESPONSE (0x0208)

    Note over O,G: 3. Bus sweep via the data port
    loop 1.1.1 to 1.1.30
        G-->>O: TUNNELING_REQUEST (0x0420) cEMI 2e 00 B0 60 APCI 0x0080
        G-->>O: TUNNELING_ACK (0x0421)
    end
    O->>G: DISCONNECT_REQUEST (0x020b)
```

## Rules (SIDs 9999974-9999977)

Rev 3: content anchored on service + exact frame length (anti-FP).
Rev 2: CONNECT in `noalert`, ports freed.

| SID | Match | Priority | Alerts on capture |
| --- | --- | --- | --- |
| `9999974` | CONNECT_REQUEST `06 10 02 05 00 1A` UDP, free port, `flow:to_server`; `noalert` (xbit only); sets `xbits knx_udp_connect` | 3 | 0 (noalert) |
| `9999975` | probe TUNNELING_REQUEST `06 10 04 20 00 14` + cEMI `2E 00 B0 60` @10 + APCI `00 80` @18, any UDP port, `flow:to_client`; sets `xbits knx_udp_probe` | 3 | 53 |
| `9999976` | same probe with `threshold`: >= 20 probes in 600 s from one source | 2 | 1 |
| `9999977` | correlation: `knx_udp_connect` AND `knx_udp_probe` on the same IP pair, 1 alert / 60 s | 1 | 2 |

Observed UDP specifics: the tunnel data port is ephemeral (here 33484), so
probes are matched on any UDP port; in a UDP tunnel the TUNNELING_REQUEST
appear on the client side in `to_client`; the probe cEMI is `2E 00 B0 60`
(`11 00 B0 60` in TCP).

Validation (Suricata 7.0.10, offline):

```bash
suricata -r knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.pcapng \
  -S knx/oida-gateway-scan-udp/oida_knx_gateway_scan_udp.rules \
  -l /tmp/suri-udp --runmode single -k none
grep -o '999997.' /tmp/suri-udp/eve.json | sort | uniq -c
```

Observed (rev 2+, global rule set `make test-knx-udp`): `9999975` x53,
`9999976` x1, `9999977` x2. `9999974` no longer logs (noalert, xbit only).
The generic rules also fire on this capture: `9999963` (multicast
SEARCH_REQUEST, finally present because captured on eth0) and `9999965`
(UDP DESCRIPTION_REQUEST).

The 600 s window on `9999976` is justified by the measured duration: this
capture lasts 304 s for only 30 swept addresses; the full TCP scan
(255 addresses) lasts 1539 s. A 60 s window would miss the real sweep.

## False positives

- In UDP, all tunnel traffic (including bus replies) uses ephemeral ports:
  do not filter 0420 probes on port 3671.
- ETS and HMIs also send SEARCH/DESCRIPTION over UDP; the CONNECT + probe
  burst combination (9999977) remains the strong signal.

Méthode de comptage : alertes comptées dans `eve.json` (champ `signature_id`) après `make test-knx*` avec le jeu global. Sur `lo`, chaque paquet est vu dans les deux sens : ne pas additionner les directions. Les trames 0420 gateway->client (indications bus, cEMI 2E) ne matchent pas la règle de sonde client (cEMI 11).

## MITRE ATT&CK ICS

[`attack_navigator_layer.json`](attack_navigator_layer.json) (ICS matrix,
Discovery tactic): T0840 (UDP tunnel opening + bus sweep), T0846 (DeviceDescriptorRead
sweep of addresses 1.1.1-1.1.255), T0846.003 (multicast SEARCH_REQUEST of the
discovery phase), T0888 (DESCRIPTION_REQUEST, gateway information). Import it in
ATT&CK Navigator.
