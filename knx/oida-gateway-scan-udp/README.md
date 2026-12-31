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
# attacker (Python 3.13 container, OIDA venv and capture helper mounted):
podman run --rm --network knxlab --cap-add NET_RAW \
  -v /home/yfa/venv-oida:/home/yfa/venv-oida:ro \
  -v "$PWD/knx/oida-gateway-scan-udp/capture_udp.py:/capture_udp.py:ro" \
  -v <output>:/out \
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

`capture_udp.py` flushes every packet to a pcapng file and stops through a
marker file, avoiding rootless `tcpdump` signal restrictions. The 3600-second
duration is only a safety limit; the capture stops when OIDA exits.

Reference capture: `oida_knx_gateway_scan_udp.pcapng` (764 packets, container
`eth0`, EN10MB linktype so replayable by Suricata 7 offline). It contains one
SEARCH_REQUEST_EXTENDED (0x020B), detected by rule 9999966. OIDA output:
`oida_knx_udp_scan.txt`.

## Client-server dialogue (UDP)

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA (10.99.0.9, --no-nat, UDP)
    participant G as Calimero gateway (10.99.0.2:3671)

    Note over O,G: 1. Discovery (UDP)
    O->>G: SEARCH_REQUEST_EXTENDED (0x020B) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE_EXTENDED (0x020C)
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
    O->>G: DISCONNECT_REQUEST (0x0209)
```

## Rules (SIDs 9999974-9999977)

Rev 3: content anchored on service + exact frame length (anti-FP).
Rev 2: CONNECT in `noalert`, ports freed.

| SID | Match | Priority | Alerts on capture |
| --- | --- | --- | --- |
| `9999974` | CONNECT_REQUEST `06 10 02 05 00 1A` UDP, free port, `flow:to_server`; `noalert` (xbit only); sets `xbits knx_udp_connect` | 3 | 0 (noalert) |
| `9999975` | probe TUNNELING_REQUEST `06 10 04 20 00 14` + cEMI `2E 00 B0 60` @10 + APCI `00 80` @18, any UDP port, `flow:to_client`; sets `xbits knx_udp_probe` | 3 | 53 |
| `9999976` | same probe with `threshold`: >= 20 probes in 600 s from one source | 2 | 1 |
| `9999977` | correlation: `knx_udp_connect` AND `knx_udp_probe` on the same IP pair, 1 alert / 60 s | 1 | 5 |

Observed UDP specifics: the tunnel data port is ephemeral (here 33484), so
probes are matched on any UDP port; in a UDP tunnel the TUNNELING_REQUEST
appear on the client side in `to_client`; the probe cEMI is `2E 00 B0 60`
(`11 00 B0 60` in TCP).

Validation (Suricata 7.0.10, offline):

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

Observed (current rules, complete KNX rule set): `9999975` x53,
`9999976` x1, `9999977` x5. `9999974` no longer logs (noalert, xbit only).
The discovery rules also fire on this capture: `9999963` x1, `9999965` x1,
`9999966` x1, `9999970` x1, `9999971` x1 and Nmap correlation `9999973` x1
(same core discovery frames). Correlation 9999977 is limited to 1 alert / 60 s per IP
pair: 5 alerts over the 304 s capture.

The 600 s window on `9999976` is justified by the measured duration: this
capture lasts 304 s for only 30 swept addresses; the full TCP scan
(255 addresses) lasts 1539 s. A 60 s window would miss the real sweep.

## False positives

- In UDP, all tunnel traffic (including bus replies) uses ephemeral ports:
  do not filter 0420 probes on port 3671.
- ETS and HMIs also send SEARCH/DESCRIPTION over UDP; the CONNECT + probe
  burst combination (9999977) remains the strong signal.

## Counting method

Alerts are counted in `eve.json` (field `signature_id`) after
`make test-knx-udp` with the global rule set. The reference capture is taken
on the container's `eth0`. The tunnel data port is ephemeral and probes are
matched with `flow:to_client`, cEMI `2E 00 B0 60` and APCI `00 80`. Counts are
not obtained by adding packet directions.

## MITRE ATT&CK ICS

[`attack_navigator_layer.json`](attack_navigator_layer.json) (ICS matrix,
Discovery tactic): T0840 (UDP tunnel opening + bus sweep), T0846 (DeviceDescriptorRead
sweep of addresses 1.1.1-1.1.255), T0846.003 (multicast SEARCH_REQUEST_EXTENDED and
SEARCH_REQUEST of the discovery phase), T0888 (DESCRIPTION_REQUEST, gateway information). Import it in
ATT&CK Navigator.
