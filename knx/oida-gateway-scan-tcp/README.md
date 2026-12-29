# KNXnet/IP - OIDA `--gateway-scan` fingerprint (TCP)

English version. French version: [`README_FR.md`](README_FR.md).

Detection content for the gateway scan performed by OIDA:

```bash
oida knx 127.0.0.1 -p 3671 --gateway-scan --tcp
```

Reference: OIDA 1.0.6 (`oida-ics[knx]`, xknx), against the OIDA KNXnet/IP mock
(Calimero) on 127.0.0.1:3671, with emulated BCUs 1.1.1 to 1.1.5 and 1.1.10.
Reference capture: `oida_knx_gateway_scan.pcapng` (3256 packets, captured on
`lo`, EN10MB linktype so Suricata can replay it offline).

For the full `oida knx` command surface, see the protocol capability map in
[`../README.md`](../README.md). This page only covers the `--gateway-scan`
fingerprint and its Suricata rules.

## What `--gateway-scan` does

1. Opens a KNXnet/IP **TCP tunnel** to the gateway: `CONNECT_REQUEST`
   (0x0205), `CONNECT_RESPONSE` (0x0206), then `CONNECTIONSTATE`
   (0x0207/0x0208) keepalives.
2. Sweeps **255 individual addresses** (1.1.1 to 1.1.255) through the tunnel:
   one `TUNNELING_REQUEST` (0x0420) per address, carrying a cEMI
   `L_Data.req` frame with APCI `0x0080` (`A_DeviceDescriptor_Read`).
3. Queries the gateway itself with `DESCRIPTION_REQUEST` (0x0203): name,
   MAC address, serial number, KNX address, supported services.
4. Looks for KNX/IP gateways via **multicast**: `SEARCH_REQUEST`
   (0x0201) to 224.0.23.12:3671.

KNX has neither encryption nor authentication: every frame is plaintext, so
the whole behaviour is visible on the wire.

## Client-server dialogue

`--gateway-scan` is a **client-server dialogue** between OIDA (the client) and
the KNXnet/IP gateway (the server), in four phases. The gateway acknowledges
every request, so the exchange is fully deterministic:

1. **Gateway info**: unicast `DESCRIPTION_REQUEST` to learn name, MAC, serial
   number and supported services.
2. **Gateway discovery**: multicast `SEARCH_REQUEST` so every gateway on the
   segment answers.
3. **Tunnel setup**: `CONNECT_REQUEST`/`CONNECT_RESPONSE` on TCP/3671, then
   `CONNECTIONSTATE` keepalives.
4. **Bus sweep**: one `TUNNELING_REQUEST` per individual address, each
   acknowledged by a `TUNNELING_ACK`.

```mermaid
sequenceDiagram
    autonumber
    participant O as OIDA (--gateway-scan --tcp)
    participant G as KNXnet/IP gateway

    Note over O,G: 1. Gateway info (UDP/3671)
    O->>G: DESCRIPTION_REQUEST (0x0203)
    G-->>O: DESCRIPTION_RESPONSE (0x0204) name, MAC, serial, services

    Note over O,G: 2. Gateway discovery (UDP multicast)
    O->>G: SEARCH_REQUEST (0x0201) -> 224.0.23.12:3671
    G-->>O: SEARCH_RESPONSE (0x0202)

    Note over O,G: 3. TCP tunnel on port 3671
    O->>G: CONNECT_REQUEST (0x0205)
    G-->>O: CONNECT_RESPONSE (0x0206) channel id
    O->>G: CONNECTIONSTATE_REQUEST (0x0207)
    G-->>O: CONNECTIONSTATE_RESPONSE (0x0208)

    Note over O,G: 4. Bus sweep, one probe per address
    loop 1.1.1 to 1.1.255
        O->>G: TUNNELING_REQUEST (0x0420) cEMI L_Data.req APCI 0x0080
        G-->>O: TUNNELING_ACK (0x0421)
    end
```

## Observed frame sequence

### KNXnet/IP header anatomy (6 bytes, always identical)

```text
offset  bytes   field
──────  ──────  ─────────────────────────────────────────────────────
0       06       header length: 6 bytes (self-describing field)
1       10       protocol version: 0x10 = version 1.0 (nibbles 1 and 0)
2-3     xx xx    service type (16 bits): high byte = family, low byte = service
4-5     xx xx    total frame length, header included (16 bits, big-endian)
```

Service families (high byte of the service type): `02 xx` = **core**
(discovery, description, connection), `03 xx` = device management,
`04 xx` = tunneling (bus transport), `05 xx` = routing. Examples:
`02 01` SEARCH_REQUEST, `02 03` DESCRIPTION_REQUEST, `02 05` CONNECT_REQUEST,
`04 20` TUNNELING_REQUEST.

| Service | Code | Role |
| --- | --- | --- |
| SEARCH_REQUEST | `0x0201` | gateway discovery, UDP multicast 224.0.23.12:3671 |
| DESCRIPTION_REQUEST | `0x0203` | gateway information (UDP unicast in this capture) |
| CONNECT_REQUEST | `0x0205` | TCP tunnel opening |
| CONNECTIONSTATE_REQ/RESP | `0x0207`/`0x0208` | tunnel keepalive |
| TUNNELING_REQUEST | `0x0420` | one per swept address (scan probe) |
| TUNNELING_ACK | `0x0421` | acknowledgement of each request |

Scan probe (`flow:to_server`, TCP/3671), bytes from the start of the
KNXnet/IP frame:

```text
06 10 04 20              KNXnet/IP header, TUNNELING_REQUEST service
04 <channel> <seq> 00    tunneling header (4 bytes), then cEMI:
11 00 B0 60              offset 10: cEMI L_Data.req (0x11), flags 0xB060
60 11 01 11 <NN>         cEMI body: control 0x60, src 1.1.1, dst 1.1.<NN> (swept)
00 80                    offset 18: APCI 0x0080 A_DeviceDescriptor_Read
```

## Rules

Rev 3 (FP hardening): each rule's content includes the exact total frame
length (CONNECT 00 1A, probe 00 14, SEARCH/DESCRIPTION 00 0E).
Rev 2 (review feedback): ports freed, CONNECT in `noalert` (xbit only).

| SID | Match | Priority | Alerts on reference capture |
| --- | --- | --- | --- |
| `9999960` | CONNECT_REQUEST `06 10 02 05 00 1A`, free port; `noalert` (xbit only); sets `xbits knx_tcp_connect` | 3 | 0 (noalert) |
| `9999961` | scan probe: TUNNELING_REQUEST `06 10 04 20 00 14`, cEMI `11 00 B0 60`, APCI `00 80`, free port; sets `xbits knx_scan_probe` | 3 | 261 |
| `9999962` | same probe with `threshold`: >= 20 probes in 600 s from one source | 2 | 3 |
| `9999963` | SEARCH_REQUEST `06 10 02 01 00 0E` to 224.0.23.12, free port (UDP multicast); sets `xbits knx_search` | 3 | absent from the `lo` capture |
| `9999964` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` TCP, free port | 3 | 0 (this capture uses UDP) |
| `9999965` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` UDP, free port | 3 | 1 |
| `9999969` | correlation: `knx_tcp_connect` AND `knx_scan_probe` on the same IP pair, limited to 1 alert / 60 s | 1 | 2 |

Validation (Suricata 7.0.10, offline replay of the reference capture):

```bash
suricata -r knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.pcapng \
  -S knx/oida-gateway-scan-tcp/oida_knx_gateway_scan.rules \
  -l /tmp/suri-knx --runmode single -k none
grep -o '999996.' /tmp/suri-knx/eve.json | sort | uniq -c
```

Observed (rev 2+, global rule set `make test-knx`): `9999961` x261,
`9999962` x3, `9999965` x1, `9999969` x2. `9999960` no longer logs
(noalert, xbit only). Counts are high because a capture on `lo` contains
both directions of every packet. The 600 s window on `9999962` is justified
by the measured scan duration: this capture lasts 1539 s (255 addresses
swept with their timeouts), so a 60 s window would miss the real sweep.

## False positives

- Engineering tools (ETS) also send SEARCH_REQUEST and DESCRIPTION_REQUEST;
  the atomic multicast/description rules alone are weak signals.
- The fingerprint value is the **combination**: a TCP tunnel plus hundreds of
  DeviceDescriptorRead to swept addresses (9999962) and the correlated alert
  9999969. A single read by an HMI does not reach the threshold.
- `9999963` only fires if the capture includes a real interface
  (`tcpdump -i <interface>`, not `-i lo`): the multicast leaves on the
  external interface.

## ATT&CK for ICS mapping

[`attack_navigator_layer.json`](attack_navigator_layer.json) is a ready-to-import
MITRE ATT&CK Navigator layer (ICS matrix):

| Technique | Why |
| --- | --- |
| T0840 Network Connection Enumeration | the tunnel and bus sweep map communications |
| T0846 Remote System Discovery | DeviceDescriptorRead sweep on 1.1.1-1.1.255 |
| T0846.003 Multicast Discovery | SEARCH_REQUEST to 224.0.23.12:3671 |
| T0888 Remote System Information Discovery | DESCRIPTION_REQUEST (name, MAC, serial, services) |

## Lab notes (failures kept as proof of work)

- UDP tunneling to 127.0.0.1 is refused by the target ("retry with --tcp");
  `--tcp` works. Why: in UDP there is no connection, the gateway must send its
  replies to the address written in the request's HPAI field, and on loopback
  that address (127.0.0.1) is never a valid remote address: the gateway refuses
  the tunnel. In TCP, the connection itself carries the client address, no
  payload field needs to be routable.
- `xknx` must be installed first (`pip install "oida-ics[knx]"`), otherwise OIDA
  aborts with "xknx library required".
- A first capture on `any` (LINUX_SLL2, linktype 276) cannot be replayed by
  Suricata 7 offline ("datalink type 276 not supported"); recaptured on
  `-i lo` (EN10MB).
- An early capture file, overwritten by failed attempts, contained only 5 UDP
  packets; it was removed from the repository.

## Perspectives

The UDP refusal comes from loopback, not from a KNXnet/IP protocol limit.
Several labs would validate UDP tunneling end to end:

- **Two containers on a dedicated bridge** (e.g. `podman network create knxlab`):
  the mock in one, OIDA in the other. The UDP tunnel then uses real routable
  IP addresses and the HPAI field is valid. (Done: see `../oida-gateway-scan-udp/`.)
- **Two VMs on a private network** (VirtualBox, incus): same principle.
- **A real KNX/IP router** (e.g. Siemens N146 or MDT SCN-IP100) on a dedicated
  Ethernet segment, with an engineering workstation running ETS.
- **A Raspberry Pi with a KNX IP interface**, acting as a gateway on the real bus.
- **Locally without a container**: run the mock on the real interface address
  (e.g. `wlo1`'s) and test `oida knx <wlo1-ip> --gateway-scan --no-nat`, so the
  HPAI field contains a routable address instead of 127.0.0.1.

In each case, recapture on the relevant interface and replay the rules: SID
9999963 (multicast SEARCH_REQUEST), absent from our `lo` capture, should finally
appear.

Méthode de comptage : alertes comptées dans `eve.json` (champ `signature_id`) après `make test-knx*` avec le jeu global. Sur `lo`, chaque paquet est vu dans les deux sens : ne pas additionner les directions. Les trames 0420 gateway->client (indications bus, cEMI 2E) ne matchent pas la règle de sonde client (cEMI 11).
