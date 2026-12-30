# KNXnet/IP - Nmap NSE fingerprint (`knx-gateway-discover`, `knx-gateway-info`)

English version. French version: [`README_FR.md`](README_FR.md).

Detection content for the **stock NSE scripts** of Nmap 7.95
(`/usr/share/nmap/scripts/`), run from an attacker container on the podman
bridge `knxlab` against the OIDA KNXnet/IP mock (Calimero) at `10.99.0.2`:

```bash
# mock: 10.99.0.2, attacker: 10.99.0.9, same podman network knxlab
# bridge setup: see ../oida-gateway-scan-udp/
nmap -n -Pn -sU -p 3671 \
  --script knx-gateway-discover,knx-gateway-info 10.99.0.2
```

Both scripts build their query with the same helper (`knx.query()` in
`knx.lua`), which always produces a **14-byte** KNXnet/IP frame.
KNXnet/IP header anatomy (6 bytes, identical in every KNXnet/IP frame):

```text
offset  bytes         field
──────  ────────────  ──────────────────────────────────────────────
0       06            header length: 6 bytes
1       10            protocol version: 0x10 = version 1.0
2-3     <service:2>   16-bit service type: high byte = family (02 = core),
                      low byte = service (01 = SEARCH_REQUEST, 03 = DESCRIPTION_REQUEST)
4-5     00 0E         total length: 14 bytes (spec-fixed size for these requests)
6       08            HPAI structure length: 8 bytes
7       01            HPAI host protocol: 0x01 = UDP
8-11    <src ip:4>    client IP address written in the HPAI
12-13   <src port:2>  client port written in the HPAI
```

Reference capture: `nmap_knx_nse.pcapng` (6 packets on the attacker container's
`eth0`, EN10MB linktype), including requests **and gateway responses**. Nmap
outputs: `nmap_knx_nse_info.txt` and `nmap_knx_nse_discover.txt`, extracted
from the same run.

## Client-server dialogue

The two NSE scripts form a **client-server dialogue** between Nmap and the
KNXnet/IP gateway, **without a tunnel**: both send plain core requests over UDP.
In this lab the mock answers both requests.

```mermaid
sequenceDiagram
    autonumber
    participant N as Nmap (scripts NSE)
    participant G as KNXnet/IP gateway

    Note over N,G: knx-gateway-discover (prerule script, multicast)
    N->>G: SEARCH_REQUEST 06 10 02 01 00 0E 08 01 <ip> <port> UDP -> 224.0.23.12:3671
    G->>N: SEARCH_RESPONSE (0x0202) name, KNX address, serial, MAC, services

    Note over N,G: UDP port scan preamble (-sU -p 3671)
    N->>G: empty UDP probes -> port 3671 (x2)

    Note over N,G: knx-gateway-info (portrule 3671/udp)
    N->>G: DESCRIPTION_REQUEST 06 10 02 03 00 0E 08 01 <ip> <port> UDP/3671
    G->>N: DESCRIPTION_RESPONSE (0x0204) name, KNX address, serial, MAC, services
```

## Observed frames

```text
10.99.0.9.34966 > 224.0.23.12.3671  UDP len 14  <- SEARCH_REQUEST 06 10 02 01 00 0E 08 01 ...
10.99.0.2.3671 > 10.99.0.9.38613    UDP len 78  <- SEARCH_RESPONSE 06 10 02 02 ...
10.99.0.9.45812 > 10.99.0.2.3671    UDP len 0   <- empty nmap UDP probe (-sU)
10.99.0.9.45814 > 10.99.0.2.3671    UDP len 0   <- empty nmap UDP probe (-sU)
10.99.0.9.45736 > 10.99.0.2.3671    UDP len 14  <- DESCRIPTION_REQUEST 06 10 02 03 00 0E 08 01 ...
10.99.0.2.3671 > 10.99.0.9.45736    UDP len 136 <- DESCRIPTION_RESPONSE 06 10 02 04 ...
```

- `knx-gateway-info` has a UDP portrule (3671/udp `efcp`); its action inherits
  the **UDP** socket, so the DESCRIPTION_REQUEST (0x0203) goes over UDP/3671,
  not TCP.
- `knx-gateway-discover` is a prerule script (root required): it sends one
  SEARCH_REQUEST (0x0201) to the multicast group 224.0.23.12:3671.
- Both requests originate from the same attacker IP, `10.99.0.9`. This is
  required for the same-source correlation 9999973.
- The capture is taken on the container's `eth0` (EN10MB), not on `any`
  (LINUX_SLL2, not replayable by Suricata 7 offline).

## Rules

Rev 3: content anchored on service + exact frame length (anti-FP).
Rev 2 (review feedback): ports freed (`any any`) on 9999970/9999971/9999973;
9999972 intentionally stays scoped to 3671 (otherwise it would alert on every
empty UDP datagram on the network). SEARCH keeps the multicast IP 224.0.23.12,
free port.

| SID | Match | Priority | Alerts on reference capture |
| --- | --- | --- | --- |
| `9999970` | SEARCH_REQUEST `06 10 02 01 00 0E` + `08 01` @6 to 224.0.23.12, free port; sets `xbits knx_nmap_search` | 3 | 1 |
| `9999971` | DESCRIPTION_REQUEST `06 10 02 03 00 0E` + `08 01` @6 over UDP, free port; sets `xbits knx_nmap_desc` | 3 | 1 |
| `9999972` | empty UDP datagram to port 3671 (`dsize:0`) - `nmap -sU` preamble | 4 | 2 |
| `9999973` | >= 2 KNX discovery requests from one source in 60 s (SEARCH + DESCRIPTION) | 1 | 1 |

Validation (Suricata 7.0.10, offline replay):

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

Observed with the complete KNX rule set: `9999963` x1, `9999965` x1, `9999970` x1,
`9999971` x1, `9999972` x2, `9999973` x1. The four Nmap rules all fire;
9999963 and 9999965 are OIDA generic cross-fires (see False positives).
SEARCH and DESCRIPTION share source IP `10.99.0.9`, so the `by_src` threshold
reaches two requests within 60 seconds. Gateway responses do not match the
request rules (`flow:to_server`).

Suricata syntax note: on UDP, `xbits` rules require `flow:to_server` and only
accept `track ip_pair` (`by_src` + `to_server` = parse error), hence a
correlation via `threshold` on `by_src` rather than two xbits.

## False positives

- The `00 0E 08 01` shape is the **spec-fixed** size for
  SEARCH/DESCRIPTION_REQUEST: the OIDA capture itself triggers `9999971` (its
  description request has the same shape), and conversely the Nmap capture also
  triggers `9999963`/`9999965`. The "full frame" rules only eliminate malformed
  variants, they do not separate tools by themselves.
- Nmap's specific value is **behavioural**: `9999972` (empty `-sU` probes to
  3671) + discovery requests **without CONNECT/tunnel** + same-source
  correlation `9999973` (priority 1).
- `9999972` alone is weak: it fires on any UDP port scan of 3671.

## ATT&CK for ICS mapping

[`attack_navigator_layer.json`](attack_navigator_layer.json) (ICS matrix,
Discovery TA0102 tactic): T0846 (Remote System Discovery), T0846.003
(Multicast Discovery), T0888 (Remote System Information Discovery).

## Lab notes

- `knx-gateway-discover` is a prerule script: without root it silently does
  nothing; `knx-gateway-info` requires a `-sU` scan to match its UDP portrule.
- Run both scripts from the same attacker IP. Different source IPs for unicast
  and multicast requests prevent the `by_src` correlation 9999973 from firing.
- On the podman bridge, multicast works without adding a route on `lo`. Capture
  on the container's `eth0` to keep an EN10MB pcapng replayable offline.
