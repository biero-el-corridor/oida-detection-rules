# KNXnet/IP - Nmap NSE fingerprint (`knx-gateway-discover`, `knx-gateway-info`)

English version. French version: [`README_FR.md`](README_FR.md).

Detection content for the **stock NSE scripts** of Nmap 7.95
(`/usr/share/nmap/scripts/`), run against the OIDA KNXnet/IP mock
(Calimero) on 127.0.0.1:3671:

```bash
nmap -n -Pn -sU -p 3671 --script knx-gateway-info 127.0.0.1
# multicast forced via lo to keep an EN10MB capture readable by Suricata:
sudo ip route replace 224.0.23.12/32 dev lo
nmap -n -Pn -e lo --script knx-gateway-discover 127.0.0.1
sudo ip route del 224.0.23.12/32 dev lo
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

Reference capture: `nmap_knx_nse.pcapng` (4 packets, on `lo`, EN10MB linktype).
Nmap outputs: `nmap_knx_nse_info.txt`, `nmap_knx_nse_discover.txt`.

## Client-server dialogue

The two NSE scripts form a **client-server dialogue** between Nmap and the
KNXnet/IP gateway, **without a tunnel**: both send plain core requests over UDP.
In this lab the mock (podman container netns) did not answer, so the capture
only holds the client side - responses are shown dashed for reference.

```mermaid
sequenceDiagram
    autonumber
    participant N as Nmap (NSE scripts)
    participant G as KNXnet/IP gateway

    Note over N,G: UDP port scan preamble (-sU -p 3671)
    N->>G: empty UDP probes -> port 3671 (x2)

    Note over N,G: knx-gateway-info (portrule 3671/udp)
    N->>G: DESCRIPTION_REQUEST 06 10 02 03 00 0E 08 01 <ip> <port> UDP/3671
    G-->>N: DESCRIPTION_RESPONSE (0x0204) name, KNX address, serial, MAC, services

    Note over N,G: knx-gateway-discover (prerule script, multicast)
    N->>G: SEARCH_REQUEST 06 10 02 01 00 0E 08 01 <ip> <port> UDP -> 224.0.23.12:3671
    G-->>N: SEARCH_RESPONSE (0x0202) from each gateway
```

## Observed frames

```text
127.0.0.1.56960 > 127.0.0.1.3671  UDP len 0     <- empty nmap UDP probe (-sU)
127.0.0.1.56962 > 127.0.0.1.3671  UDP len 0     <- empty nmap UDP probe (-sU)
127.0.0.1.41102 > 127.0.0.1.3671  UDP len 14    <- 06 10 02 03 00 0E 08 01 7F 00 00 01 A0 8E
10.188.58.50.60110 > 224.0.23.12.3671 UDP len 14 <- 06 10 02 01 00 0E 08 01 7F 00 00 01 CA A0
```

- `knx-gateway-info` has a UDP portrule (3671/udp `efcp`); its action inherits
  the **UDP** socket, so the DESCRIPTION_REQUEST (0x0203) goes over UDP/3671,
  not TCP.
- `knx-gateway-discover` is a prerule script (root required): it sends one
  SEARCH_REQUEST (0x0201) to the multicast group 224.0.23.12:3671.
- The mock answered neither request in this lab (podman container netns,
  multicast not published): the capture only holds the requests - which is
  what the rules detect.
- The multicast SEARCH_REQUEST normally leaves via the external interface
  (radiotap/SLL2, not replayable by Suricata 7 offline); the one-off route
  `224.0.23.12/32 dev lo` forces it onto `lo` (EN10MB) for the capture.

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
| `9999973` | >= 2 KNX discovery requests from one source in 60 s (SEARCH + DESCRIPTION) | 1 | 0 on the `lo` capture (see below) |

Validation (Suricata 7.0.10, offline replay):

```bash
suricata -r knx/nmap-gateway-scan/nmap_knx_nse.pcapng \
  -S knx/nmap-gateway-scan/nmap_knx_nse.rules \
  -l /tmp/suri-nmap --runmode single -k none
grep -o '999997.' /tmp/suri-nmap/eve.json | sort | uniq -c
```

Observed: `9999970` x1, `9999971` x1, `9999972` x2. `9999973` does not fire on
this capture because the two Nmap requests leave with different source IPs
(127.0.0.1 for the unicast request, 10.188.58.50 for the multicast). On a real
network the scanner has a single IP and the correlation fires; verified on a
synthetic same-source capture (`9999973` x1).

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
- Without the `dev lo` multicast route, the SEARCH_REQUEST leaves via the
  `wlo1` interface and cannot be replayed by Suricata 7 offline.
- Nmap's default TCP scan ran alongside the prerule (1000 ports); it is filtered
  out of the capture by `tcpdump ... port 3671`.
