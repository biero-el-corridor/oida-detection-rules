# KNXnet/IP - Nmap NSE fingerprint (`knx-gateway-discover`, `knx-gateway-info`)

Detection content for the **stock Nmap NSE scripts** (Nmap 7.95,
`/usr/share/nmap/scripts/`), run against the OIDA mock KNXnet/IP gateway
(Calimero) on 127.0.0.1:3671:

```bash
nmap -n -Pn -sU -p 3671 --script knx-gateway-info 127.0.0.1
# multicast forced through lo so the capture stays EN10MB for Suricata:
sudo ip route replace 224.0.23.12/32 dev lo
nmap -n -Pn -e lo --script knx-gateway-discover 127.0.0.1
sudo ip route del 224.0.23.12/32 dev lo
```

Both scripts craft their query with the same helper (`knx.query()` in
`knx.lua`), which always builds a **14-byte** KNXnet/IP frame:

```text
06 10 <service:2> 00 0E 08 01 <src ip:4> <src port:2>
                       │  │  └── HPAI: structure length 8, host protocol 0x01 (UDP)
                       │  └── total length 0x000E  <- nmap fingerprint
                       └── service type
```

`00 0E` (total length) + `08 01` (HPAI) at offset 6 pins the **full frame**,
but note it is the spec-fixed size of any SEARCH/DESCRIPTION_REQUEST (header 6
+ HPAI 8 = 14 bytes), so it is **not** Nmap-specific on its own. What makes the
Nmap profile is the combination: empty UDP probes (`-sU` preamble), discovery
requests sent **without a tunnel**, and the same-source correlation (9999973).

Reference capture: `nmap_knx_nse.pcapng` (4 packets, captured on `lo`,
linktype EN10MB). Nmap scan output: `nmap_knx_nse_info.txt`,
`nmap_knx_nse_discover.txt`.

## Client-server dialogue

The two NSE scripts are a **client-server dialogue** between Nmap and the KNXnet/IP
gateway, with no tunnel: both scripts send bare core-service requests over UDP.
In this lab the mock (podman container netns) did not answer, so the capture
holds only the client side — the responses are shown dashed for reference.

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

    Note over N,G: knx-gateway-discover (prerule, multicast)
    N->>G: SEARCH_REQUEST 06 10 02 01 00 0E 08 01 <ip> <port> UDP -> 224.0.23.12:3671
    G-->>N: SEARCH_RESPONSE (0x0202) from each gateway
```

## Observed frames

```text
127.0.0.1.56960 > 127.0.0.1.3671  UDP len 0     <- nmap -sU empty probe
127.0.0.1.56962 > 127.0.0.1.3671  UDP len 0     <- nmap -sU empty probe
127.0.0.1.41102 > 127.0.0.1.3671  UDP len 14    <- 06 10 02 03 00 0E 08 01 7F 00 00 01 A0 8E
10.188.58.50.60110 > 224.0.23.12.3671 UDP len 14 <- 06 10 02 01 00 0E 08 01 7F 00 00 01 CA A0
```

- `knx-gateway-info` has a UDP portrule (3671/udp `efcp`); its action inherits
  the **UDP** socket, so the DESCRIPTION_REQUEST (0x0203) goes over UDP/3671,
  not TCP.
- `knx-gateway-discover` is a prerule script (needs root): it sends one
  SEARCH_REQUEST (0x0201) to the KNX multicast group 224.0.23.12:3671.
- The mock did not answer either request in this lab (podman container netns,
  multicast not published), so the capture holds requests only - which is what
  the rules detect.
- The multicast SEARCH_REQUEST normally leaves via the external interface
  (radiotap/SLL2, not replayable by Suricata 7 offline); the one-off route
  `224.0.23.12/32 dev lo` forces it onto `lo` (EN10MB) for the capture.

## Rules

| SID | Match | Priority | Alerts on reference capture |
| --- | --- | --- | --- |
| `9999970` | full SEARCH_REQUEST frame `06 10 02 01 00 0E` + `08 01` @6 to 224.0.23.12:3671; sets `xbits knx_nmap_search` | 3 | 1 |
| `9999971` | full DESCRIPTION_REQUEST frame `06 10 02 03 00 0E` + `08 01` @6 on UDP/3671; sets `xbits knx_nmap_desc` | 3 | 1 |
| `9999972` | empty UDP datagram to port 3671 (`dsize:0`) - nmap `-sU` probe preamble | 4 | 2 |
| `9999973` | >= 2 full-frame KNX discovery requests (search+description) from one source in 60 s | 1 | 0 on the `lo` capture (see below) |

Validation (Suricata 7.0.10, offline replay):

```bash
suricata -r knx/nmap-scan/nmap_knx_nse.pcapng \
  -S knx/nmap-scan/nmap_knx_nse.rules \
  -l /tmp/suri-nmap --runmode single -k none
grep -o '999997.' /tmp/suri-nmap/eve.json | sort | uniq -c
```

Observed: `9999970` x1, `9999971` x1, `9999972` x2. `9999973` does not fire on
this capture because the two Nmap requests left with different source IPs
(127.0.0.1 for the unicast info request, 10.188.58.50 for the multicast
discover). On a real network the scanner has a single IP and the correlation
fires; verified on a synthetic same-source capture (`9999973` x1).

Suricata syntax note: on UDP, `xbits` rules must carry `flow:to_server` and can
only use `track ip_pair` (`by_src` + `to_server` is a parse error), so the
correlation rule uses a `threshold` on `by_src` instead of two xbits.

## False positives

- The `00 0E 08 01` frame shape is spec-fixed for SEARCH/DESCRIPTION_REQUEST:
  the OIDA reference capture itself trips `9999971` (its UDP description request
  has the same shape), and conversely the Nmap capture also trips the generic
  `9999963`/`9999965` from the OIDA set. The full-frame rules only remove
  malformed/truncated variants, they do not separate tools by themselves.
- The Nmap-specific value is behavioural: `9999972` (empty `-sU` probes to 3671)
  plus discovery requests **without a preceding CONNECT/tunnel**, then the
  same-source correlation `9999973` (priority 1).
- `9999972` alone is weak - it fires on any UDP port scan of 3671.

## ATT&CK for ICS mapping

[`attack_navigator_layer.json`](attack_navigator_layer.json) (ICS matrix,
Discovery TA0102): T0846 (Remote System Discovery), T0846.003 (Multicast
Discovery), T0888 (Remote System Information Discovery).

## Lab notes

- `knx-gateway-discover` is a prerule script and silently does nothing without
  root; `knx-gateway-info` needs a `-sU` scan to match its UDP portrule.
- Without the `dev lo` multicast route, the SEARCH_REQUEST leaves on `wlo1`
  and cannot be replayed by Suricata 7 offline.
- Nmap's default TCP port scan ran alongside the prerule (1000 ports); it is
  filtered out of the capture by `tcpdump ... port 3671`.
