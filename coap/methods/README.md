# CoAP — Active Method Enumeration (`-M --confirm`)

Command: `oida coap <IP> -M --confirm` (OIDA 1.0.6, `UDP/5683`).
Capture: `oida_coap_methods.pcapng` (372 packets, loopback, OIDA CoAP Docker mock).

## Observed sequence

1. Empty CoAP ping (`CON 0.00`).
2. `GET /.well-known/core` (RFC 6690 resource list), LwM2M `/3/0/0..3`, `/0/0/2`, and unauthenticated `PUT` checks.
3. Method sweep per discovered resource in order: `GET (0x01)`, **`FETCH (0x05)`**, `PUT (0x03)`, `POST (0x02)`, **`DELETE (0x04)`**, **`PATCH (0x06)`**, **`iPATCH (0x07)`**.

## Rules (`oida_coap_methods.rules`)

| SID | Match | Priority | Alerts (pcap) |
| --- | --- | --- | --- |
| `9999980` | `GET` (`0x01`) + `.well-known` + `\|04\|core` | 3 | 2 |
| `9999981` | `FETCH` (`0x05`, RFC 8132) | 3 | 24 |
| `9999982` | `DELETE` (`0x04`, RFC 7252) | 2 | 24 |
| `9999983` | `PATCH` (`0x06`, RFC 8132) | 3 | 24 |
| `9999984` | `iPATCH` (`0x07`, RFC 8132) | 3 | 24 |
| `9999989` | Correlation 5/5 on `iPATCH` (`xbits`, `ip_pair`, 30 s) | 1 | 1 |

## Match anatomy

Suricata 7.x has no native `coap` keyword. Every rule validates the RFC 7252 UDP header on client requests only:

```text
Offset 0 : byte_test:1,=,2,0,bitmask 0xe0  -> Ver=1 (01) and Type=CON/NON (00/01)
           byte_test:1,<=,8,0,bitmask 0x0f -> valid TKL (0..8)
Offset 1 : CoAP method code (0x01, 0x04, 0x05, 0x06, 0x07)
Offset 4+: Token + Options (SID 9999980 matches `.well-known` + `|04|core`, independent of TKL and Uri-Host)
```

## Validation

```bash
make test-coap
# CoAP SIDs: 9999980 9999981 9999982 9999983 9999984 9999989
```

## False positives and limits

- Routine `GET`, `PUT`, `POST` and `Observe` traffic is ignored.
- Standalone `/.well-known/core` (`9999980`) or `DELETE` (`9999982`) may occur during commissioning; `9999989` requires all five indicators on the same `ip_pair` within 30 s.
- Without `--confirm`, OIDA sends only `GET` and `FETCH` (`9999980` and `9999981` fire, not `9999989`).
- Client-side only: does not depend on mock paths or server responses.
- DTLS (`-D`, `5684/udp`) encrypts headers and is out of scope.
