# CoAP — Active Method Enumeration (`-M --confirm`)

Command: `oida coap <IP> -M --confirm` (OIDA 1.0.6, `UDP/5683`).
Capture: `oida_coap_methods.pcapng` (372 packets, loopback, OIDA CoAP Docker mock).

## Network behaviour (`oida coap <IP> -M --confirm`)

All traffic is plaintext CoAP (`CON`/`ACK` pairs over `UDP/5683`, single client ephemeral port, incrementing Message ID and 1-byte Token). Observed sequence in `oida_coap_methods.pcapng` (372 packets):

| Frames | Phase | Client requests | Server replies |
| --- | --- | --- | --- |
| `1–2` | Connectivity ping | Empty `CON 0.00` (4 bytes) | `RST 0.00` |
| `3–4` | Resource discovery | `GET /.well-known/core` (RFC 6690) | `2.05 Content` (25 links) |
| `5–14` | LwM2M fingerprint | `GET /3/0/0..3`, `GET /0/0/2` | `2.05 Content` (`NoSec`) |
| `15–20` | Unauth write check | `PUT` on up to 3 candidate resources | `2.04 Changed` |
| `21–372` | Method sweep (×24 resources) | `GET (0x01)`, **`FETCH (0x05)`**, `PUT (0x03)`, `POST (0x02)`, **`DELETE (0x04)`**, **`PATCH (0x06)`**, **`iPATCH (0x07)`** | `2.05 Content` / `2.02 Deleted` / `4.05 Method Not Allowed` |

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

Cross-tool and cross-target validation (outside OIDA / mock):

Clients:
- **`coap-client-notls` (`libcoap3-bin`, C)**: method sweep (`GET /.well-known/core` + `FETCH`/`DELETE`/`PATCH`/`iPATCH`) triggers all 6 SIDs (`9999980`–`9999984`, `9999989`) even across distinct ephemeral UDP source ports (`track ip_pair`); normal `GET` + `PUT` triggers 0 alerts.
- **`aiocoap-client` (`aiocoap`)**: validated on the same positive sweep and negative (`GET` + `PUT`) scenarios.

Server:
- **`coap-server-notls` (`libcoap3-bin`, C, no LwM2M)**: `oida coap 127.0.0.1 -M --confirm` against this non-OIDA server (75 packets) triggers all 6 SIDs (`9999980`–`9999984`, `9999989`); normal `coap-client-notls -m get coap://127.0.0.1:5683/time` triggers 0 alerts.

## False positives and limits

- Routine `GET`, `PUT`, `POST` and `Observe` traffic is ignored.
- Standalone `/.well-known/core` (`9999980`) or `DELETE` (`9999982`) may occur during commissioning; `9999989` requires all five indicators on the same `ip_pair` within 30 s.
- Without `--confirm`, OIDA sends only `GET` and `FETCH` (`9999980` and `9999981` fire, not `9999989`).
- Client-side only: does not depend on mock paths or server responses.
- DTLS (`-D`, `5684/udp`) encrypts headers and is out of scope.
