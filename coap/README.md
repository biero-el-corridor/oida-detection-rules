# CoAP — OIDA capability map

OIDA CoAP engine (`aiocoap`), reference version `1.0.6`. Default ports: `5683/udp` (CoAP), `5684/udp` (DTLS/CoAPs).

## Scope

- Targets **active method enumeration** (`GET /.well-known/core` + `FETCH` / `DELETE` / `PATCH` / `iPATCH` sweep), not routine `GET` / `PUT` / `POST` traffic.
- Inspects **client requests only** using RFC 7252 / 6690 / 8132 fields — independent of the OIDA mock server and applicable to other CoAP scanners.
- Suricata 7.x has no built-in `coap` parser; rules validate the fixed 4-byte RFC 7252 UDP header and method codes directly.
- MITRE ATT&CK for ICS: `T0846` (Remote System Discovery), `T0888` (Remote System Information Discovery).

## Contents

| Path | Content |
| --- | --- |
| [`methods/README.md`](methods/README.md) | PDU sequence, rules, validation, limits |
| [`methods/oida_coap_methods.rules`](methods/oida_coap_methods.rules) | Suricata rules (`9999980`–`9999989`) |
| [`methods/oida_coap_methods.pcapng`](methods/oida_coap_methods.pcapng) | Reference capture (372 packets) |

## Command surface

| Option | Capability | Writes |
| --- | --- | --- |
| *(default)* | CoAP ping, `GET /.well-known/core`, LwM2M `/3/0/0..3`, `/0/0/2` | no |
| `-R/--probe-paths [FILE]` | Probe common IoT paths or wordlist | no |
| `-L/--lwm2m`, `-F/--lwm2m-full` | Probe LwM2M `/3/0` or standard objects (`/0,/1,/3,/4,/5,/6`) | no |
| `-M/--methods` | Test `GET`/`FETCH`; with `--confirm`, also `PUT`/`POST`/`DELETE`/`PATCH`/`iPATCH` | `--confirm` |
| `-O/--observe` (`-N N`) | Subscribe to observable resources | no |
| `--fetch PATH [DATA]` | RFC 8132 `FETCH` | no |
| `--put`, `--post`, `--patch`, `--ipatch`, `--delete` | Write / delete resource | `--confirm` |
| `-D/--dtls` (`--psk`, `--dtls-cert/key/rpk`) | CoAPs over DTLS (`5684/udp`) | no |

## Fingerprints

| Command | Subfolder | SIDs |
| --- | --- | --- |
| `oida coap <IP> -M --confirm` | [`methods/`](methods/) | `9999980`–`9999984`, `9999989` |
