# IEC 60870-5-104

Suricata detection content for OIDA (`oida-ics`) assessing IEC-104 endpoints
over TCP/2404.

IEC-104 is not detected by port alone — the rules match the protocol operations
OIDA performs and correlate them per IP pair, the same approach used by the
S7comm and OPC-UA rule sets in this repo.

## Coverage

| OIDA command | Operation | Rules | Status |
| --- | --- | --- | --- |
| `oida iec104 <IP> --interrogate` | General Interrogation (C_IC_NA_1) | [`general-interrogation/`](general-interrogation/) | atomic + correlation rules done, validated |
| `oida iec104 <IP>` | basic discovery (TESTFR) | — | planned |
| `oida iec104 <IP> -S` | station scan | — | planned |

See [`general-interrogation/README.md`](general-interrogation/README.md) for the
IEC-104 wire format, the rule list, and how to test.
