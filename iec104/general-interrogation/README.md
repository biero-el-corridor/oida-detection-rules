# IEC 60870-5-104 — OIDA `--interrogate` fingerprint

Detection content for OIDA's IEC-104 General Interrogation recon:

```bash
oida iec104 <IP> --interrogate
```

Reference: OIDA 1.0.6, IEC-104 engine, TCP/2404.
Test capture: `oida_iec104_interrogate.pcap` (synthesized — see
[Status](#status)).

> **Status:** the STARTDT and General Interrogation atomic rules and the
> correlation rule are written and validated against the capture with Suricata
> 8.0.3. A live capture and additional operations are still TODO (see
> [below](#todo)).

## What `--interrogate` does

`--interrogate` makes OIDA issue a **General Interrogation** — the IEC-104
command that asks an RTU/substation to report the current value of every
monitored information object. It is the protocol's canonical reconnaissance
operation (the analogue of OPC-UA `--get-endpoints` or S7comm `-i`).

Every `oida iec104` run first establishes the data link, so the observable
sequence is:

| Phase | Direction | Frame | Bytes |
| --- | --- | --- | --- |
| 1 | client → server | STARTDT act (U-frame) | `68 04 07 00 00 00` |
| 2 | server → client | STARTDT con | `68 04 0B 00 00 00` |
| 3 | client → server | General Interrogation (I-frame, C_IC_NA_1, COT=act) | `68 0E .. .. .. .. 64 01 06 00 <CA> 00 00 00 14` |
| 4 | server → client | GI activation-confirmation (C_IC_NA_1, COT=7) | `68 0E .. .. .. .. 64 01 07 00 <CA> 00 00 00 14` |

The General Interrogation ASDU is fixed where it matters:

- `64` — TypeID 100, `C_IC_NA_1`
- `01` — variable structure qualifier (1 information object)
- `06 00` — cause of transmission = activation
- `<CA>` — 2-octet Common Address (varies; default 1)
- `00 00 00` — information object address (always 0 for GI)
- `14` — qualifier of interrogation = 20 (global/station interrogation)

## Rules

`oida_iec104_general_interrogation.rules`

| SID | Priority | Detects |
| --- | --- | --- |
| 9999960 | 3 | STARTDT act — data-link activation |
| 9999961 | 2 | General Interrogation (C_IC_NA_1, QOI=20) |
| 9999980 | 1 | correlation: both of the above from one IP pair within 30 s |

Both atomic rules set an `xbits` flag tracked by `ip_pair` (OIDA may use more
than one TCP session per run), matching the design used by the S7comm and
OPC-UA rule sets.

## Testing

```bash
suricata -r oida_iec104_interrogate.pcap \
    -S oida_iec104_general_interrogation.rules \
    -l /tmp/oida-iec104 --runmode single -k none
grep -o '\[1:[0-9]*' /tmp/oida-iec104/fast.log | sort -u
```

Expected: SIDs `9999960`, `9999961`, and `9999980` each alert once.

### Regenerating the capture

```bash
python3 make_pcap.py   # writes oida_iec104_interrogate.pcap
```

## Status

The reference capture is **synthesized** by `make_pcap.py` rather than captured
live, because a loopback capture of the real tool needs root and OIDA's `c104`
extra, neither available in the authoring environment. The IEC-104 request bytes
are mandated by the standard and identical to any conformant client, so the
atomic rules match this capture exactly as they would a live one. Replacing it
with a real `tcpdump` capture of `oida iec104 127.0.0.1 --interrogate` against a
mock is the first follow-up.

## TODO

- [x] Correlation rule (SID 9999980): priority-1 alert when `oida_iec104_startdt`
      **and** `oida_iec104_general_interrogation` fire for the same IP pair.
- [ ] Replace the synthesized capture with a live `tcpdump` capture.
- [ ] Add atomic rules for TESTFR keep-alive, station scan (`-S`), and counter
      interrogation (`C_CI_NA_1`).
- [ ] Wire the rule file into the root `Makefile` `rules` target + add a
      `test-iec104` target, then regenerate `oida_detection.rules`.
