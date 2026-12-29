# TASE.2 / ICCP — OIDA `--write-point`

Detection content for OIDA writing a value to a TASE.2 domain point:

```bash
oida tase2 <IP> --write-point <DOMAIN>/<POINT>:<VALUE> --confirm
```

Reference: OIDA , TASE.2 (IEC 60870-6), TCP/102 (and TCP/10103 for the local mock).
Test capture: *write-point.pcap* (40 packets, 127.0.0.1:58354 -> 127.0.0.1:10103 against a local mock).

This page covers the *--write-point* wire fingerprint and its Suricata rules.

## What *--write-point* does

Because *--write-point* modifies a remote point value, OIDA requires *--confirm*. Before issuing the write, OIDA establishes an MMS association and runs a full discovery pass (enum_host_info()) over the same TCP/ISO-TSAP session.

The command performs two distinct phases:

### 1. Connection and discovery pass (enum_host_info())

OIDA opens a single ISO-TSAP session, associates with the MMS server using *pyiec61850-ng*'s default calling AP-Title (1.1.1.999), enumerates all VMD domains and their variables, and reads TASE.2 metadata variables on each discovered domain:

| # | Frames | MMS operation | Detail |
| --- | --- | --- | --- |
| 1 | 4–7 | COTP CR / CC | ISO-TSAP transport connection setup |
| 2 | 8–9 | initiate-RequestPDU (0xa`) | ACSE/MMS association with default calling AP-Title 1.1.1.999 (BER 29 01 87 67) |
| 3 | 10–11 | getNameList (0xa1, objectClass: 9) | VMD-specific domain enumeration (FreeTASE2VCC, FreeTASE2ICC1, FreeTASE2ICC2) |
| 4 | 12–17 | getNameList (0xa1, objectClass: 0) | Domain-specific variable enumeration on each discovered domain |
| 5 | 18–35 | read (0xa4) | Queries Bilateral_Table_ID, Supported_Features, and TASE2_Versio` on each domain |

### 2. Point write (SetDataValueRequest)

Once discovery completes on the established session, OIDA sends the MMS write request for the target `<DOMAIN>/<POINT>:<VALUE>`:

| # | Frames | MMS operation | Detail |
| --- | --- | --- | --- |
| 6 | 36–37 | write (0xa5, invokeID: 14) | SetDataValueRequest writing IEEE-754 float 230.0 (87 05 08 43 66 00 00) to ICC1/Setpoint |

## Rules

The rule set covers the four stages of the *--write-point* sequence: the default OIDA MMS association, VMD domain enumeration, TASE.2 metadata probing, and the MMS write request, plus a correlation rule tying them together.

| SID | Match | Fingerprint value | Priority |
| --- | --- | --- | --- |
| 9999981 | MMS initiate-RequestPDU with AP-Title 1.1.1.999 (29 01 87 67) | default pyiec61850-ng / OIDA association | 3 |
| 9999982 | MMS getNameList (0xa1, objectClass: 9, VMD-specific) | VCC / ICC domain enumeration | 3 |
| 9999983 | MMS read (0xa4) for Bilateral_Table_ID, Supported_Features, or TASE2_Version | TASE.2 metadata probe | 3 |
| 9999984 | MMS write (0xa5, SetDataValueRequest) | domain point modification | 2 |
| 9999990 | write (0xa5) with all three xbits set in 10 s | full OIDA *--write-point* sequence | 1 |

## Reproduction

Run from this folder:

```bash
suricata -r write-point.pcap \
  -S oida_tase2_write-point_detection.rules \
  -l /tmp/tase2-test --runmode single -k none

cat /tmp/tase2-test/fast.log
```

Result on the reference capture (full log in [`resultats_tests.txt`](resultats_tests.txt)):

| SID | Alerts | Notes |
| --- | --- | --- |
| 9999981 | 1 | frame 8 : MMS Associate with AP-Title 1.1.1.999 |
| 9999982 | 1 | frame 10 : getNameList VMD domain enumeration |
| 9999983 | 9 | frames 18–34 : 3 metadata variables × 3 domains |
| 9999984 | 1 | frame 36 : SetDataValueRequest write to ICC1/Setpoint |
| 9999990 | 1 | frame 36 : correlated OIDA *--write-point* sequence |

## Limitations and false positives

- **Scope:** covers only the *--write-point* sequence.
- **Default AP-Title (1.1.1.999):** 9999981 relies on pyiec61850-ng's default calling AP-Title (29 01 87 67). If the AP-Title is customized, 9999981 and the correlated rule 9999990 will not fire, leaving only 9999982–9999984. Also, other scripts built on pyiec61850-ng with default settings will also trigger 9999981.
- **Empty or restricted targets:** if getNameList returns no domains or is blocked, OIDA skips the metadata read probes, so tase2_meta_probe is never set and 9999990 cannot fire (though 9999984 still alerts on the write).
- **False positives:** legitimate ICCP/TASE.2 control-center clients perform getNameList, metadata reads, and write (SetDataValue) operations. Single atomic alerts (9999982–9999984) are lower confidence on their own; 9999990  is the OIDA-specific signal.
