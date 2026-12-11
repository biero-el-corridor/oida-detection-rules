# TASE.2 / ICCP — `oida tase2 --write-point`

Detection rules for OIDA writing a value to a TASE.2 domain point:

    oida tase2 <IP> --write-point <DOMAIN>/<POINT>:<VALUE> --confirm

## Wire Fingerprint

In `write-point.pcap` (`127.0.0.1:58354 -> 127.0.0.1:10103`, 40 packets), OIDA runs a full discovery pass (`enum_host_info()`) before sending the write request:

1. **Frames 4–9 — COTP & MMS Associate (`0xa8`):** Connects using `pyiec61850-ng`'s default calling AP-Title `1.1.1.999` (BER `29 01 87 67`).
2. **Frames 10–17 — Domain Enumeration (`getNameList`, `0xa1`):** Lists VMD domains (`FreeTASE2VCC`, `FreeTASE2ICC1`, `FreeTASE2ICC2`) and domain variables. *(Note: `LLN0$...` names in the server responses come from the `libiec61850`-based mock target, not from OIDA.)*
3. **Frames 18–35 — TASE.2 Metadata Read (`read`, `0xa4`):** Queries `Bilateral_Table_ID`, `Supported_Features`, and `TASE2_Version` on each discovered domain.
4. **Frames 36–37 — Point Write (`write`, `0xa5`):** Sends `SetDataValueRequest` (`invokeID: 14`) writing IEEE-754 float `230.0` (`87 05 08 43 66 00 00`) to `ICC1/Setpoint`.

## Suricata Rules

| SID | Priority | Description |
| --- | --- | --- |
| `9999981` | 3 | MMS `initiate-RequestPDU` with default OIDA AP-Title `1.1.1.999` (`29 01 87 67`) |
| `9999982` | 3 | MMS `getNameList` enumerating VMD domains |
| `9999983` | 3 | MMS `read` probing `Bilateral_Table_ID`, `Supported_Features`, or `TASE2_Version` |
| `9999984` | 2 | MMS `write` (`SetDataValueRequest`) modifying a domain point |
| `9999990` | 1 | Correlation (`xbits` `track ip_pair`, 10 s): association + enumeration + metadata probe + write |

## Test Command

    suricata -r write-point.pcap -S oida_tase2_write-point_detection.rules -l /tmp/tase2-test --runmode single -k none
    cat /tmp/tase2-test/fast.log
