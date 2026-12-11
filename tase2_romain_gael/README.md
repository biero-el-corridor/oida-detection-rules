# TASE.2 / ICCP (IEC 60870-6) Detection Rules

Detection rules and traffic analysis for OIDA (`oida-ics`) targeting TASE.2 / ICCP (Inter-Control Center Communications Protocol, IEC 60870-6).

## Protocol Overview

- **Application model:** TASE.2 / ICCP (IEC 60870-6) — VCC/ICC domains, Bilateral Tables, and process data points.
- **Wire transport:** MMS (ISO 9506) over ACSE / ISO Presentation / ISO Session / COTP (ISO 8073) / TPKT (RFC 1006).
- **Default port:** `TCP/102` (`TCP/10103` in the local lab capture).

## Folder Structure

- [`write-point/`](write-point/): Suricata rules, capture, and test results for `oida tase2 <IP> --write-point <DOMAIN>/<POINT>:<VALUE> --confirm`.
- [`mitre/`](mitre/): MITRE ATT&CK for ICS Navigator layer (`tase2_write_point_mitre_ics.json`) and matrix view.
- [`siem/`](siem/): Wazuh correlation rules for Suricata alerts (`SID 9999981`–`9999990`).
