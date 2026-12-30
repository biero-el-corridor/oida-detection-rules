# MITRE ATT&CK - Modbus `--test-write`

Two ATT&CK Navigator layers for the write-access probing detected by SID `9999906-9999913`,
each with a PNG render. Open a layer in the [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/)
with "Open Existing Layer" to see the techniques highlighted with the scores below.

## ATT&CK for ICS (v20.2)

`attack_navigator_oida_test-write.json` / `attack_navigator_oida_test-write.png`

| Technique | Tactic | Behaviour | SIDs |
|---|---|---|---|
| T1692.001 Command Message | Impair Process Control | FC05/FC06 write-back to the PLC | 9999906, 9999907 (silent); 9999910-9999913 |
| T0836 Modify Parameter | Impair Process Control | Active write probing of setpoints and outputs | 9999906, 9999907 (silent); 9999910, 9999912, 9999913 |
| T0861 Point & Tag Identification | Collection | Mapping writable points across a range | 9999908 (silent); 9999910, 9999912, 9999913 |
| T0888 Remote System Information Discovery | Discovery | FC17 Report Server ID after the initial probe | 9999909 (silent); 9999911 |
| T0801 Monitor Process State | Collection | FC03/FC01 initial and verification reads | 9999908 (silent); arms 9999910, 9999911 |

T1692.001 Command Message replaces the revoked T0855 in the current ICS matrix.

## ATT&CK for Enterprise (v20)

`attack_navigator_oida_test-write_enterprise.json` / `attack_navigator_oida_test-write_enterprise.png`

T1046 Network Service Discovery and T1565.001 Stored Data Manipulation.
