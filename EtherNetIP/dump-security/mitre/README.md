# MITRE ATT&CK ICS

## Technique coverage

| Technique | Tactic | Observed behavior | Detection |
| --- | --- | --- | --- |
| [T0888 — Remote System Information Discovery](https://attack.mitre.org/techniques/T0888/) | Discovery | Remote inspection of an EtherNet/IP device's security configuration. OIDA reads attribute `1` (*State*) of CIP classes `0x5D`, `0x5E`, `0x5F` and `0x61`. When certificates are installed, it can also request them with `0x5F/>0/4`. | SIDs `9999801` and `9999802` cover reads shared by the check and the dump. SIDs `9999803` and `9999804` cover the extended inspection. SID `9999809` correlates `A → B → C → D` on one TCP flow. SID `9999810` detects a certificate read request after `0x5F/1/6`. |

SIDs `9999805`–`9999808` track the intermediate transitions, record the certificate CN read at `0x5F/1/6` and reset the inspection state at `0x60/1/1`. They use `flowbits:noalert` to update flow state without generating alerts.

The results and traces are describded inside the [README of the command](../README.md).

## Open the Navigator layer

In [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choose **Open Existing Layer → Upload from local** and select [oida_enip_dump_security_mitre_ics.json](oida_enip_dump_security_mitre_ics.json). The layer highlights T0888 under **Discovery**. The cell comment lists the associated SIDs. The score of 100 controls visual highlighting.

## Navigator matrix screenshot

The screenshot shows the **OIDA EtherNet/IP — dump-security** layer in the ICS matrix, with **T0888 — Remote System Information Discovery** highlighted under **Discovery**.

![ICS matrix highlighting T0888 under Discovery](navigator_ics_matrix.png)