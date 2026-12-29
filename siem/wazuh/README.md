# SIEM bonus: Wazuh (OpenSearch) rules for KNX Suricata alerts

English version. French version: [`README_FR.md`](README_FR.md).

Wazuh is a SIEM based on OpenSearch: the alerts produced by our Suricata rules
(SIDs 9999960-9999977) surface in the Wazuh/OpenSearch dashboard thanks to the
two XML files in this folder.

## Files

| File | Role |
| --- | --- |
| `decoders/knx_suricata_decoder.xml` | JSON decoder for Suricata's `eve.json` (flattened fields: `alert.signature_id`, `src_ip`, `dest_ip`...) |
| `rules/knx_suricata_rules.xml` | 14 Wazuh rules (IDs 100100-100113), levels 5-12, MITRE ATT&CK ICS mapping on the correlations |

## Installation (Wazuh manager node)

```bash
# 1. drop the decoder and the rules
sudo cp decoders/knx_suricata_decoder.xml /var/ossec/etc/decoders/
sudo cp rules/knx_suricata_rules.xml       /var/ossec/etc/rules/

# 2. collect Suricata's eve.json log (Wazuh agent on the sensor):
#    block to add in the agent's /var/ossec/etc/ossec.conf:
#      <localfile>
#        <log_format>json</log_format>
#        <location>/var/log/suricata/eve.json</location>
#      </localfile>

# 3. validate and restart
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager   # manager; wazuh-agent on the sensor
```

## OpenSearch query (Wazuh dashboard -> Discover)

```text
rule.id: (100100 OR 100105 OR 100109 OR 100113)
```

or directly on the Suricata signature:

```text
data.alert.signature_id: 9999969 OR data.alert.signature_id: 9999973 OR data.alert.signature_id: 9999977
```

## Levels

- level 12 (critical): the 3 correlation rules (9999969 OIDA TCP, 9999973 Nmap,
  9999977 OIDA UDP), with MITRE ATT&CK for ICS mapping (T0840, T0846,
  T0846.003, T0888);
- level 9: probe bursts (9999962, 9999976);
- level 7: atomic requests (CONNECT, SEARCH, DESCRIPTION, probes);
- level 5: empty UDP probe (9999972).

Rev 2 note: SIDs 9999960 and 9999974 (CONNECT) move to `noalert` on the
Suricata side (xbit only, no logged alert) - Wazuh rules 100100 and 100110
therefore stay dormant while those SIDs emit no alert.
