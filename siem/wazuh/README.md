# SIEM bonus: Wazuh (OpenSearch) rules for KNX Suricata alerts

English version. French version: [`README_FR.md`](README_FR.md).

Wazuh is a SIEM based on OpenSearch: the alerts produced by our Suricata rules
(SIDs 9999960-9999977) surface in the Wazuh/OpenSearch dashboard thanks to the
rules XML in this folder. All 14 rules were validated end-to-end on a real
Wazuh manager + agent 4.14.12 lab (see [Validation](#validation)).

## Files

| File | Role |
| --- | --- |
| `rules/knx_suricata_rules.xml` | 14 Wazuh rules (IDs 100101-100115), levels 5-12, MITRE ATT&CK ICS mapping on the correlations |
| `lab/run_lab.sh` | reproducible rootless podman lab (manager + agent) replaying the KNX pcaps and checking the alerts |
| `lab/agent-ossec.conf` | agent config template for the lab (manager address, enrollment, `eve.json` localfile) |

## How the rules hook into Wazuh

Wazuh ships a native Suricata pipeline: the built-in `json` decoder extracts the
`eve.json` fields (`alert.signature_id`, `src_ip`, `dest_ip`...) and the built-in
rule 86600 (`0475-suricata_rules.xml`) covers Suricata messages. Our rules hook
into it with `<if_sid>86600</if_sid>` plus a `<field name="alert.signature_id">`
match. Local rules are evaluated before the generic native rule 86601, so our
levels and MITRE mapping apply.

No custom decoder is needed: a custom `suricata-json` decoder never matches,
because the native `json` decoder is evaluated first (verified in the lab, our
first decoder version was silently ignored for this reason).

SIDs 9999960 and 9999974 (CONNECT) are `noalert` on the Suricata side (xbit
only, no logged alert): they produce no `eve.json` event, so they have no Wazuh
rule (the former rules 100100 and 100110 were removed for this reason).

## Installation

```bash
# 1. manager: drop the rules
sudo cp rules/knx_suricata_rules.xml /var/ossec/etc/rules/
sudo /var/ossec/bin/wazuh-analysisd -t
sudo systemctl restart wazuh-manager

# 2. agent on the Suricata sensor: collect eve.json
#    block to add in the agent's /var/ossec/etc/ossec.conf:
#      <localfile>
#        <log_format>json</log_format>
#        <location>/var/log/suricata/eve.json</location>
#      </localfile>
#    then: sudo systemctl restart wazuh-agent
```

Inject or replay logs only once the agent is enrolled and online: lines read
before the connection to the manager are lost (the read offset advances anyway).

## OpenSearch queries (Wazuh dashboard -> Discover)

Critical correlations only:

```text
rule.id: (100105 OR 100109 OR 100113)
```

All KNX rules:

```text
rule.groups: knx
```

Or directly on the Suricata signature:

```text
data.alert.signature_id: 9999969 OR data.alert.signature_id: 9999973 OR data.alert.signature_id: 9999977
```

## Levels

- level 12 (critical): the 3 correlation rules (100105 / SID 9999969 OIDA TCP,
  100109 / SID 9999973 Nmap, 100113 / SID 9999977 OIDA UDP), with MITRE ATT&CK
  for ICS mapping (T0840, T0846, T0846.003, T0888);
- level 9: probe bursts (100102 / SID 9999962, 100112 / SID 9999976);
- level 7: atomic requests (SEARCH, SEARCH_EXTENDED, DESCRIPTION, bus probes);
- level 5: empty UDP probe (100108 / SID 9999972).

## Validation

Lab of 2026-12-29: Wazuh manager + agent 4.14.12 on rootless podman (network
`siemlab`), Suricata 7.0.10 replaying the 3 reference pcaps (364 alerts in
`eve.json`, plus one explicitly synthetic line for rule 100104). Every rule
was observed in the manager's
`/var/ossec/logs/alerts/alerts.json`:

| Wazuh rule | Suricata SID | Alerts observed |
| --- | --- | --- |
| 100101 | 9999961 | 261 |
| 100102 | 9999962 | 3 |
| 100103 | 9999963 | 2 |
| 100104 | 9999964 | 1 (synthetic line, see note) |
| 100114 | 9999965 | 3 |
| 100115 | 9999966 | 1 |
| 100105 | 9999969 | 26 |
| 100106 | 9999970 | 2 |
| 100107 | 9999971 | 3 |
| 100108 | 9999972 | 2 |
| 100109 | 9999973 | 2 |
| 100111 | 9999975 | 53 |
| 100112 | 9999976 | 1 |
| 100113 | 9999977 | 5 |

Note: no reference pcap emits SID 9999964, so rule 100104 was validated with a
synthetic `eve.json` line (built from a real 9999965 alert with the
`signature_id` changed). `lab/run_lab.sh` generates and injects this marked
line after the pcap replay. The indexer and dashboard were not deployed in the
lab: validation was done on the manager's `alerts.json`; the OpenSearch queries
above apply to a full stack.

Reproduce the lab:

```bash
./lab/run_lab.sh           # mount, inject, count the alerts
./lab/run_lab.sh --cleanup # remove containers and network
```
