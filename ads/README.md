# Detecting a Beckhoff PLC stop over ADS

ADS (Automation Device Specification) is the protocol of Beckhoff TwinCAT PLCs, carried by AMS/TCP on port 48898. The `WriteControl` command (CmdId 5) changes the PLC state: RUN, STOP, RESET, CONFIG.

Suricata has no ADS module, so the rules compare the AMS header bytes at a fixed position.

Folders:
- `set-state`: Suricata rules, captures, `make test-ads`.
- `set-state/siem`: Wazuh rules.
- `set-state/mitre`: ATT&CK ICS mapping.
