# Wazuh SIEM rule

`ads_set_state_wazuh.xml` ranks the Suricata alerts in four levels:
- 100213: back to RUN, SID 9999927, level 10.
- 100211: stop order, SID 9999923 to 9999926, level 10.
- 100212: stop accepted, SID 9999928, level 12.
- 100210: identification then stop accepted, SID 9999929, level 13.

Test:
- Paste the rules into /var/ossec/etc/rules/local_rules.xml, restart the manager
- `grep '"signature_id":9999929' eve.json | head -1 | sudo /var/ossec/bin/wazuh-logtest`
