# Règle SIEM Wazuh

Wazuh, SIEM basé sur OpenSearch, lit les alertes Suricata. modbus_recon_wazuh.xml reprend la corrélation, SID 9999970, et la relève au niveau 12.

Tester :
- Coller la règle dans /var/ossec/etc/rules/local_rules.xml, redémarrer le manager
- grep '"signature_id":9999970' eve.json | head -1 | sudo /var/ossec/bin/wazuh-logtest

La règle 100200 se déclenche au niveau 12. Résultat dans wazuh_logtest_output.txt.
