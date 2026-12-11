# Règle SIEM Wazuh

Wazuh, SIEM basé sur OpenSearch, lit les alertes Suricata. `ads_set_state_wazuh.xml` les classe en deux niveaux :
- 100211 : un automate a reçu un ordre d'arrêt, ou l'a accepté. SID 9999923 ou 9999924, niveau 10. Peut être de la maintenance.
- 100210 : l'arrêt a été précédé d'une identification de l'automate. SID 9999929, niveau 13. À traiter comme un incident.

Tester :
- Coller les règles dans /var/ossec/etc/rules/local_rules.xml, redémarrer le manager
- `grep '"signature_id":9999929' eve.json | head -1 | sudo /var/ossec/bin/wazuh-logtest`

La règle 100210 se déclenche au niveau 13. Résultat dans `wazuh_logtest_output.txt`.
