# Règle SIEM Wazuh

Wazuh, SIEM basé sur OpenSearch, lit les alertes Suricata. `ads_set_state_wazuh.xml` les classe en trois niveaux :
- 100211 : un automate a reçu un ordre d'arrêt (STOP, RESET, CONFIG/RECONFIG ou autre état). SID 9999923 à 9999926, niveau 10. La description reprend la signature Suricata, donc l'état demandé.
- 100212 : l'automate a accepté l'arrêt. SID 9999928, niveau 12.
- 100210 : l'arrêt accepté a été précédé d'une identification de l'automate, la séquence d'OIDA. SID 9999929, niveau 13. À traiter comme un incident.

Un arrêt de maintenance déclenche 100211 et 100212 : filtrer les postes d'ingénierie autorisés (`srcip`) plutôt que baisser les niveaux.

Tester :
- Coller les règles dans /var/ossec/etc/rules/local_rules.xml, redémarrer le manager
- `grep '"signature_id":9999929' eve.json | head -1 | sudo /var/ossec/bin/wazuh-logtest`

Résultat pour 9999929, 9999928, 9999923 et 9999926 dans `wazuh_logtest_output.txt`.
