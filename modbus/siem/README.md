# Règle SIEM Wazuh

Wazuh, SIEM basé sur OpenSearch, lit les alertes Suricata. `modbus_recon_wazuh.xml` ajoute deux voies d'escalade :
- 100200 : corrélation Suricata, SID 9999970 ou 9999971, niveau 12.
- 100202 puis 100201 : une alerte recon unitaire au niveau 5, puis une règle de fréquence qui monte au niveau 12 quand 4 requêtes recon viennent de la même source en 60 s.

La fréquence couvre le balayage même quand la corrélation Suricata ne part pas, par exemple un scan qui n'utilise pas le couple 17 et 43.

Tester :
- Coller les règles dans /var/ossec/etc/rules/local_rules.xml, redémarrer le manager
- `grep '"signature_id":9999970' eve.json | head -1 | sudo /var/ossec/bin/wazuh-logtest`

La règle 100200 se déclenche au niveau 12. Résultat dans `wazuh_logtest_output.txt`.
