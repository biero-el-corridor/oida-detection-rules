# Règle SIEM Wazuh

Wazuh est un SIEM basé sur OpenSearch. Il sait lire les alertes de Suricata (fichier eve.json) et les classer avec ses propres règles.

La règle oida_wazuh_rule.xml se déclenche quand Wazuh reçoit l'alerte de corrélation OIDA (SID Suricata 9999970) et la fait monter en alerte de niveau 12.

## Comment la tester

1. Installer le manager Wazuh et le démarrer.
2. Coller la règle dans /var/ossec/etc/rules/local_rules.xml, puis redémarrer le manager.
3. Rejouer le pcap de l'attaque dans Suricata pour produire une alerte au format JSON.
4. Envoyer cette alerte au moteur Wazuh :

   grep '"signature_id":9999970' eve.json | head -1 | sudo /var/ossec/bin/wazuh-logtest

La règle 100200 se déclenche au niveau 12. Le résultat est dans wazuh_logtest_output.txt, et la capture d'écran du test est jointe.
