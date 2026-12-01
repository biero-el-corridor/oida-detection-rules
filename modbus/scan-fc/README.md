# Jeu de test, reconnaissance Modbus avec OIDA

Capture produite avec OIDA 1.0.6 contre le mock Modbus du lab OIDA, port 502. Elle sert d'exemple, les règles couvrent la reconnaissance Modbus en général.

Règles :
- 9999960 Report Server ID, code 17, priorité 3
- 9999961 Read Device Identification, code 43, priorité 3
- 9999962 Diagnostics, code 8, priorité 3
- 9999970 Corrélation, plusieurs identifications depuis une même source, priorité 1

Reproduire :
- Activer le module Modbus dans /etc/suricata/suricata.yaml, section modbus, enabled: yes
- suricata -r scan-fc.pcap -S modbus_recon.rules -l logs --runmode single -k none
- cat logs/fast.log

Tests : résultats dans resultats_tests.txt. La capture déclenche les règles d'identification et la corrélation. Un trafic de lecture normal reste silencieux.

Limites :
- Le code 8 parfois incomplet peut ne pas déclencher la règle 9999962.
- Un code 43 isolé peut lever une alerte ponctuelle, la corrélation fait le tri.
