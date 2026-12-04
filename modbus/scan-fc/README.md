# Reconnaissance Modbus avec OIDA — oida modbus <IP> --scan-fc

OIDA balaie les codes de fonction d'un équipement Modbus pour l'identifier. Les règles détectent les requêtes d'identification et de diagnostic qu'une supervision normale n'envoie pas, puis corrèlent plusieurs identifications depuis la même source.

Règles :

| SID | Code | Comportement | Priorité |
|-----|------|--------------|----------|
| 9999960 | FC 17 | Report Server ID | 3 |
| 9999961 | FC 43 | Read Device Identification | 3 |
| 9999962 | FC 8 | Diagnostics | 3 |
| 9999970 | 43 après 17 | corrélation identification | 1 |
| 9999971 | 17 après 43 | corrélation, ordre inverse | 1 |

Les deux règles de corrélation couvrent le couple d'identification dans les deux sens. Le balayage général de N codes distincts est couvert par Zeek (`../zeek`) et par la règle de fréquence Wazuh (`../siem`).

Capture de référence : `scan-fc.pcap`, produite avec OIDA 1.0.6 contre le mock Modbus du lab, port 502. Elle contient 13 codes de fonction distincts.

Reproduire :
- Activer le module Modbus dans suricata.yaml, section modbus, enabled: yes
- `suricata -r scan-fc.pcap -S oida_modbus_scan-fc_detection.rules -l logs --runmode single -k none`
- `cat logs/fast.log`

Résultats : `resultats_tests.txt`. La capture déclenche les règles d'identification et la corrélation. Un trafic de lecture normal, codes 1 à 6, reste silencieux.

Limites assumées :
- Les codes 8 et 43 sont aussi émis par de vrais outils de maintenance et d'inventaire. En production, filtrer les stations d'ingénierie autorisées.
- Le code 8 parfois malformé peut ne pas être décodé par le parseur Modbus.
