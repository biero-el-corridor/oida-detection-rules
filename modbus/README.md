# Détection d'une reconnaissance Modbus

Ces règles détectent la reconnaissance d'un équipement Modbus, les requêtes d'identification qu'une supervision normale n'envoie pas. Elles visent un comportement, commun à plusieurs outils comme OIDA, smod ou Metasploit modbus_banner_grabbing.

Codes surveillés :
- 17 Report Server ID, identité de l'équipement
- 43 Read Device Identification, constructeur et modèle
- 8 Diagnostics, maintenance rare en exploitation

Points clés :
- Module Modbus de Suricata, code de fonction décodé.
- Lecture des requêtes du client uniquement, indépendant de l'équipement et du simulateur.
- Codes 1 à 6, lectures et écritures classiques, ignorés.
- Une règle de corrélation signale plusieurs identifications depuis une même source.

MITRE ATT&CK ICS : T0846 et T0888, catégorie Discovery.

Dossiers : scan-fc les règles et le test, mitre le mapping, siem la règle Wazuh.
