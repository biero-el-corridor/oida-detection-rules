# Détection d'une reconnaissance Modbus

Détection de la reconnaissance d'un équipement Modbus : les requêtes d'identification et de diagnostic qu'une supervision normale n'envoie pas. Comportement commun à OIDA, smod, Metasploit modbus_banner_grabbing.

Codes surveillés : 17 Report Server ID, 43 Read Device Identification, 8 Diagnostics.

Points clés :
- Module Modbus de Suricata, code de fonction de la requête cliente. Indépendant de l'équipement et du simulateur.
- Codes 1 à 6, lectures et écritures normales, ignorés.
- Corrélation ordre-indépendante sur le couple d'identification 17 et 43.

Dossiers :
- `scan-fc` : règles Suricata, capture de référence, tests.
- `modbus -i` : empreinte de `oida modbus <IP> -i`, identification de l'équipement (0x11 puis 0x2B/0x0E catégories 01 à 04). Règles Suricata, captures de référence et de validation, outils du lab.
- `zeek` : détection comportementale, comptage des codes distincts par source.
- `siem` : règles Wazuh, escalade par corrélation et par fréquence.
- `mitre` : mapping ATT&CK ICS, T0846 et T0888.

Angles complémentaires : Suricata détecte par signature de code, Zeek par comportement sur N codes distincts, Wazuh centralise et escalade. Seules les règles Suricata entrent dans le set global `oida_detection.rules`.

Limites assumées : les codes 8 et 43 existent aussi dans du trafic de maintenance légitime. Régler les seuils et lister les stations autorisées après observation du trafic normal.

MITRE ATT&CK ICS : T0846 et T0888, catégorie Discovery.
