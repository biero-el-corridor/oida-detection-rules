# Détection d'une reconnaissance Modbus

Détection de la reconnaissance d'un équipement Modbus : les requêtes d'identification et de diagnostic qu'une supervision normale n'envoie pas. Comportement commun à OIDA, smod, Metasploit modbus_banner_grabbing.

Codes surveillés : 17 Report Server ID, 43 Read Device Identification, et la séquence de sondage 25-34.

Points clés :
- Module Modbus de Suricata, code de fonction de la requête cliente. Indépendant de l'équipement et du simulateur.
- Codes 1 à 6, lectures et écritures normales, ignorés.
- Corrélation ordre-indépendante sur le couple d'identification 17 et 43.

Dossiers :
- `scan-fc` : reconnaissance des codes de fonction (`oida modbus <IP> --scan-fc`). Règles Suricata, capture de référence et tests, plus ses sous-dossiers `scan-fc/zeek` (comptage des codes distincts par source), `scan-fc/siem` (règles Wazuh) et `scan-fc/mitre` (ATT&CK ICS T0846, T0888). Exclu du set global `oida_detection.rules` : ses SID entrent en collision avec les règles KNX et CoAP.
- `test-write` : sondage d'accès en écriture (`oida modbus <IP> --test-write --confirm`, SID 9999906-9999913). Contient `test-write/pcap`, `test-write/evidence` et `test-write/mitre` (ATT&CK ICS T1692.001, T0836, T0861, T0888, T0801). Intégré au set global.

Points clés :
- Pour `scan-fc`, les lectures et écritures courantes (codes 1 à 6) sont ignorées afin de cibler la reconnaissance (code 17, code 43, diagnostics).
- Pour `test-write`, les opérations unitaires (FC01/03/05/06/17) sont silencieuses (`flowbits:noalert`) et seules les corrélations déclenchent une alerte.

Angles complémentaires : Suricata détecte par signature de code, Zeek par comportement sur N codes distincts, Wazuh centralise et escalade.

Limites assumées : les codes 17 et 43, ainsi que les séquences lecture/écriture de maintenance, existent aussi dans du trafic légitime. Régler les seuils et lister les stations d'ingénierie autorisées après observation du trafic normal.
