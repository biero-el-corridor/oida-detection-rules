# Mapping MITRE ATT&CK ICS

Le scan de codes de fonction Modbus d'OIDA correspond à deux techniques ICS de la tactique Discovery.

| Technique | Nom | Ce qui correspond |
|---|---|---|
| T0846 | Remote System Discovery | Le balayage des codes de fonction pour découvrir ce que l'automate accepte |
| T0888 | Remote System Information Discovery | Les codes 17 (Report Server ID) et 43 (MEI) qui récupèrent constructeur et modèle |

Le fichier oida_modbus_scan-fc_mitre_ics.json est une couche prête à ouvrir dans le MITRE ATT&CK Navigator (mitre-attack.github.io/attack-navigator, Open Existing Layer, Upload from local). Les deux techniques y sont surlignées, avec en commentaire les SID des règles Suricata qui les détectent.

La capture navigator_ics_matrix.png montre les deux techniques dans la matrice ICS.
