# MITRE ATT&CK ICS

Deux techniques de la catégorie Inhibit Response Function :
- T0816 Device Restart/Shutdown, ordre WriteControl qui fait sortir l'automate de RUN
- T0881 Service Stop, le programme de l'automate ne s'exécute plus

`ads_set_state_mitre_ics.json` s'ouvre dans le MITRE ATT&CK Navigator, Open Existing Layer puis Upload from local. Les techniques apparaissent en rouge, avec les règles en commentaire. Capture dans `navigator_ics_matrix.png`.
