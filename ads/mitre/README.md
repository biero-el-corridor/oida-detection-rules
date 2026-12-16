# MITRE ATT&CK ICS

- T0858 Change Operating Mode (Execution, Evasion) : WriteControl qui fait passer l'automate de RUN à STOP, RESET, CONFIG ou un autre état. SID 9999923 à 9999926, 9999928.
- T0816 Device Restart/Shutdown (Inhibit Response Function) : l'automate accepte l'arrêt. SID 9999928, 9999929.
- T0881 Service Stop (Inhibit Response Function) : le programme de l'automate ne s'exécute plus. SID 9999928, 9999929.
- T0888 Remote System Information Discovery (Discovery) : ReadDeviceInfo et ReadState avant l'arrêt. Marqueurs sans alerte, utilisés par 9999929.

`ads_set_state_mitre_ics.json` s'ouvre dans le MITRE ATT&CK Navigator, Open Existing Layer puis Upload from local. Les techniques couvertes par une alerte apparaissent en rouge, T0888 (marqueur seul) en orange, avec les règles en commentaire. Capture dans `navigator_ics_matrix.png`.
