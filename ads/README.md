# Détection d'un arrêt d'automate Beckhoff via ADS

ADS (Automation Device Specification) est le protocole des automates Beckhoff TwinCAT, transporté par AMS/TCP sur le port 48898. La commande `WriteControl` (CmdId 5) change l'état de l'automate : RUN, STOP, RESET, CONFIG.

`oida ads <IP> --set-state <ETAT> --confirm` envoie ce `WriteControl` après avoir lu l'identité (`ReadDeviceInfo`) et l'état courant (`ReadState`) de l'automate. Un automate qui quitte RUN n'exécute plus son programme : c'est l'action à détecter.

Points clés :
- Suricata n'a pas de module ADS : les règles comparent les octets de l'en-tête AMS à une position fixe.
- Un SID par état demandé : STOP (9999923), RESET (9999924), CONFIG/RECONFIG (9999925), tout autre état hors RUN (9999926). Priorité 2 : ordre envoyé.
- L'acceptation par l'automate, corrélée à la requête, est en priorité 1 (9999928), quel que soit le client. 9999929 ajoute l'identification préalable de l'automate, la séquence d'OIDA.
- La remise en RUN n'alerte pas : c'est un redémarrage normal.

Dossiers :
- `set-state` : règles Suricata, captures (attaque dans `pcap/`, bénin dans `legit/`, autres clients dans `variants/`), captures d'écran (`img/`), preuves, lab de capture. `make test-ads` rejoue tout.
- `siem` : règles Wazuh.
- `mitre` : mapping ATT&CK ICS, T0858, T0816, T0881 et T0888.

Limites assumées : un arrêt de maintenance déclenche aussi les alertes, et un client forgé à la main peut contourner les règles. Détail dans `set-state/README.md`.
