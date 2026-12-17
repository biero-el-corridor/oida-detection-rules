# Outils de reproduction

- `mock_modbus_server.py` — automate Modbus émulé (adapté du mock d'OIDA ;
  port configurable via `MOCK_PORT`, défaut 5020, bind 127.0.0.1). Aucun matériel requis.
- `record_proxy.py` — proxy TCP enregistreur : relaie OIDA↔automate et reconstruit
  un PCAP Modbus/TCP propre (attaquant 10.0.0.10, PLC 10.0.0.5:502). SIGTERM pour écrire le pcap.
- `requirements.txt` — `oida-ics[modbus]` + `scapy` (uniquement pour RE-capturer ;
  la validation des règles ne nécessite que Suricata).

Note : le proxy n'enregistre une connexion qu'à sa fermeture complète ; laisser
~1 s entre deux lancements OIDA avant le SIGTERM (voir README §6).
