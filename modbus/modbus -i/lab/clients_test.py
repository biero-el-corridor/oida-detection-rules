"""Clients Modbus de validation des regles (aucun n'est OIDA).
Usage : python clients_test.py <scenario> [port]
Chaque scenario affiche le port source TCP de chaque connexion, pour relier
les alertes Suricata au scenario.

Scenarios :
  legit-identite      outil d'inventaire : UNE demande d'identification basique (01)
  legit-inventaire    supervision : identification basique toutes les 3 s (x3), meme connexion
  legit-ihm-serverid  IHM qui envoie 0x11 a la connexion puis lit des registres
  autre-outil         recon scriptee (pymodbus) : 0x11 puis 01, 02, 03 (comme -i, autre outil)
  outil-lent          meme recon que autre-outil mais 2 s entre chaque requete
  contournement       recon repartie : chaque requete dans une connexion differente
"""
import sys
import time
from pymodbus.client import ModbusTcpClient

PORT = int(sys.argv[2]) if len(sys.argv) > 2 else 502


def connexion(label):
    c = ModbusTcpClient("127.0.0.1", port=PORT, source_address=("127.0.0.30", 0))
    if not c.connect():
        raise SystemExit(f"connexion impossible a 127.0.0.1:{PORT}")
    print(f"[{label}] connexion depuis le port source {c.socket.getsockname()[1]}", flush=True)
    return c


def identite(c, code):
    r = c.read_device_information(read_code=code)
    print(f"  2B 0E {code:02d} -> {getattr(r, 'information', r)}", flush=True)


def server_id(c):
    r = c.report_device_id()
    print(f"  11 -> {getattr(r, 'identifier', r)}", flush=True)


scenario = sys.argv[1]

if scenario == "legit-identite":
    c = connexion(scenario); identite(c, 1); c.close()

elif scenario == "legit-inventaire":
    c = connexion(scenario)
    for _ in range(3):
        identite(c, 1); time.sleep(3)
    c.close()

elif scenario == "legit-ihm-serverid":
    c = connexion(scenario); server_id(c)
    for _ in range(5):
        c.read_holding_registers(0, count=10); time.sleep(1)
    c.close()

elif scenario in ("autre-outil", "outil-lent"):
    pause = 2 if scenario == "outil-lent" else 0
    c = connexion(scenario); server_id(c)
    for code in (1, 2, 3):
        time.sleep(pause); identite(c, code)
    c.close()

elif scenario == "contournement":
    c = connexion(scenario + "-11"); server_id(c); c.close()
    for code in (1, 2, 3):
        c = connexion(f"{scenario}-{code:02d}"); identite(c, code); c.close()

else:
    raise SystemExit(__doc__)
