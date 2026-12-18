"""IHM lÃ©gitime simulÃ©e : lit les registres toutes les secondes et change parfois la consigne.

Part de l'adresse 127.0.0.20 pour Ãªtre distinguÃ©e de l'attaquant (127.0.0.1) dans Wireshark.
ArrÃªt : Ctrl+C
"""
import random
import time

from pymodbus.client import ModbusTcpClient

AUTOMATE = "127.0.0.1"
PORT = 502
SOURCE_IHM = "127.0.0.20"
REGISTRE_CONSIGNE = 3

c = ModbusTcpClient(AUTOMATE, port=PORT, source_address=(SOURCE_IHM, 0))
if not c.connect():
    raise SystemExit(f"Connexion impossible a {AUTOMATE}:{PORT} - le conteneur 'automate' tourne-t-il ?")
print(f"IHM connectee depuis {SOURCE_IHM} vers {AUTOMATE}:{PORT}")

n = 0
try:
    while True:
        rr = c.read_holding_registers(0, count=10)        # 0x03 toutes les secondes
        print("lecture", rr.registers)
        n += 1
        if n % 15 == 0:                                   # toutes les 15 s, nouvelle consigne normale
            v = random.randint(1200, 1300)
            c.write_register(REGISTRE_CONSIGNE, v)        # 0x06 lÃ©gitime
            print("ecriture consigne", v)
        time.sleep(1)
except KeyboardInterrupt:
    print("Arret de l'IHM")
finally:
    c.close()
