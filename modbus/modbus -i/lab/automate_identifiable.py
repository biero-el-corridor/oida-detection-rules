"""Automate simule qui repond a l'identification Modbus (FC 0x2B/0x0E et FC 0x11).

Sert de cible "realiste" pour `oida modbus 127.0.0.1 --port 5020 -i` :
contrairement au simulateur OIDA, il renvoie une vraie identite (categorie
basique + normale), ce qui permet d'observer ce qui fuit dans la reponse.

Ecoute sur 127.0.0.1:5020 par defaut, ou sur le port donne en argument
(ex. `python automate_identifiable.py 502`). Arret : Ctrl+C
"""
import logging
import sys

from pymodbus import ModbusDeviceIdentification
from pymodbus.datastore import (
    ModbusDeviceContext,
    ModbusSequentialDataBlock,
    ModbusServerContext,
)
from pymodbus.server import StartTcpServer

ADRESSE = ("127.0.0.1", int(sys.argv[1]) if len(sys.argv) > 1 else 5020)

# Identite annoncee (objets MEI). Categorie basique = 0x00-0x02, normale = 0x03-0x06.
identite = ModbusDeviceIdentification(
    info_name={
        "VendorName": "Schneider Electric",           # 0x00
        "ProductCode": "BMXP342020",                  # 0x01
        "MajorMinorRevision": "3.40",                 # 0x02
        "VendorUrl": "https://www.se.com",            # 0x03
        "ProductName": "Modicon M340",                # 0x04
        "ModelName": "BMX P34 2020",                  # 0x05
        "UserApplicationName": "Station de pompage",  # 0x06
    }
)

# Quelques registres pour que l'automate reponde aussi aux lectures.
# (pymodbus 3.15 numerote les blocs a partir de 1 : le bloc 1 correspond a l'adresse Modbus 0)
memoire = ModbusDeviceContext(
    co=ModbusSequentialDataBlock(1, [0] * 100),
    di=ModbusSequentialDataBlock(1, [0] * 100),
    hr=ModbusSequentialDataBlock(1, [1, 1, 0, 1234] + [0] * 96),
    ir=ModbusSequentialDataBlock(1, [0] * 100),
)
contexte = ModbusServerContext(devices=memoire, single=True)

if __name__ == "__main__":
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(message)s")
    print(f"Automate identifiable en ecoute sur {ADRESSE[0]}:{ADRESSE[1]}")
    StartTcpServer(context=contexte, identity=identite, address=ADRESSE)
