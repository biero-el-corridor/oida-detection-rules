#!/usr/bin/env python3
"""Client pyads (outil d'ingenierie / supervision) contre ads_mock.py.

Usage : python3 pyads_client.py <supervision|recon_stop> [--host 127.0.0.1]

- supervision : 10 ReadState puis WriteControl RUN. Trafic legitime, ne doit
  declencher aucune alerte.
- recon_stop  : read_device_info, read_state, write_control(STOP). Meme
  sequence qu'OIDA, faite par un client legitime : la regle ne peut pas les
  distinguer (voir README, limites).
"""
import argparse

import pyads


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("mode", choices=["supervision", "recon_stop"])
    ap.add_argument("--host", default="127.0.0.1")
    a = ap.parse_args()
    plc = pyads.Connection(f"{a.host}.1.1", pyads.PORT_TC3PLC1, a.host)
    with plc:
        if a.mode == "supervision":
            for _ in range(10):
                print("state", plc.read_state())
            plc.write_control(pyads.ADSSTATE_RUN, 0, 0, pyads.PLCTYPE_BYTE)
        else:
            print("device", plc.read_device_info())
            print("state", plc.read_state())
            plc.write_control(pyads.ADSSTATE_STOP, 0, 0, pyads.PLCTYPE_BYTE)
        print("done")


if __name__ == "__main__":
    main()
