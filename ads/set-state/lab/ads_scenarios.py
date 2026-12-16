#!/usr/bin/env python3
"""Client ADS brut pour generer des scenarios de test contre ads_mock.py.

Chaque scenario = une connexion TCP, une suite de requetes ADS.
Usage : python3 ads_scenarios.py <scenario> [--host 127.0.0.1] [--port 48898]
"""
import argparse
import socket
import struct

INVALID, RUN, STOP, SHUTDOWN = 0, 5, 6, 12

# (CmdId, donnees ADS)
DEVINFO = (0x0001, b"")
READSTATE = (0x0004, b"")


def writecontrol(state, data=b"\x00"):
    return (0x0005, struct.pack("<HHI", state, 0, len(data)) + data)


SCENARIOS = {
    # client legitime facon pyads : identification, etat, arret (meme sequence qu'OIDA)
    "recon_stop": [DEVINFO, READSTATE, writecontrol(STOP)],
    # arret puis redemarrage dans la meme connexion (faux positif flowbits)
    "stop_then_run": [DEVINFO, READSTATE, writecontrol(STOP), writecontrol(RUN)],
    # arret seul, sans reconnaissance
    "stop_only": [writecontrol(STOP)],
    # arret sans donnees (WriteLen = 0)
    "stop_nodata": [DEVINFO, READSTATE, writecontrol(STOP, b"")],
    # etat hors liste OIDA
    "shutdown": [DEVINFO, READSTATE, writecontrol(SHUTDOWN)],
    # etat invalide, refuse par l'automate : ordre vu, pas d'arret confirme
    "invalid_refused": [DEVINFO, READSTATE, writecontrol(INVALID)],
    # redemarrage seul : ne doit rien declencher
    "run_only": [DEVINFO, READSTATE, writecontrol(RUN)],
}

TARGET = bytes([127, 0, 0, 1, 1, 1]) + struct.pack("<H", 851)
SOURCE = bytes([127, 0, 0, 1, 1, 2]) + struct.pack("<H", 32905)


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError("connexion fermee")
        buf += chunk
    return buf


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("scenario", choices=sorted(SCENARIOS))
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=48898)
    a = ap.parse_args()
    with socket.create_connection((a.host, a.port), timeout=5) as s:
        for invoke, (cmd, data) in enumerate(SCENARIOS[a.scenario], start=1):
            ams = TARGET + SOURCE + struct.pack("<HHIII", cmd, 0x0004, len(data), 0, invoke) + data
            s.sendall(struct.pack("<HI", 0, len(ams)) + ams)
            _, length = struct.unpack("<HI", recv_exact(s, 6))
            resp = recv_exact(s, length)
            result = struct.unpack_from("<I", resp, 32)[0]
            print(f"[{a.scenario}] cmd={cmd} invoke={invoke} result={result}")


if __name__ == "__main__":
    main()
