#!/usr/bin/env python3
"""Minimal Beckhoff ADS (AMS/TCP) mock server for lab captures.

Answers only what `oida ads <IP> [-i] [--set-state STATE --confirm]`
needs: ReadDeviceInfo, ReadState, WriteControl, plus symbol access
(ReadWrite INFOBYNAMEEX / HNDBYNAME, Read / Write VALBYHND, RELEASEHND).
WriteControl to a state outside 1..16 is refused (ADSERR_DEVICE_INVALIDSTATE).

Usage: python3 ads_mock.py [--host 127.0.0.1] [--port 48898]
"""
import argparse
import socket
import struct
import threading

# name -> (iGroup, iOffs, size, adsDataType, type string, raw value)
SYMBOLS = {
    "MAIN.bStart": (0x4020, 0, 1, 33, "BOOL", bytearray(b"\x00")),
    "MAIN.iSetpoint": (0x4020, 2, 2, 2, "INT", bytearray(struct.pack("<h", 50))),
    "MAIN.rTemperature": (0x4020, 4, 4, 4, "REAL", bytearray(struct.pack("<f", 21.5))),
}
HANDLES = {}
NEXT_HANDLE = [0x1000]
ADS_STATE = [5]  # RUN

ERR_NOERR = 0
ERR_SYMBOL_NOT_FOUND = 0x710
ERR_INVALID_GRP = 0x702
ERR_INVALID_STATE = 0x712


def symbol_entry(name):
    grp, offs, size, dtype, tname, _ = SYMBOLS[name]
    n, t, c = name.encode(), tname.encode(), b""
    strings = n + b"\x00" + t + b"\x00" + c + b"\x00"
    body = struct.pack("<IIIII", grp, offs, size, dtype, 0x8) + struct.pack(
        "<HHH", len(n), len(t), len(c)) + strings
    return struct.pack("<I", 4 + len(body)) + body


def handle(cmd, data):
    """Return the ADS response payload (without AMS header)."""
    if cmd == 0x0001:  # ReadDeviceInfo
        return struct.pack("<IBBH", 0, 3, 1, 4024) + b"Mock TwinCAT 3 \x00"
    if cmd == 0x0004:  # ReadState
        return struct.pack("<IHH", 0, ADS_STATE[0], 0)
    if cmd == 0x0005:  # WriteControl
        state = struct.unpack_from("<H", data, 0)[0]
        if not 1 <= state <= 16:
            return struct.pack("<I", ERR_INVALID_STATE)
        ADS_STATE[0] = state
        return struct.pack("<I", 0)
    if cmd == 0x0002:  # Read
        grp, offs, length = struct.unpack_from("<III", data, 0)
        if grp == 0xF005 and offs in HANDLES:
            raw = bytes(SYMBOLS[HANDLES[offs]][5])[:length]
            return struct.pack("<II", 0, len(raw)) + raw
        return struct.pack("<II", ERR_INVALID_GRP, 0)
    if cmd == 0x0003:  # Write
        grp, offs, length = struct.unpack_from("<III", data, 0)
        payload = data[12:12 + length]
        if grp == 0xF005 and offs in HANDLES:
            SYMBOLS[HANDLES[offs]][5][:] = payload
            print(f"[mock] {HANDLES[offs]} <- {payload.hex()}", flush=True)
            return struct.pack("<I", 0)
        if grp == 0xF006:
            HANDLES.pop(struct.unpack_from("<I", payload, 0)[0], None)
            return struct.pack("<I", 0)
        return struct.pack("<I", ERR_INVALID_GRP)
    if cmd == 0x0009:  # ReadWrite
        grp, offs, rlen, wlen = struct.unpack_from("<IIII", data, 0)
        name = data[16:16 + wlen].split(b"\x00")[0].decode(errors="replace")
        if name not in SYMBOLS:
            return struct.pack("<II", ERR_SYMBOL_NOT_FOUND, 0)
        if grp == 0xF009:  # INFOBYNAMEEX
            entry = symbol_entry(name)
            return struct.pack("<II", 0, len(entry)) + entry
        if grp == 0xF003:  # HNDBYNAME
            h = NEXT_HANDLE[0]
            NEXT_HANDLE[0] += 1
            HANDLES[h] = name
            return struct.pack("<III", 0, 4, h)
        return struct.pack("<II", ERR_INVALID_GRP, 0)
    return struct.pack("<I", 0x701)  # service not supported


def recv_exact(sock, n):
    buf = b""
    while len(buf) < n:
        chunk = sock.recv(n - len(buf))
        if not chunk:
            raise ConnectionError
        buf += chunk
    return buf


def serve(conn):
    try:
        while True:
            _, length = struct.unpack("<HI", recv_exact(conn, 6))
            ams = recv_exact(conn, length)
            tgt, tport, src, sport = ams[0:6], ams[6:8], ams[8:14], ams[14:16]
            cmd, _flags, dlen, _err, invoke = struct.unpack_from("<HHIII", ams, 16)
            resp = handle(cmd, ams[32:32 + dlen])
            hdr = src + sport + tgt + tport + struct.pack(
                "<HHIII", cmd, 0x0005, len(resp), 0, invoke)
            conn.sendall(struct.pack("<HI", 0, 32 + len(resp)) + hdr + resp)
    except (ConnectionError, struct.error):
        pass
    finally:
        conn.close()


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=48898)
    a = ap.parse_args()
    srv = socket.socket()
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((a.host, a.port))
    srv.listen(8)
    print(f"[mock] ADS listening on {a.host}:{a.port}", flush=True)
    while True:
        c, _ = srv.accept()
        threading.Thread(target=serve, args=(c,), daemon=True).start()


if __name__ == "__main__":
    main()
