#!/usr/bin/env python3
"""Synthesize a reference pcap of an OIDA IEC-104 General Interrogation.

A live loopback capture of `oida iec104 127.0.0.1 --interrogate` needs root and
OIDA's c104 extra. Pending that, this builds a spec-correct exchange so the
Suricata rules can be validated now. The IEC-104 request bytes OIDA emits
(STARTDT act, then C_IC_NA_1) are mandated by the standard and identical to any
conformant client, so the atomic rules match this capture exactly as they match
a live one.

Run `suricata -r oida_iec104_interrogate.pcap -S <rules> --runmode single -k none`
(the repo's test uses `-k none`, so TCP/IP checksums are left zero here).

Usage: python3 make_pcap.py   # writes oida_iec104_interrogate.pcap
"""

import struct
import time

CLIENT_IP = "127.0.0.1"
SERVER_IP = "127.0.0.1"
CLIENT_PORT = 51000
SERVER_PORT = 2404

# IEC-104 payloads -----------------------------------------------------------
STARTDT_ACT = bytes.fromhex("680407000000")  # U-frame: STARTDT activation
STARTDT_CON = bytes.fromhex("68040b000000")  # U-frame: STARTDT confirmation
# APCI (I-frame, N(S)=0 N(R)=0) + ASDU: C_IC_NA_1 (0x64), VSQ=1, COT=act (06 00),
# Common Address=1 (01 00), IOA=0 (00 00 00), QOI=20 (0x14 = global interrogation).
GEN_INTERROGATION = bytes.fromhex("680e0000000064010600010000000014")
# RTU reply: C_IC_NA_1 activation-confirmation, COT=7 (07 00). APCI N(S)=0,
# N(R)=1 (acks the client I-frame) -> control octets 00 00 02 00.
GEN_INTERROGATION_CON = bytes.fromhex("680e0000020064010700010000000014")


def ipv4(src: str, dst: str, payload: bytes, proto: int = 6) -> bytes:
    total_len = 20 + len(payload)
    s = [int(x) for x in src.split(".")]
    d = [int(x) for x in dst.split(".")]
    hdr = struct.pack(
        "!BBHHHBBH4B4B",
        0x45, 0x00, total_len, 0x0000, 0x4000, 64, proto, 0x0000,
        *s, *d,
    )
    return hdr + payload


def tcp(sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"") -> bytes:
    offset_flags = (5 << 12) | flags  # data offset 5 (20 bytes), no options
    hdr = struct.pack("!HHIIHHHH", sport, dport, seq, ack, offset_flags, 65535, 0, 0)
    return hdr + payload


# Ethernet (loopback-ish): dummy MACs, IPv4 ethertype.
ETH = bytes.fromhex("000000000000") + bytes.fromhex("000000000000") + b"\x08\x00"

FIN = 0x01
SYN = 0x02
PSH = 0x08
ACK = 0x10


def frame(seq: int, ack: int, flags: int, payload: bytes, from_client: bool) -> bytes:
    if from_client:
        sport, dport, sip, dip = CLIENT_PORT, SERVER_PORT, CLIENT_IP, SERVER_IP
    else:
        sport, dport, sip, dip = SERVER_PORT, CLIENT_PORT, SERVER_IP, CLIENT_IP
    seg = tcp(sport, dport, seq, ack, flags, payload)
    return ETH + ipv4(sip, dip, seg)


def main() -> None:
    packets = []
    cseq, sseq = 1000, 5000

    # 3-way handshake.
    packets.append(frame(cseq, 0, SYN, b"", True))
    packets.append(frame(sseq, cseq + 1, SYN | ACK, b"", False))
    cseq += 1
    packets.append(frame(cseq, sseq + 1, ACK, b"", True))
    sseq += 1

    # STARTDT act -> con.
    packets.append(frame(cseq, sseq, PSH | ACK, STARTDT_ACT, True))
    cseq += len(STARTDT_ACT)
    packets.append(frame(sseq, cseq, PSH | ACK, STARTDT_CON, False))
    sseq += len(STARTDT_CON)

    # General Interrogation (client -> server).
    packets.append(frame(cseq, sseq, PSH | ACK, GEN_INTERROGATION, True))
    cseq += len(GEN_INTERROGATION)

    # General Interrogation activation-confirmation (server -> client).
    packets.append(frame(sseq, cseq, PSH | ACK, GEN_INTERROGATION_CON, False))
    sseq += len(GEN_INTERROGATION_CON)

    # Teardown.
    packets.append(frame(cseq, sseq, FIN | ACK, b"", True))

    with open("oida_iec104_interrogate.pcap", "wb") as fh:
        # pcap global header: magic, v2.4, tz 0, sigfigs 0, snaplen, LINKTYPE_EN10MB(1)
        fh.write(struct.pack("!IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1))
        ts = int(time.time())
        for i, pkt in enumerate(packets):
            fh.write(struct.pack("!IIII", ts, i * 1000, len(pkt), len(pkt)))
            fh.write(pkt)
    print(f"wrote oida_iec104_interrogate.pcap ({len(packets)} packets)")


if __name__ == "__main__":
    main()
