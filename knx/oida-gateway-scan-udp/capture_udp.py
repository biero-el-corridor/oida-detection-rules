import os
import socket
import struct
import sys
import time

KNX_PORT = 3671


def is_knx_udp(packet):
    if len(packet) < 42 or packet[12:14] != b"\x08\x00":
        return False
    ip = 14
    ihl = (packet[ip] & 0x0F) * 4
    if ihl < 20 or packet[ip + 9] != 17 or len(packet) < ip + ihl + 8:
        return False
    udp = ip + ihl
    src, dst = struct.unpack("!HH", packet[udp:udp + 4])
    return src == KNX_PORT or dst == KNX_PORT


def main():
    if len(sys.argv) not in (3, 4):
        raise SystemExit(f"Usage: {sys.argv[0]} OUTPUT DURATION_SECONDS [STOP_FILE]")

    output = sys.argv[1]
    duration = float(sys.argv[2])
    stop_file = sys.argv[3] if len(sys.argv) == 4 else None
    if duration <= 0:
        raise SystemExit("DURATION_SECONDS must be positive")

    sock = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    sock.bind(("eth0", 0))
    sock.settimeout(1)
    count = 0

    with open(output, "wb") as cap:
        # Section Header Block and Interface Description Block, Ethernet linktype.
        cap.write(struct.pack("<IIIHHqI", 0x0A0D0D0A, 28, 0x1A2B3C4D, 1, 0, -1, 28))
        cap.write(struct.pack("<IIHHII", 1, 20, 1, 0, 262144, 20))
        deadline = time.monotonic() + duration

        while time.monotonic() < deadline:
            if stop_file and os.path.exists(stop_file):
                break
            try:
                packet, _ = sock.recvfrom(65535)
            except socket.timeout:
                continue
            if not is_knx_udp(packet):
                continue

            timestamp = int(time.time() * 1_000_000)
            padding = (-len(packet)) % 4
            length = 32 + len(packet) + padding
            cap.write(struct.pack(
                "<IIIIIII", 6, length, 0, timestamp >> 32,
                timestamp & 0xFFFFFFFF, len(packet), len(packet),
            ))
            cap.write(packet + b"\x00" * padding)
            cap.write(struct.pack("<I", length))
            cap.flush()
            count += 1

    sock.close()
    if count == 0:
        raise SystemExit(f"No KNX packet captured in {output}")
    print(f"{count} KNX packets captured in {output}")


if __name__ == "__main__":
    main()
