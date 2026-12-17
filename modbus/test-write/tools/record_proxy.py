#!/usr/bin/env python3
"""
Recording TCP proxy -> rebuilds a faithful Modbus/TCP pcap without root.

OIDA connects to this proxy (127.0.0.1:PROXY_PORT); the proxy relays to the
real mock Modbus server (127.0.0.1:TARGET_PORT) and records every application
chunk with a timestamp and direction. On shutdown it synthesises a clean
pcap (full TCP handshake, correct seq/ack, PSH/ACK data segments, FIN teardown)
using scapy, with the attacker as 10.0.0.10 and the PLC as 10.0.0.5:502.
"""
import socket
import threading
import time
import signal
import sys
from scapy.all import Ether, IP, TCP, wrpcap

PROXY_HOST, PROXY_PORT = "127.0.0.1", 5021
TARGET_HOST, TARGET_PORT = "127.0.0.1", 5020
PCAP_OUT = sys.argv[1] if len(sys.argv) > 1 else "capture.pcap"

ATTACKER_IP = "10.0.0.10"
PLC_IP = "10.0.0.5"
PLC_PORT = 502
ATT_MAC = "02:00:00:00:00:10"
PLC_MAC = "02:00:00:00:00:05"

# recorded events: list of connections, each a list of (ts, "c2s"|"s2c", bytes)
connections = []
conn_lock = threading.Lock()
_next_sport = [40000]


def handle(client_sock, client_addr):
    client_sock.settimeout(None)
    events = []
    sport = None
    with conn_lock:
        sport = _next_sport[0]
        _next_sport[0] += 1
    try:
        upstream = socket.create_connection((TARGET_HOST, TARGET_PORT))
    except OSError:
        client_sock.close()
        return

    stop = threading.Event()

    def pump(src, dst, direction):
        src.settimeout(0.5)
        try:
            while not stop.is_set():
                try:
                    data = src.recv(4096)
                except socket.timeout:
                    continue
                except OSError:
                    break
                if not data:
                    break
                events.append((time.time(), direction, data))
                try:
                    dst.sendall(data)
                except OSError:
                    break
        finally:
            stop.set()

    t1 = threading.Thread(target=pump, args=(client_sock, upstream, "c2s"))
    t2 = threading.Thread(target=pump, args=(upstream, client_sock, "s2c"))
    t1.start(); t2.start(); t1.join(); t2.join()
    client_sock.close(); upstream.close()
    with conn_lock:
        connections.append((sport, events))
    print(f"[proxy] connection closed, {len(events)} chunks recorded (total conns={len(connections)})", flush=True)


def build_pcap():
    pkts = []
    for sport, events in connections:
        if not events:
            continue
        t0 = events[0][0] - 0.0005
        cseq = 1000
        sseq = 5000
        # 3-way handshake
        syn = Ether(src=ATT_MAC, dst=PLC_MAC)/IP(src=ATTACKER_IP, dst=PLC_IP)/TCP(sport=sport, dport=PLC_PORT, flags="S", seq=cseq)
        syn.time = t0
        synack = Ether(src=PLC_MAC, dst=ATT_MAC)/IP(src=PLC_IP, dst=ATTACKER_IP)/TCP(sport=PLC_PORT, dport=sport, flags="SA", seq=sseq, ack=cseq+1)
        synack.time = t0 + 0.0001
        ack = Ether(src=ATT_MAC, dst=PLC_MAC)/IP(src=ATTACKER_IP, dst=PLC_IP)/TCP(sport=sport, dport=PLC_PORT, flags="A", seq=cseq+1, ack=sseq+1)
        ack.time = t0 + 0.0002
        pkts += [syn, synack, ack]
        cseq += 1
        sseq += 1
        for ts, direction, data in events:
            if direction == "c2s":
                p = Ether(src=ATT_MAC, dst=PLC_MAC)/IP(src=ATTACKER_IP, dst=PLC_IP)/TCP(sport=sport, dport=PLC_PORT, flags="PA", seq=cseq, ack=sseq)/data
                p.time = ts
                pkts.append(p)
                cseq += len(data)
                # server ACK
                a = Ether(src=PLC_MAC, dst=ATT_MAC)/IP(src=PLC_IP, dst=ATTACKER_IP)/TCP(sport=PLC_PORT, dport=sport, flags="A", seq=sseq, ack=cseq)
                a.time = ts + 0.00005
                pkts.append(a)
            else:
                p = Ether(src=PLC_MAC, dst=ATT_MAC)/IP(src=PLC_IP, dst=ATTACKER_IP)/TCP(sport=PLC_PORT, dport=sport, flags="PA", seq=sseq, ack=cseq)/data
                p.time = ts
                pkts.append(p)
                sseq += len(data)
                a = Ether(src=ATT_MAC, dst=PLC_MAC)/IP(src=ATTACKER_IP, dst=PLC_IP)/TCP(sport=sport, dport=PLC_PORT, flags="A", seq=cseq, ack=sseq)
                a.time = ts + 0.00005
                pkts.append(a)
        # teardown (FIN from client)
        fin = Ether(src=ATT_MAC, dst=PLC_MAC)/IP(src=ATTACKER_IP, dst=PLC_IP)/TCP(sport=sport, dport=PLC_PORT, flags="FA", seq=cseq, ack=sseq)
        fin.time = events[-1][0] + 0.001
        finack = Ether(src=PLC_MAC, dst=ATT_MAC)/IP(src=PLC_IP, dst=ATTACKER_IP)/TCP(sport=PLC_PORT, dport=sport, flags="FA", seq=sseq, ack=cseq+1)
        finack.time = events[-1][0] + 0.0011
        lastack = Ether(src=ATT_MAC, dst=PLC_MAC)/IP(src=ATTACKER_IP, dst=PLC_IP)/TCP(sport=sport, dport=PLC_PORT, flags="A", seq=cseq+1, ack=sseq+1)
        lastack.time = events[-1][0] + 0.0012
        pkts += [fin, finack, lastack]
    pkts.sort(key=lambda p: p.time)
    wrpcap(PCAP_OUT, pkts)
    print(f"[proxy] wrote {len(pkts)} packets across {len(connections)} connections -> {PCAP_OUT}")


def main():
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((PROXY_HOST, PROXY_PORT))
    srv.listen(50)
    srv.settimeout(1.0)
    print(f"[proxy] listening {PROXY_HOST}:{PROXY_PORT} -> {TARGET_HOST}:{TARGET_PORT}")

    def shutdown(*_):
        print("[proxy] shutting down, building pcap...")
        try:
            srv.close()
        except OSError:
            pass
        time.sleep(0.3)
        build_pcap()
        sys.exit(0)

    signal.signal(signal.SIGTERM, shutdown)
    signal.signal(signal.SIGINT, shutdown)
    try:
        while True:
            try:
                c, a = srv.accept()
            except socket.timeout:
                continue
            threading.Thread(target=handle, args=(c, a), daemon=True).start()
    except KeyboardInterrupt:
        shutdown()


if __name__ == "__main__":
    main()
