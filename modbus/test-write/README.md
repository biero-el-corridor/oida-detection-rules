# Modbus `--test-write` detection (OIDA)

Suricata rules for `oida modbus <IP> --test-write`, the OIDA command that probes where a
Modbus/TCP device accepts writes. In safe mode (default) OIDA reads a range of registers or
coils, then writes each value back unchanged to confirm the address is writable.

```bash
oida modbus <IP> --test-write --confirm            # holding registers: FC03 read, FC06 write-back, verify read
oida modbus <IP> --test-write -R coil --confirm    # coils: FC01 read, FC05 write-back, verify read
```

Only `--test-write` is covered here, not the `--scan-fc` reconnaissance (see [`../scan-fc/`](../scan-fc/)).

## What the command does

Source: [`write_ops.py`](https://github.com/f0rw4rd/oida/blob/main/src/oida/protocols/modbus/scanner_mixins/write_ops.py)
and `scanner.py` (`_test_write_access_safe`). OIDA sends a single FC03 probe (addr 0, count 1),
then FC17 Report Server ID to identify the device, reads the target range in batch (FC03/FC01),
then loops address by address to write the value back (FC06/FC05) and read it again to verify.
The network signature is: probe, identify, batch read, then write-back interleaved with verify
reads.

`--test-write` requires `--confirm` under OIDA v1.1.0; without it OIDA refuses and sends no
traffic. `--test-write-thorough` is the destructive variant: it writes a different value then
restores the original, so the register is modified for a moment. Do not add `-r <range>`: the
range form runs OIDA's function-code discovery first, and that discovery sends mutating probes
(a coil set to ON at address 0, a `0` written to register 0, plus FC15/FC16/FC23) before the
write test, so it changes device state.

```mermaid
sequenceDiagram
    participant O as OIDA
    participant P as PLC / Modbus server
    O->>P: FC03 probe (addr 0, count 1)
    P-->>O: response
    O->>P: FC17 Report Server ID
    P-->>O: identity
    O->>P: FC03/FC01 batch read (range)
    P-->>O: current values
    loop for each address
        O->>P: FC06/FC05 write same value back
        P-->>O: write echo
        O->>P: FC03/FC01 verify read
        P-->>O: current value
    end
```

The real console output of both runs is in
[`evidence/oida_test_write_output.txt`](evidence/oida_test_write_output.txt).

## The captures

Real tcpdump captures of the OIDA v1.1.0 client running `--test-write --confirm` against a
pymodbus server on loopback (`tcpdump -i lo -w <pcap> 'tcp port 502'`), so the addresses are
`127.0.0.1`. pymodbus as the target also doubles as a check against a generic Modbus server
rather than a single simulator.

- [`pcap/test-write.pcap`](pcap/test-write.pcap): a holding, coil, holding sweep from the same source.
- [`pcap/regs_only.pcap`](pcap/regs_only.pcap) / [`pcap/coils_only.pcap`](pcap/coils_only.pcap): a single run of each type.
- [`pcap/scada_legit.pcap`](pcap/scada_legit.pcap): cyclic polling plus one legitimate setpoint write (negative control).
- [`pcap/test_write_port5020.pcap`](pcap/test_write_port5020.pcap): the same sweep on TCP/5020 (port rewritten with `tcprewrite`).

## The rules

Eight rules in [`oida_modbus_test-write_detection.rules`](oida_modbus_test-write_detection.rules),
SID `9999906-9999913`, written against the `modbus` protocol (`alert modbus ...`) on Suricata's
native parser (`modbus:function`, `modbus:access`), which decodes each PDU. No raw `content`
match: on a reassembled stream a byte pattern can land on a null field and read the wrong byte
as a function code.

| SID | Match | State set / checked | Priority | Action |
|---|---|---|---|---|
| `9999906` | `modbus:function 6` | set `mb_tw_wr_reg` (xbit, ip_pair, 30s) | n/a | noalert |
| `9999907` | `modbus:function 5` | set `mb_tw_wr_coil` (xbit, ip_pair, 30s) | n/a | noalert |
| `9999908` | `modbus:access read` | set `mb_tw_read_seen` (flowbit, session) | n/a | noalert |
| `9999909` | `modbus:function 17` | set `mb_tw_fc17_seen` (xbit, ip_pair, 30s) | n/a | noalert |
| `9999910` | `modbus:access write` | `mb_tw_read_seen` + threshold by_src 5/10s | 2 | alert |
| `9999911` | `modbus:access write` | `mb_tw_read_seen` + isset `mb_tw_fc17_seen` | 1 | alert |
| `9999912` | `modbus:function 6` | isset `mb_tw_wr_coil` (ip_pair, 30s) | 1 | alert |
| `9999913` | `modbus:function 5` | isset `mb_tw_wr_reg` (ip_pair, 30s) | 1 | alert |

The first four are silent (`flowbits:noalert`) and only set correlation state. The xbit setters
(`9999906`, `9999907`, `9999909`) run `xbits:unset` before `xbits:set`, because Suricata does not
refresh the expire of an already-set IP-pair bit; the unset then set re-arms the 30s window on a
repeat run. The last four alert:

- `9999910`: 5 or more writes after a read within 10s. The read flag is intra-session; the
  5-write burst is counted `by_src`, so it also catches a spread across flows and targets.
- `9999911`: FC17 then a write after read (OIDA identifies the device before probing).
- `9999912` / `9999913`: register write after coil write, and coil write after register write,
  on the same IP pair within 30s. A single pass over one type then the other raises only one of
  the pair; both raise when the sweep comes back to the first type, as `test-write.pcap` does
  (holding, coil, holding).

Observed PDU sequence from one `--test-write --confirm` run:

| TID | FC | Parameters | Role |
|---|---|---|---|
| 1 | FC03 | addr 0, count 1 | initial probe (`verify_responsive`) |
| 2 | FC17 | Report Server ID | device identification |
| 3 | FC03 / FC01 | addr 0, count 11 | batch read of the target range |
| 4, 6, … | FC06 / FC05 | addr n, read value | write the value back (safe mode) |
| 5, 7, … | FC03 / FC01 | addr n, count 1 | verify read right after the write |

The parser is off by default in Suricata, so enable it at replay time, and add a port for
non-standard devices:

```bash
mkdir -p out
suricata -r pcap/test-write.pcap -S oida_modbus_test-write_detection.rules \
         --set app-layer.protocols.modbus.enabled=yes -l out --runmode single -k none
# device on a non-502 port (e.g. 5020):
#   --set app-layer.protocols.modbus.detection-ports.dp=502,5020
```

State scope: the read and the write must share the same TCP connection for the `flowbits`
(`9999908`), while the `xbits` track the IP pair for 30s and so correlate state between separate
CLI runs. The standalone rule file loads under Suricata 7 and 8; only the global
`oida_detection.rules` needs Suricata 8+ (the merged ENIP rules use the 8.0 `enip.*` keywords).

## Results

| Capture | Alerts |
|---|---|
| `pcap/test-write.pcap` | 9999910, 9999911, 9999912, 9999913 (one each) |
| `pcap/regs_only.pcap` | 9999910, 9999911 |
| `pcap/coils_only.pcap` | 9999910, 9999911 |
| `pcap/scada_legit.pcap` | none |
| `pcap/test_write_port5020.pcap` | none by default, all four with `detection-ports.dp=502,5020` |

The raw Suricata `fast.log` for each case is in [`evidence/`](evidence/)
(`fast_test-write.log`, `fast_regs_only.log`, `fast_coils_only.log`,
`fast_scada_legit.log` and the two `fast_test_write_port5020_*.log`; the two negative
controls are empty by design). Full output and verbatim alert samples in
[`evidence/resultats_tests.txt`](evidence/resultats_tests.txt). `make test-modbus-test-write`
replays the five captures (six cases) with exact SID assertions. `modbus/scan-fc` is kept out of
the global rule set, so these captures raise only the test-write SIDs there.

## False positives

Modbus/TCP is not authenticated, so an OIDA write looks like a legitimate write. Many normal
actions reach these rules: a test client (Modbus Poll, mbpoll, mbtget, modpoll), commissioning,
a recipe download, a drive configuration. Commissioning is the closest case and can raise the
correlated rules, so correlate a hit with the source before acting on it. Rule `9999911` in
particular can fire on a legitimate engineering station that does FC17 then read then write
during maintenance, so whitelist known engineering stations after baselining the normal traffic.
A legitimate client that writes one coil (FC05) and one register (FC06) to the same IP pair within
30s raises `9999912`/`9999913` by design; this is a correlation signal, not a verdict. The
correlation keys are IP-based (`ip_pair`, `by_src`) and do not read the Modbus Unit ID, so writes
to different slaves behind one TCP-to-serial gateway share a key and can correlate.

Block writes (FC15/FC16/FC23) count toward `9999910` (they are `modbus:access write`) but do not
set the FC05/FC06 xbits, so they do not arm the `9999912`/`9999913` pair.

Other OT write and discovery tools look similar on the wire (Metasploit `modbusclient`, `smod`,
`mbtget`, `mbpoll` / `modpoll`, `nmap modbus-discover`, `plcscan`, `pymodbus`). What sets an OIDA
`--test-write` run apart: an unknown source (no HMI, SCADA or engineering station, to whitelist),
writing back exactly what it just read, an address-by-address sweep from 0, FC17 before writing,
and a fresh connection per command. Suricata does not compare the written value to the value
read; adding that check means logging Modbus transactions (`eve-log`, `types: [modbus]`) and
correlating read responses against the following FC05/FC06 writes in a post-processing script.
To pull the four alerting SIDs (`9999910`-`9999913`; `9999906`-`9999909` are silent) out of
`eve.json` for triage:

```bash
jq -c 'select(.event_type=="alert" and .alert.signature_id>=9999910 and .alert.signature_id<=9999913)
       | {t:.timestamp, sid:.alert.signature_id, src:.src_ip, dst:.dest_ip}' eve.json
```

No Wazuh rule here covers `9999910`-`9999913`; the rules in [`../scan-fc/siem/`](../scan-fc/siem/)
target the `scan-fc` SIDs only.

No `drop` anywhere: availability comes first in OT, so every rule is `alert`. Detection is on the
`modbus` protocol rather than a hardcoded port, so the rules follow the parser and its
`detection-ports`.

## Reproduce

```bash
# modbus-mock via the OIDA mock manager (image ghcr.io/f0rw4rd/oida-mock-modbus):
oida mocks up modbus-mock
# or, from an OIDA git checkout, the compose file lives in that repo, not this one:
#   docker compose -f ~/oida/docker/mocks/compose.yml up -d modbus-mock
sudo tcpdump -i <iface> -nn -w /tmp/test-write.pcap 'tcp port 502' &
TCPDUMP_PID=$!
oida modbus <mock-IP> --test-write --confirm            ; sleep 1   # holding
oida modbus <mock-IP> --test-write -R coil --confirm    ; sleep 1   # coil
oida modbus <mock-IP> --test-write --confirm            ; sleep 1   # holding again, also raises 9999912
sudo kill "$TCPDUMP_PID"
mkdir -p out
suricata -r /tmp/test-write.pcap -S oida_modbus_test-write_detection.rules \
         --set app-layer.protocols.modbus.enabled=yes -l out --runmode single -k none
cat out/fast.log
```

Writing to `/tmp` keeps the shipped `pcap/test-write.pcap` intact. Validating the rules needs
only a pcap and the rule file.

## MITRE ATT&CK

Two Navigator layers with their PNG renders in [`mitre/`](mitre/), each tagged to the ATT&CK
version it targets (ICS 20.2, Enterprise 20) so they import with colours intact (Open Existing
Layer). See [`mitre/README.md`](mitre/README.md).

ATT&CK for ICS, [`mitre/attack_navigator_oida_test-write.json`](mitre/attack_navigator_oida_test-write.json):

| ICS technique | Tactic | Link with OIDA | SID |
|---|---|---|---|
| T1692.001 Command Message | Impair Process Control | FC05/FC06 write-back to the PLC | 9999906, 9999907 (silent); 9999910-9999913 |
| T0836 Modify Parameter | Impair Process Control | Active write probing of setpoints and outputs | 9999906, 9999907 (silent); 9999910, 9999912, 9999913 |
| T0861 Point & Tag Identification | Collection | Mapping writable points across a range | 9999908 (silent); 9999910, 9999912, 9999913 |
| T0888 Remote System Information Discovery | Discovery | FC17 Report Server ID after the initial probe | 9999909 (silent); 9999911 |
| T0801 Monitor Process State | Collection | FC03/FC01 initial and verification reads | 9999908 (silent); arms 9999910, 9999911 |

T1692.001 Command Message replaces T0855, which is revoked in the current ICS matrix. The
Enterprise layer
([`mitre/attack_navigator_oida_test-write_enterprise.json`](mitre/attack_navigator_oida_test-write_enterprise.json))
maps T1046 Network Service Discovery and T1565.001 Stored Data Manipulation.
