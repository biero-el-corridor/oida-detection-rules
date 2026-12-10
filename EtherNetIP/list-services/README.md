# EtherNet/IP — OIDA `--list-services` fingerprint

Detection content for OIDA's EtherNet/IP service discovery:

```bash
oida ethernetip <target> --list-services
```

Reference: OIDA 1.0.6 (`oida-ics`), pycomm3 client, EtherNet/IP over TCP/44818.
The captures in [`pcap/`](pcap/) are instances of the behaviour described
here; the rules match the flow, not the frame numbers.

---

## 1. The behaviour in one page

`--list-services` never uses a single TCP connection. Against the OIDA mock,
one run opens four connections in about 3 seconds:

| Connection | Built by | Sender context | What OIDA sends |
| --- | --- | --- | --- |
| A — session | pycomm3 | `_pycomm_` | `RegisterSession`, `ListIdentity`, CIP `Unconnected Send`, `Forward Open`, about 40 CIP reads, `Forward Close`, `UnRegisterSession` |
| B | OIDA (raw) | zero | one `ListIdentity`, then close |
| C | OIDA (raw) | zero | one `ListIdentity`, then close |
| D | OIDA (raw) | zero | one `ListServices`, then close |

Connections B, C and D are opened while connection A is still running.

```mermaid
sequenceDiagram
    autonumber
    participant C as OIDA
    participant S as EtherNet/IP device
    Note over C,S: A - pycomm3 session (sender context _pycomm_)
    C->>S: RegisterSession
    C->>S: ListIdentity
    C->>S: SendRRData - Unconnected Send / Forward Open
    Note over C,S: B, C - raw connections (sender context 0)
    C->>S: ListIdentity (new socket, then close)
    C->>S: ListIdentity (new socket, then close)
    Note over C,S: D - raw connection (sender context 0)
    C->>S: ListServices (new socket, then close)
    Note over C,S: A - CIP reads, then teardown
    loop about 40 reads
        C->>S: SendUnitData - Get_Attribute_Single
    end
    C->>S: Forward Close / UnRegisterSession
```

### Invariants that matter for detection

- Three ListIdentity per run: one inside the pycomm3 session, two on raw
  connections.
- One ListServices, alone on its own raw connection, only when
  `--list-services` is given.
- `_pycomm_` in the sender context of every request on the session connection,
  and zero on the raw connections.
- The whole run takes 0.1 to 3.5 s depending on the device.

The ListServices request itself is a 24-byte header where only the command
(`04 00`) is non-zero. Any EtherNet/IP client sends the same bytes, so the
request alone does not identify OIDA.

---

## 2. Why there are raw connections and a pycomm3 session

In `src/oida/protocols/ethernetip/mixins/`:

- `discovery.py` calls `_send_enip_command(host, port, ENIP_CMD_LIST_IDENTITY)`
  and `_send_enip_command(host, port, ENIP_CMD_LIST_SERVICES)`
  (codes `0x0063` and `0x0004` in `constants.py`);
- `enip_commands.py`: `_build_enip_packet()` packs session, status, sender
  context and options as zero; `_send_enip_command()` creates a new TCP socket,
  sends one command, reads the reply and closes.

The session connection comes from pycomm3 (`scanner.py` loads `CIPDriver` /
`LogixDriver`). pycomm3 writes `_pycomm_` in the sender context.

| Observed element | Comes from | Evidence |
| --- | --- | --- |
| short raw connections, one command each, zero context | OIDA | `enip_commands.py` |
| session, `_pycomm_`, CIP reads | pycomm3 | `scanner.py`, sender context in the capture |

---

## 3. CIP reads on the session (OIDA mock)

On the OIDA mock, the session reads, among others:

| CIP service | Class | Object | Instances / attributes |
| --- | --- | --- | --- |
| `0x0E` Get_Attribute_Single | `0x5D` | CIP Security | attributes 1, 2, 3 |
| `0x0E` Get_Attribute_Single | `0x5E` | EtherNet/IP Security | attributes 1, 2, 4, 5 |
| `0x0E` Get_Attribute_Single | `0xF4` | Port | instances 1-9, attributes 2, 3, 7 |
| `0x0E` Get_Attribute_Single | `0xF5` | TCP/IP Interface | attribute 3 |

These reads come from the CIP Security check, enabled by default
(`--check-security`).

---

## 4. Same command against three devices

The rules must describe the tool, not the OIDA mock. The same command was run
against three emulators of the OIDA lab (`python3 services.py up ethernetip`):

| Behaviour | OIDA mock (44818) | Conpot (44823) | OpENer (44819) |
| --- | --- | --- | --- |
| pycomm3 session, `_pycomm_`, ListIdentity | yes | yes (two sessions) | yes (two sessions) |
| 2 raw ListIdentity | yes | yes | yes |
| 1 raw ListServices | yes | yes | yes |
| CIP Forward Open | succeeds | fails, OIDA retries | succeeds after a first refusal |
| reads of `0x5D` / `0x5E` | yes | never sent | sent, device answers with an error |
| Port object enumeration | 27 reads | no | 1 read |

The ENIP discovery part is stable. The CIP part depends on the device. The main
rules therefore rely on the ENIP part.

---

## 5. Rules

[`oida_enip_list_services.rules`](oida_enip_list_services.rules)

| SID | Priority | Detects | Flag set |
| --- | --- | --- | --- |
| `9999992` | 3 | ENIP ListIdentity request | `enip_listidentity` |
| `9999993` | 2 | ListIdentity burst: at least 3 in 5 s from one source | `enip_listidentity_burst` |
| `9999994` | 3 | RegisterSession with sender context `_pycomm_` | `enip_pycomm3` |
| `9999995` | 3 | ENIP ListServices request | — |
| `9999996` | 3 | at least 3 Get_Attribute_Single on the EtherNet/IP Security object (`0x5E`) in 2 s | — |
| `9999997` | 1 | correlation: ListServices after a pycomm3 session and a ListIdentity burst from the same IP pair | — |

`9999992` and `9999995` are generic: an HMI or an engineering tool also sends
these requests, so they are not named after OIDA. `9999997` is the OIDA
fingerprint. The flags use `xbits` with `track ip_pair`, because OIDA spreads
the run over several TCP connections.

---

## 6. Validation

Suricata 8.0.8. The ENIP parser must be enabled and told about the lab ports:

```bash
for f in pcap/*.pcap; do
  rm -rf out && mkdir out
  suricata -r "$f" -S oida_enip_list_services.rules -l out -k none --runmode single \
    --set app-layer.protocols.enip.enabled=yes \
    --set app-layer.protocols.enip.detection-ports.dp=44818,44819,44823
  echo "== $f"
  grep -o '\[1:[0-9]*' out/fast.log | sed 's/\[1://' | sort | uniq -c
done
```

Alerts per SID:

| SID | `_1` (mock) | `_2` (mock) | Conpot | OpENer |
| --- | --- | --- | --- | --- |
| `9999992` | 3 | 3 | 3 | 3 |
| `9999993` | 1 | 1 | 1 | 1 |
| `9999994` | 1 | 1 | 2 | 2 |
| `9999995` | 1 | 1 | 1 | 1 |
| `9999996` | 1 | 1 | 0 | 0 |
| `9999997` | 1 | 1 | 1 | 1 |

![Alerts per SID](img/suricata_alerts_per_sid.png)

The correlation fires on the three devices. `9999996` fires only on the OIDA
mock, as expected from section 4.

`--runmode single` is required for replay: with two worker threads, Suricata
inspected the ListServices connection before the session and the burst, and
`9999997` was missed on two captures out of four.

---

## 7. Limitations

- ListIdentity and ListServices are legitimate requests, so `9999992` and
  `9999995` fire on normal traffic. Only the correlation is meant to identify
  OIDA.
- `_pycomm_` identifies the pycomm3 library, so any tool built on it sets
  `9999994`.
- `9999996` depends on the device. OIDA reads the Security objects only when
  the CIP connection opens, which never happens against Conpot.
- The correlation is timing-sensitive, because it relies on the xbits being
  set before the ListServices request is inspected.
- Mock targets only. No legitimate EtherNet/IP traffic has been replayed yet,
  so false positive rates are not measured.

---

## 8. To do before the final version

- [ ] Negative test: capture `oida ethernetip <target>` without
      `--list-services`. Expected: no ListServices, so `9999995` and `9999997`
      stay silent while `9999992`-`9999994` fire.
- [ ] Replay legitimate EtherNet/IP traffic (Wireshark sample captures).
- [ ] Add the fast.log of each test to an `evidence/` folder.
- [x] ATT&CK for ICS layer in [`attack-navigator/`](attack-navigator/)
      (T0846 Remote System Discovery, T0888 Remote System Information Discovery).
