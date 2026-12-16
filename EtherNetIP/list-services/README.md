# EtherNet/IP — fingerprint of `oida ethernetip --list-services`

Detection of OIDA's EtherNet/IP service discovery:

```bash
oida ethernetip <target> --list-services
```

Reference: OIDA 1.0.6 (`oida-ics`), pycomm3 client, EtherNet/IP over TCP/44818.
The captures in [`pcap/`](pcap/) are examples of the behaviour described here;
the rules target the flow, not the frame numbers.

---

## 1. The behaviour on one page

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
    Note over C,S: A - CIP reads, then close
    loop about 40 reads
        C->>S: SendUnitData - Get_Attribute_Single
    end
    C->>S: Forward Close / UnRegisterSession
```

### The invariants useful for detection

- Three ListIdentity per run: one in the pycomm3 session, two on raw
  connections.
- One ListServices, alone on its own raw connection, only if
  `--list-services` is passed.
- `_pycomm_` in the sender context of every request on the session
  connection, and zero on the raw connections.
- The run lasts from 0.1 to 3.5 s depending on the device.

The ListServices request itself is a 24-byte header where only the command
code (`04 00`) is non-zero. Any EtherNet/IP client sends the
same bytes, so the request alone does not identify OIDA.

---

## 2. Why raw connections and a pycomm3 session

In `src/oida/protocols/ethernetip/mixins/`:

- `discovery.py` calls `_send_enip_command(host, port, ENIP_CMD_LIST_IDENTITY)`
  and `_send_enip_command(host, port, ENIP_CMD_LIST_SERVICES)`
  (codes `0x0063` and `0x0004` in `constants.py`);
- `enip_commands.py`: `_build_enip_packet()` sets the session, status,
  sender context and options to zero; `_send_enip_command()` creates a
  new TCP socket, sends one command, reads the reply and closes.

The session connection comes from pycomm3 (`scanner.py` loads `CIPDriver` /
`LogixDriver`). pycomm3 writes `_pycomm_` in the sender context.

| Observed element | Comes from | Proof |
| --- | --- | --- |
| short raw connections, one command each, zero context | OIDA | `enip_commands.py` |
| session, `_pycomm_`, CIP reads | pycomm3 | `scanner.py`, sender context in the capture |

---

## 3. CIP reads in the session (OIDA mock)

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

## 4. The same command against three devices

The rules must describe the tool, not the OIDA mock. The same command was
run against three emulators of the OIDA lab (`python3 services.py up ethernetip`):

| Behaviour | OIDA mock (44818) | Conpot (44823) | OpENer (44819) |
| --- | --- | --- | --- |
| pycomm3 session, `_pycomm_`, ListIdentity | yes | yes (two sessions) | yes (two sessions) |
| 2 raw ListIdentity | yes | yes | yes |
| 1 raw ListServices | yes | yes | yes |
| CIP Forward Open | succeeds | fails, OIDA retries | succeeds after a first refusal |
| reads of `0x5D` / `0x5E` | yes | never sent | sent, the device answers with an error |
| enumeration of the Port object | 27 reads | no | 1 read |

The ENIP discovery part is stable. The CIP part depends on the device. The
main rules therefore rely on the ENIP part.

---

## 5. Rules

[`oida_enip_list_services.rules`](oida_enip_list_services.rules)

| SID | Priority | Detects | Flag set |
| --- | --- | --- | --- |
| `9999992` | 3 | ENIP ListIdentity request | `enip_listidentity` |
| `9999993` | 2 | ListIdentity burst: at least 3 in 2 s from one source | `enip_listidentity_burst` |
| `9999994` | 2 | RegisterSession with sender context `_pycomm_` | `enip_pycomm3` |
| `9999995` | 3 | ENIP ListServices request | — |
| `9999996` | 3 | at least 3 Get_Attribute_Single on the EtherNet/IP Security object (`0x5E`) in 2 s | — |
| `9999997` | 1 | correlation: ListServices after a pycomm3 session and a ListIdentity burst from the same IP pair | — |

`9999992` and `9999995` are generic: an HMI or an engineering tool also sends
these requests, so they do not carry OIDA's name. `9999997` is
OIDA's fingerprint. The flags use `xbits` with `track ip_pair`, because
OIDA spreads its run over several TCP connections.

---
## Reference captures

All captures were made on loopback (`tcpdump -i lo`) against the OIDA
lab (`python3 services.py up ethernetip`), with OIDA 1.0.6.

| Capture | OIDA command | Port |
| --- | --- | --- |
| `pcap/oida_enip_list_services_1.pcap` / `_2.pcap` | `oida ethernetip localhost --list-services` | 44818 (mock) |
| `pcap/oida_enip_list_services_conpot.pcap` | `oida ethernetip localhost -p 44823 --list-services` | 44823 (Conpot) |
| `pcap/oida_enip_list_services_opener.pcap` | `oida ethernetip localhost -p 44819 --list-services` | 44819 (OpENer) |
| `pcap/oida_enip_default.pcap` | `oida ethernetip localhost` (without `--list-services`, negative test) | 44818 (mock) |

<details>
<summary>Corresponding OIDA outputs (click to show)</summary>

<img src="img/oida_cmd_mock.png" width="600" alt="Mock command --list-services">
<img src="img/oida_cmd_conpot.png" width="600" alt="Conpot command">
<img src="img/oida_cmd_opener.png" width="600" alt="OpENer command">
<img src="img/oida_cmd_negatif.png" width="600" alt="Negative test command">

</details>

---
## 6. Validation

Suricata 8.0.8. The ENIP parser must be enabled and know the lab ports:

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

The correlation fires on all three devices. `9999996` only fires
on the OIDA mock, as expected from section 4.

`--runmode single` is required for replay: with two worker threads,
Suricata inspects the ListServices connection before the session and the burst, and
`9999997` was missed on two captures out of four.

### Negative test

`pcap/oida_enip_default.pcap`: `oida ethernetip localhost`, without `--list-services`.

| SID | Alerts |
| --- | --- |
| `9999992` | 3 |
| `9999993` | 1 |
| `9999994` | 1 |
| `9999995` | 0 |
| `9999996` | 1 |
| `9999997` | 0 |

Without `--list-services`, OIDA does not open the ListServices connection: `9999995` and
`9999997` stay silent. The rest of the run does not change: pycomm3
session (`9999994`), three ListIdentity (`9999992`) sent here in 0.8 s, so
within the 2 s window of `9999993`, and reads of the `0x5E` object (`9999996`).
So the correlation does depend on `--list-services`.

![fast.log of the negative test](img/suricata_test_negatif.png)


### Legitimate traffic (false positives)

EtherNet/IP captures that do not come from OIDA, placed in `legit/` (CISA
`icsnpp-enip` repository, `testing/traces/` folder). Same command as above, with
`legit/*` instead of `pcap/*.pcap`. Replayed with Suricata 8.0.8, like the tests
above: the rules load without errors and the attack captures of the
table give the same SIDs again.

| Capture | ENIP content (tshark) | Alerts |
| --- | --- | --- |
| `enip_cip_example.pcap` | 93 KB: 1 ListIdentity request (`10.1.1.167` to `10.1.1.164:44818`, frame 371) with its reply, 267 SendUnitData | `9999992` (1) |
| `malformed_request_paths.pcapng` | 904 bytes, no ENIP command decoded by tshark | none |
| `multiple_service_packet_cip.pcapng` | 344 bytes, 1 SendUnitData | none |
| `set_attribute_single_service_cip.pcapng` | 500 bytes, 1 SendUnitData | none |

`9999993`, `9999994`, `9999995`, `9999996` and `9999997` fire on none
of the four captures. Only `9999992` alerts, on the ListIdentity of a legitimate
client: this is the expected false positive for a rule that only looks at one
discovery message.

The fast.log files of each replay are in [`evidence/`](evidence/).

---

## 7. Limitations

- ListIdentity and ListServices are legitimate requests, so `9999992` and
  `9999995` fire on normal traffic. Only the correlation aims to
  identify OIDA.
- `_pycomm_` identifies the pycomm3 library, so any tool built on it
  sets off `9999994`.
- `9999996` depends on the device. OIDA only reads the security objects if the
  CIP connection opens, which never happens against Conpot.
- The correlation is sensitive to timing, because it relies on xbits set
  before the ListServices request is inspected.
- Measured false positive: `9999992` fires on a legitimate ListIdentity
  (`legit/enip_cip_example.pcap`, frame 371). The correlation rules
  (`9999993`, `9999994`, `9999997`) stay silent on the four legitimate
  captures.
- The legitimate test set is very small. Only one capture contains real
  traffic, with a single ListIdentity: the `9999993` burst (three requests in
  2 s) and the `_pycomm_` context of `9999994` are therefore not really put to
  the test. The other three captures contain at most one message. The
  false positive rate on real traffic is not measured.

---

## 8. MITRE ATT&CK for ICS

Navigator layer: [`attack-navigator/oida_enip_list_services_layer.json`](attack-navigator/oida_enip_list_services_layer.json)
(T0846 Remote System Discovery, T0888 Remote System Information Discovery).

