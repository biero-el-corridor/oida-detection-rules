# CIP Security inspection with OIDA - `oida ethernetip <IP> --dump-security`

Prepared by Guillaume F-R, Mathieu F and Romain L - OCC2.

## Observed behavior

### CIP session through pycomm3

`_dump_security_settings()` selects the objects to read. For each read, OIDA passes the `Get Attribute Single` service (`0x0E`), class, instance and attribute to `pycomm3`. The driver manages the EtherNet/IP session and CIP connection. Identity requests sent over separate TCP connections are outside the correlation.

In the [OpENer capture](pcap/oida_enip_dump_security_opener.pcap), TCP flow `1` contains the following exchanges.

| Frames | Exchange | Purpose |
| --- | --- | --- |
| 18, 20 | `RegisterSession` (`0x0065`) | Open the EtherNet/IP session |
| 32, 33 | `Large Forward Open` (`0x5B`) in `SendRRData` (`0x006F`) | Open the CIP connection |
| 46, 48, 50, 52 | `Get Attribute Single` in `SendUnitData` (`0x0070`) | Read attribute 1 of classes A, B, C and D |
| 47, 49, 51, 53 | CIP responses `0x05` | The target receives the requests and rejects the reads |

```mermaid
sequenceDiagram
    participant O as OIDA
    participant P as pycomm3
    participant T as EtherNet/IP target
    O->>P: Inspect security objects
    P->>T: RegisterSession
    T-->>P: Session registered
    P->>T: SendRRData with Large Forward Open
    T-->>P: CIP connection open
    loop One exchange per read A, B, C, D
        O->>P: CIP service and path
        P->>T: SendUnitData with Get Attribute Single
        T-->>P: CIP response
    end
    Note over P,T: Suricata observes the requests on the same TCP flow
```

[CIPDriver documentation](https://pycomm3.readthedocs.io/en/latest/api_reference/cip_driver.html)

### Observed reads

For each of the four CIP Security objects, OIDA starts the class read with a `Get Attribute Single` request (`0x0E` / `14`) for **instance `1`, attribute `1` (`State`)**.

1. **A** - Class `0x5D` (`93`) - *CIP Security*, instance `1`, attribute `1` (sent by `--check-security` and `--dump-security`).
2. **B** - Class `0x5E` (`94`) - *EtherNet/IP Security*, instance `1`, attribute `1` (sent by `--check-security` and `--dump-security`).
3. **C** - Class `0x5F` (`95`) - *Certificate Management*, instance `1`, attribute `1` (extended inspection with `--dump-security`).
4. **D** - Class `0x61` (`97`) - *Password Authenticator*, instance `1`, attribute `1` (extended inspection with `--dump-security`).

In the OpENer capture, the target returns `0x05 Path destination unknown` for each of the four reads. OIDA moves to the next object after each error. The rules identify attribute 1 requests using the fields decoded by Suricata. The OIDA version, target model and CIP response status describe the validation conditions. Any application that sends the same read sequence can trigger the correlation.

When class `0x5F` responds, OIDA reads attributes `1`, `2`, `3` and `6` (`Device Cert CN`). If the target reports at least one installed certificate (`0x5F/1/3 >= 1`), OIDA downloads certificates for instances `1..N` through `0x5F / <instance> / 4` before querying `0x61`.

## Suricata rules (`oida_enip_dump_security.rules`)

| SID | Class / instance / attribute | Role | Priority |
| --- | --- | --- | --- |
| `9999801` | `0x5D / 1 / 1` | **A** - Read CIP Security State (check and dump) and set `oida_enip_dump_a` | 3 |
| `9999802` | `0x5E / 1 / 1` | **B** - Read EtherNet/IP Security State (check and dump) | 3 |
| `9999803` | `0x5F / 1 / 1` | **C** - Read Certificate Management State if `oida_enip_dump_c_cn` is clear | 3 |
| `9999804` | `0x61 / 1 / 1` | **D** - Read Password Authenticator State | 3 |
| `9999805` | `0x5E / 1 / 1` | Ordered transition `A -> B` (`noalert`), sets `oida_enip_dump_ab` | 3 |
| `9999806` | `0x5F / 1 / 1` | Ordered transition `A -> B -> C` (`noalert`), sets `oida_enip_dump_abc` | 3 |
| `9999807` | `0x5F / 1 / 6` | `Device Cert CN` milestone after `A -> B -> C` (`noalert`), sets `oida_enip_dump_c_cn` | 3 |
| `9999808` | `0x60 / 1 / 1` | Unconditionally clears all inspection `flowbits` (`noalert`) during a linear sweep (`--full-enum`) | 3 |
| `9999809` | `0x61 / 1 / 1` | **Ordered correlation** `A -> B -> C -> D` on the same TCP flow, clears the inspection `flowbits` | 1 |
| `9999810` | `0x5F / >0 / 4` | **CIP Security certificate read request** after `A -> B -> C` and `0x5F/1/6` | 2 |

SIDs `9999805` through `9999808` modify the TCP flow's `flowbits`. `flowbits:noalert` allows the `set` and `unset` actions to run and suppresses the transition rule's alert. SIDs `9999801` through `9999804` report the individual reads, SID `9999809` reports the correlation and SID `9999810` reports the certificate read request. The B → A → C → D control produced four individual alerts and zero correlation alerts.

The two guards address different cases.

- **`9999808` (`0x60/1/1`)** resets the state during a linear `-e --full-enum` sweep. The sweep reads attribute `1` of classes `0x01` through `0xFF`, including `0x60/1/1` (*Authority*) between `0x5F` and `0x61`. This read is outside the dump sequence. The reset prevents correlation in the supplied linear sweep control.
- **`9999807` (`0x5F/1/6`)** records the CN read, which precedes the `0x5F/1/1..4` reads when OIDA downloads a certificate. In the certificate capture, this milestone prevents a duplicate `9999803` alert for instance `1`. It also reduces false positives during sequential attribute enumeration on a single instance.

## Supplied captures (`pcap/`)

| Capture | Description | Packets | TCP flows | `0x0E` requests (security) |
| --- | --- | --- | --- | --- |
| [oida_enip_dump_security_cpppo.pcap](pcap/oida_enip_dump_security_cpppo.pcap) | `oida ethernetip <IP> --dump-security` (`v1.0.6`) against the cpppo Docker mock | 139 | 3 | 46 (17) |
| [oida_enip_dump_security_opener.pcap](pcap/oida_enip_dump_security_opener.pcap) | `oida ethernetip <IP> --dump-security` (`v1.0.6`) against OpENer (CIP error `0x05`) | 63 | 4 | 7 (4) |
| [oida_enip_dump_security_cert.pcap](pcap/oida_enip_dump_security_cert.pcap) | `oida ethernetip <IP> --dump-security` (`v1.0.6`) against a CIP Security mock with a 758-byte X.509 DER certificate downloaded via `0x5F/1/4` | 89 | 4 | 23 (21) |
| [control_check_security_only.pcap](pcap/control_check_security_only.pcap) | Negative control: default `oida ethernetip <IP>` scan (`--check-security` only) against OpENer | 59 | 4 | 5 (2) |
| [control_reversed_order_bacd.pcap](pcap/control_reversed_order_bacd.pcap) | Negative control: B → A → C → D reads (`0x5E -> 0x5D -> 0x5F -> 0x61`) through `pycomm3` against OpENer | 23 | 1 | 4 (4) |
| [control_full_enum_no_check.pcap](pcap/control_full_enum_no_check.pcap) | Negative control: `oida ethernetip <IP> -e --full-enum --no-check-security` against OpENer (validates the `0x60/1/1` reset) | 1824 | 4 | 887 (8) |
| [oida_enip_dump_security_client.pcapng](pcap/oida_enip_dump_security_client.pcapng) | Original client-side dump capture (same run as the server capture) | 136 | 3 | 46 (17) |
| [oida_enip_dump_security_server.pcapng](pcap/oida_enip_dump_security_server.pcapng) | Original server-side dump capture | 145 | 5 (3 OIDA) | 46 (17) |

## Reproduce the replay

**Prerequisites.** Suricata **8.0.x** for the `enip.cip_instance` keyword, with the ENIP parser enabled (`app-layer.protocols.enip.enabled=yes`, disabled by default in `suricata.yaml`).

Run from `EtherNetIP/dump-security`.

```bash
# 1. Verify that all 10 rules load without errors
sudo suricata -T -c /etc/suricata/suricata.yaml \
  --set app-layer.protocols.enip.enabled=yes --init-errors-fatal \
  -S oida_enip_dump_security.rules

# 2. Replay all supplied captures
for p in pcap/*.pcap pcap/*.pcapng; do
  name=$(basename "$p")
  log_dir=$(mktemp -d "/tmp/oida-enip-${name%.*}-XXXXXX")
  sudo suricata -c /etc/suricata/suricata.yaml \
    --set app-layer.protocols.enip.enabled=yes --init-errors-fatal \
    -r "$p" -S oida_enip_dump_security.rules \
    -l "$log_dir" --runmode single -k none || break
  printf '%-45s => ' "$name"
  sudo grep -o '\[1:[0-9]*' "$log_dir/fast.log" | sed 's/\[1://' | tr '\n' ' '; echo
  rm -rf "$log_dir"
done
```

The rule loading test should report ten loaded rules and zero rejected rules.

### Execution and detection against the cpppo mock

The first image shows the `--dump-security` command and OIDA output against the cpppo mock. The Rockwell Logix model displayed is the identity advertised by the simulator.

![Execution of dump-security against the cpppo mock](img/oida_dump_security_execution.png)

The second image shows the offline replay of the capture from that run. Suricata reports the four individual reads and their correlation (`9999809`). The displayed command summarizes the Docker replay. The block above shows the ENIP parser configuration options.

![Suricata detection of the security dump](img/suricata_dump_security_detection.png)

## Validation (Suricata 8.0.8, `--runmode single -k none`)

The detailed results are in [results.txt](results.txt).

| Capture / scenario | `9999801` (A) | `9999802` (B) | `9999803` (C) | `9999804` (D) | `9999809` (Correlation P1) | `9999810` (Certificate P2) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `oida_enip_dump_security_cpppo.pcap` (`v1.0.6`) | 1 | 1 | 1 | 1 | **1** | 0 |
| `oida_enip_dump_security_opener.pcap` (`v1.0.6`, error `0x05`) | 1 | 1 | 1 | 1 | **1** | 0 |
| `oida_enip_dump_security_cert.pcap` (`v1.0.6`, X.509 certificate) | 1 | 1 | 1 | 1 | **1** | **1** |
| `control_check_security_only.pcap` (`--check-security` only) | 1 | 1 | 0 | 0 | **0** | 0 |
| `control_reversed_order_bacd.pcap` (`B -> A -> C -> D`) | 1 | 1 | 1 | 1 | **0** | 0 |
| `control_full_enum_no_check.pcap` (`-e --full-enum`) | 2 | 2 | 2 | 2 | **0** | 0 |
| `oida_enip_dump_security_client.pcapng` (client) | 1 | 1 | 1 | 1 | **1** | 0 |
| `oida_enip_dump_security_server.pcapng` (server) | 1 | 1 | 1 | 1 | **1** | 0 |

All eight supplied captures were replayed individually with Suricata 8.0.8. Each replay loaded ten rules with zero failures and zero skipped rules.

## Known limitations

- **Other reconnaissance operations.** Enumerating classes `0x5F` and `0x61` after the security check can reproduce the correlation. The Message Router fast enumeration path can also trigger it when the classes are read in the same order without `0x60/1/1`. With multiple `0x5F` instances, the CN marker can remain set and lead to a certificate read alert during enumeration.
- **Full enumeration.** `--enumerate-all` includes the security dump. The correlation can also trigger during enumeration, depending on the path, and produce multiple alerts for one run.
- **Devices that reject Forward Open.** Some emulators, such as Conpot, reject `Large Forward Open` (`0x5B`) before any `SendUnitData` (`0x0070`). In this case OIDA cannot send the CIP Security reads.
- **Flowbit scope.** Correlation uses `flowbits` on a single TCP flow. The markers have no independent timeout while the flow stays open. A reconnect between milestones prevents correlation across the two flows. An interrupted sequence leaves markers set until `0x60/1/1`, a complete correlation or the end of the flow.
- **Alert scope.** The rules inspect CIP requests from the client. Whether the target supports CIP Security or returned a certificate depends on the server responses.

[MITRE ATT&CK ICS T0888 mapping](mitre/README.md)
