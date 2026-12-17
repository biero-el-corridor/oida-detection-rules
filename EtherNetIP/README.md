# EtherNet/IP — OIDA capabilities

OIDA's EtherNet/IP engine on TCP/44818. This page lists the
`oida ethernetip` commands; the analysis of each command is in the
subfolders.

Reference version: OIDA 1.0.6. Default port: `44818` (a port given
in the target overrides `-p/--port`).

OIDA speaks EtherNet/IP in two ways:

1. **Raw ENIP commands**, built by OIDA itself
   (`src/oida/protocols/ethernetip/mixins/enip_commands.py`):
   `_build_enip_packet()` writes a 24-byte encapsulation header where the
   session, status, sender context and options are all zero, and
   `_send_enip_command()` opens a new TCP connection for each command.
   ListIdentity and ListServices are sent this way.
2. **A pycomm3 session** (`CIPDriver`, or `LogixDriver` for Rockwell Logix
   controllers, loaded in `scanner.py`): `RegisterSession`, CIP requests
   carried by `SendRRData` / `SendUnitData`, `UnRegisterSession`. pycomm3
   fills the sender context with `_pycomm_`.

A plain `oida ethernetip <target>` already opens the pycomm3 session (identity,
CIP security check, Port objects) and two raw ListIdentity
connections. The behaviour of `--list-services` is described in
[`list-services/README.md`](list-services/README.md).
The CIP Security inspection observed with `--dump-security` is described in
[`dump-security/README.md`](dump-security/README.md).

## Contents

| Path | Contents |
| --- | --- |
| [`list-services/`](list-services/) | fingerprint of `oida ethernetip <target> --list-services` |
| [`list-services/README.md`](list-services/README.md) | connections, ENIP/CIP sequence, tests on 3 devices, rules, validation |
| [`list-services/oida_enip_list_services.rules`](list-services/oida_enip_list_services.rules) | Suricata rules, SID `9999992`-`9999997` |
| [`list-services/pcap/`](list-services/pcap/) | reference captures (OIDA mock, Conpot, OpENer) |
| [`dump-security/`](dump-security/) | fingerprint of `oida ethernetip <target> --dump-security` |
| [`dump-security/README.md`](dump-security/README.md) | pycomm3 session, CIP sequence, rules and validation |
| [`dump-security/oida_enip_dump_security.rules`](dump-security/oida_enip_dump_security.rules) | Suricata rules, SID `9999801`-`9999810` |
| [`dump-security/pcap/`](dump-security/pcap/) | reference captures and controls, including client and server views |

## The commands

### Target and connection

| Option | Role | Default |
| --- | --- | --- |
| target (positional) | IP, CIDR, range, hostname or file (may carry a port) | — |
| `-p/--port` | TCP port (a port in the target takes precedence) | `44818` |
| `--timeout` | connection timeout (s) | `2` |

### Discovery

| Option | Capability | Writes |
| --- | --- | --- |
| `-a/--enumerate-all` | identity, services, interfaces, objects, security | no |
| `--list-services` | ENIP ListServices (enumeration of CIP services) | no |
| `--list-interfaces` | ENIP ListInterfaces | no |
| `-e/--enumerate-objects` | enumerates CIP objects (classes `0x01`-`0xFF`) | no |
| `-d/--deep-scan` | analyses complex CIP objects (Parameter, File, Port, vendor) | no |
| `--full-scan` | loads the tag database and UDTs (Rockwell Logix only) | no |
| `--show-udts` | shows UDT/AOI definitions (Rockwell Logix only) | no |
| `--enumerate-slot-objects` | CIP objects per backplane slot (requires `--discover-routes`) | no |
| `--read-slot-io` | reads I/O assemblies per slot (requires `--discover-routes`) | no |
| `--full-enum` | tests all classes instead of the Message Router list | no |
| `--dump-tags` | reads all tags with their values (Rockwell Logix only) | no |

### CIP options

| Option | Role | Default |
| --- | --- | --- |
| `--maxclass` | highest CIP class to test (`0` = discovery through tags) | `0` |
| `--exploreclass` | CIP classes to enumerate in detail | — |
| `--maxattributes` | max number of attributes per class | `100` |
| `--route-path` | CIP routing path for the backplane | — |
| `--slot` | target CPU slot | `0` |
| `--discover-routes` | chassis topology: ports, slots, routes | — |

### Security

| Option | Capability | Writes |
| --- | --- | --- |
| `--check-security` | checks CIP Security support | enabled by default |
| `--no-check-security` | disables the CIP Security check | — |
| `--dump-security` | CIP Security settings, certificates, Password Authenticator (`0x61`) | no |
| `--write` | tests write access to attributes | `--confirm` |

### File operations

| Option | Capability | Default |
| --- | --- | --- |
| `-D/--download-files` | downloads files from the File object (`0x37`) | — |
| `--file-output` | output folder | current folder |
| `--max-file-size` | max file size (bytes) | `65536` |

## Dangerous operations

These options change the state of the controller or can disrupt it, and are
refused without `--confirm`:

- `--write`
- `--fuzz` (`--fuzz-iterations`)
- `--cpu-stop`
- `--crash-ethernet`
- `--reset-ethernet`
- `--crash-cpu`

## Fingerprints

| Command | Subfolder | Detection |
| --- | --- | --- |
| `oida ethernetip <target> --list-services` | [`list-services/`](list-services/) | 6 rules: ListIdentity, ListIdentity burst, pycomm3 session, ListServices, read of the EtherNet/IP Security object, correlation `9999997` |
| `oida ethernetip <target> --dump-security` | [`dump-security/`](dump-security/) | 10 rules: four connected CIP State reads, ordered correlation on one TCP flow (`9999809`) and a certificate read request (`9999810`) |

List Services uses SID `9999992`-`9999997`.
Dump Security uses SID `9999801`-`9999810`.

## References

- [`list-services/README.md`](list-services/README.md) — behaviour,
  raw connections and pycomm3 session, tests on several devices, rules.
- [`dump-security/README.md`](dump-security/README.md) — connected CIP reads,
  pycomm3 exchanges, correlation, replay and limitations.
- OIDA source code: `src/oida/protocols/ethernetip/constants.py`,
  `mixins/discovery.py`, `mixins/enip_commands.py`, `scanner.py`.
- Suricata ENIP/CIP keywords:
  <https://docs.suricata.io/en/latest/rules/enip-keyword.html>.
