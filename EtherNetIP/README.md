# EtherNet/IP — OIDA capability map

OIDA's EtherNet/IP engine against TCP/44818. This page maps the
`oida ethernetip` command surface; the per-command detection notes live in the
fingerprint subfolders.

Reference version: OIDA 1.0.6. Default port: `44818` (a port in the target wins
over `-p/--port`).

OIDA speaks EtherNet/IP in two ways:

1. **Raw ENIP commands** built by OIDA itself
   (`src/oida/protocols/ethernetip/mixins/enip_commands.py`):
   `_build_enip_packet()` writes a 24-byte encapsulation header with session,
   status, sender context and options all set to zero, and
   `_send_enip_command()` opens a new TCP socket for every command.
   ListIdentity and ListServices are sent this way.
2. **A pycomm3 session** (`CIPDriver`, or `LogixDriver` for Rockwell Logix,
   loaded in `scanner.py`): `RegisterSession`, CIP requests carried in
   `SendRRData` / `SendUnitData`, `UnRegisterSession`. pycomm3 fills the sender
   context with `_pycomm_`.

A plain `oida ethernetip <target>` already opens the pycomm3 session (identity,
CIP Security check, port objects) and two raw ListIdentity connections. The
behaviour of `--list-services` is documented in
[`list-services/README.md`](list-services/README.md).

## Contents

| Path | Content |
| --- | --- |
| [`list-services/`](list-services/) | fingerprint for `oida ethernetip <target> --list-services` |
| [`list-services/README.md`](list-services/README.md) | connections, ENIP/CIP sequence, cross-device tests, rules, validation |
| [`list-services/oida_enip_list_services.rules`](list-services/oida_enip_list_services.rules) | Suricata rules, SIDs `9999992`-`9999997` |
| [`list-services/pcap/`](list-services/pcap/) | reference captures (OIDA mock, Conpot, OpENer) |

## Command surface

### Target and connection

| Option | Meaning | Default |
| --- | --- | --- |
| positional target | IP, CIDR, range, hostname or file (may carry a port) | — |
| `-p/--port` | TCP port (a port in the target wins) | `44818` |
| `--timeout` | connection timeout (s) | `2` |

### Discovery

| Option | Capability | Writes |
| --- | --- | --- |
| `-a/--enumerate-all` | identity, services, interfaces, objects, security | no |
| `--list-services` | ENIP ListServices (CIP service enumeration) | no |
| `--list-interfaces` | ENIP ListInterfaces | no |
| `-e/--enumerate-objects` | enumerate CIP objects (classes `0x01`-`0xFF`) | no |
| `-d/--deep-scan` | parse complex CIP objects (Parameter, File, Port, vendor) | no |
| `--full-scan` | upload tag database and UDTs (Rockwell Logix only) | no |
| `--show-udts` | display UDT/AOI definitions (Rockwell Logix only) | no |
| `--enumerate-slot-objects` | CIP objects per backplane slot (needs `--discover-routes`) | no |
| `--read-slot-io` | read I/O assemblies per slot (needs `--discover-routes`) | no |
| `--full-enum` | probe all classes instead of the Message Router list | no |
| `--dump-tags` | dump all tags with values (Rockwell Logix only) | no |

### CIP options

| Option | Meaning | Default |
| --- | --- | --- |
| `--maxclass` | highest CIP class to test (`0` = tag-based discovery) | `0` |
| `--exploreclass` | CIP class IDs to enumerate in detail | — |
| `--maxattributes` | max attributes per class | `100` |
| `--route-path` | CIP route path for backplane routing | — |
| `--slot` | target CPU slot | `0` |
| `--discover-routes` | chassis topology: ports, slots, routes | — |

### Security

| Option | Capability | Writes |
| --- | --- | --- |
| `--check-security` | CIP Security support check | enabled by default |
| `--no-check-security` | disable the CIP Security check | — |
| `--dump-security` | CIP Security settings, certificates, Password Authenticator (`0x61`) | no |
| `--write` | test write access to attributes | `--confirm` |

### File operations

| Option | Capability | Default |
| --- | --- | --- |
| `-D/--download-files` | download files from the File object (`0x37`) | — |
| `--file-output` | output directory | current directory |
| `--max-file-size` | maximum file size (bytes) | `65536` |

## Dangerous operations

These flags change device state or can disrupt it and are refused without
`--confirm`:

- `--write`
- `--fuzz` (`--fuzz-iterations`)
- `--cpu-stop`
- `--crash-ethernet`
- `--reset-ethernet`
- `--crash-cpu`

## Fingerprints

| Command | Subfolder | Detection |
| --- | --- | --- |
| `oida ethernetip <target> --list-services` | [`list-services/`](list-services/) | 6 rules: ListIdentity, ListIdentity burst, pycomm3 session, ListServices, EtherNet/IP Security read, correlation `9999997` |

SIDs `9999992`-`9999997`.

## References

- [`list-services/README.md`](list-services/README.md) — behaviour, raw vs
  pycomm3 connections, cross-device tests, rules.
- OIDA source: `src/oida/protocols/ethernetip/constants.py`,
  `mixins/discovery.py`, `mixins/enip_commands.py`, `scanner.py`.
- Suricata ENIP/CIP keywords:
  <https://docs.suricata.io/en/latest/rules/enip-keyword.html>.
