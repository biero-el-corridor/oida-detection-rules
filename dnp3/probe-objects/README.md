# DNP3 - OIDA `--probe-objects` fingerprint

Suricata rules that detect the DNP3 object sweep performed by:

```bash
oida dnp3 <IP> --probe-objects
```

`--probe-objects` asks a DNP3 outstation, one group after the other, which data
objects it supports. It is pure reconnaissance: it reads, it never writes. It
uses the most common DNP3 function code (READ), so it cannot be detected by its
function code alone. The rules below detect it by **the way OIDA builds and
orders its requests**.

## Reference environment

| Item | Value |
| --- | --- |
| OIDA | 1.0.6 (`pip install 'oida-ics[dnp3]'`, DNP3 stack: yadnp3 / opendnp3) |
| Targets | OIDA mocks `dnp3-basic` (outstation 1024) and `dnp3-complex` (outstation 10), TCP 20000, no authentication |
| Suricata | 7.0.3 |
| Host | Ubuntu 24.04 (WSL2), Docker |
| Attacker / target IP | 172.18.0.1 -> 172.18.0.2 (`dnp3-basic`) or 172.18.0.3 (`dnp3-complex`) |

## Files

| File | Content |
| --- | --- |
| `oida_dnp3_probe_objects.rules` | Suricata rules (SID 9999970-9999982) |
| `oida_dnp3_probe_objects.pcap` | reference capture of the attack (277 packets, 1 TCP session, 0.135 s) |
| `oida_dnp3_probe_objects_run2.pcap` | same attack, second run |
| `oida_dnp3_probe_objects_skipattrs.pcap` | attack with `--skip-device-attrs` |
| `oida_dnp3_probe_objects_master5.pcap` | attack with `-m 5` (fails, see evasion tests) |
| `oida_dnp3_probe_objects_complex.pcap` | attack against `dnp3-complex` |
| `oida_dnp3_default.pcap` | negative test: `oida dnp3 <IP>` without option (2697 packets) |

## Reproduce

Start the target:

```bash
python3 services.py up dnp3-basic
```

Capture on the Docker bridge, targeting the container IP directly (targeting
127.0.0.1 goes through the Docker proxy and duplicates every packet):

```bash
sudo tcpdump -i <bridge_interface> -w oida_dnp3_probe_objects.pcap port 20000
```

```bash
oida dnp3 <container_IP> --probe-objects
```

Replay with the rules:

```bash
suricata -r oida_dnp3_probe_objects.pcap -S oida_dnp3_probe_objects.rules -l out -k none --runmode single --set app-layer.protocols.dnp3.enabled=yes
```

```bash
grep -o '\[1:[0-9]*' out/fast.log | sort | uniq -c
```

**Important:** the Suricata DNP3 parser is **disabled by default**
(`app-layer.protocols.dnp3.enabled = no`). Without
`--set app-layer.protocols.dnp3.enabled=yes`, no `dnp3` rule can match.
The parser only listens on TCP 20000 by default; for another port, add
`--set app-layer.protocols.dnp3.detection-ports.dp=<port>`.

Optional: to see DNP3 transactions in `eve.json`, uncomment `- dnp3` under
`eve-log` > `types` in `suricata.yaml`. This is not needed for detection.

## DNP3 in a few words

| Term | Meaning |
| --- | --- |
| Master | the client that sends requests (here: OIDA) |
| Outstation | the field device that answers (here: the mock) |
| Function code | the "verb": `0x01` READ, `0x15` DISABLE_UNSOLICITED, ... |
| Group / variation | the "object": group 0 = device attributes, group 60 = event classes, group 12 = binary command, ... |
| IIN | status flags in every outstation response (for example `object_unknown`) |

## What OIDA does on the wire

The behaviour was first read in the OIDA source code
(`protocols/dnp3/scanner.py`, `mixins/polling.py`), then verified in the
captures with Wireshark and Suricata `eve.json`.

### Timeline of the reference capture

| Time (s) | Frames | Direction | Content | Layer |
| --- | --- | --- | --- | --- |
| 0.000 | 1-3 | - | TCP handshake, one single session for the whole run | - |
| 0.0005 | 4-8 | outstation -> OIDA | unsolicited responses (mock behaviour, not OIDA) | - |
| 0.0009 | 10 | OIDA -> outstation | DISABLE_UNSOLICITED (`0x15`) on classes 1, 2, 3 (g60v2, g60v3, g60v4) | opening sequence |
| 0.002 - 0.085 | 14-191 | OIDA -> outstation | 86 x READ Class 0123 (integrity poll: g60v2 + g60v3 + g60v4 + g60v1) | opening sequence |
| 0.0935 | 193 | OIDA -> outstation | READ g0v254 (all device attributes) | opening sequence |
| 0.1005 - 0.132 | 195-273 | OIDA -> outstation | 40 READ requests, one per group, in increasing order | `--probe-objects` sweep |
| 0.100 - 0.131 | 196-272 | outstation -> OIDA | 17 responses with IIN `object_unknown` | `--probe-objects` sweep |
| 0.135 | 275-277 | - | TCP FIN | - |

The master link address is 1 (OIDA default) and the outstation address is 1024.

### Layer 1: the opening sequence (common to every `oida dnp3` command)

Whatever option is used, OIDA opens the session the same way:

1. **DISABLE_UNSOLICITED** (`0x15`) on classes 1, 2 and 3. This comes from
   `disableUnsolOnStartup = True` in the OIDA master configuration. It is always
   the first request sent by OIDA.
2. **Integrity poll** (READ of classes 1, 2, 3 and 0). The number of polls is
   **not** stable: about 5, 86 and 1300 in three runs. The cause is visible in
   `eve.json`: the mock outstation keeps the IIN flag `event_buffer_overflow`
   set, and a DNP3 master is expected to run a new integrity poll when it sees
   this flag. The count therefore depends on the outstation, not on OIDA, and is
   not used by the rules.
3. **READ g0v254** (all device attributes: vendor, model, versions, serial).
   This step can be removed with `--skip-device-attrs`.

Then OIDA runs the requested action. A run without option stops here, which is
what `oida_dnp3_default.pcap` contains.

### Layer 2: the `--probe-objects` sweep

`--probe-objects` then reads groups 0 to 122. For each group, it picks the
**lowest variation known by its DNP3 library, preferring variation 0**, and
skips the groups the library does not know. The result is a **fixed list of 40
requests, always in increasing order, about one request per millisecond**
(40 requests in 39 ms):

- variation 0: groups 0, 1, 2, 3, 4, 10, 11, 12, 13, 20, 21, 22, 23, 30, 31, 32,
  33, 34, 40, 41, 42, 43, 50, 86, 102, 110, 111, 112, 113, 121, 122
- variation 1: groups 51, 52, 60, 70, 80, 85, 87, 88, 120

Groups that are not in this list (5 to 9, 14 to 19, ...) never appear on the
wire. The sweep stops after 10 consecutive failures
(`max_consecutive_failures = 10` in the source, observed in the `-m 5` test).

Three properties make this sweep easy to tell apart from a real SCADA master:

1. **READ g0v0 is not a standard request.** The selection rule "prefer
   variation 0" is applied blindly to group 0, although device attributes have
   no variation 0. Wireshark shows it as `Unknown group 0 Variation`. Suricata
   still decodes it (`{"group":0,"variation":0}`). A legitimate master asks for
   device attributes with a defined variation, such as g0v254 (frame 193).
2. **Some reads make no sense for an operator.** Groups 12 and 41 are command
   objects (binary and analog output commands): a command is sent, not read.
   Group 80 (internal indications) is normally written, not read. Groups 85-88,
   102, 112 and 120-122 are rare or security objects that Wireshark does not
   even decode.
3. **The outstation answers `object_unknown` many times in a row.** Against
   `dnp3-basic`, 17 of the 40 requests get the IIN flag `object_unknown`,
   within about 32 ms (16 against `dnp3-complex`). A master configured for its
   device does not ask for objects the device does not have.

Side observation: OIDA prints `responded` for every group, including the groups
answered with `object_unknown`. It counts an error response as a response, so
its output overstates what the outstation supports.

## Detection logic

The rules follow the two-layer design of this repository:

1. **Atomic rules**: one rule per invariant behaviour. Each rule raises an
   alert and sets an `xbits` flag with `track ip_pair` and `expire 30`.
2. **Correlation rules**: fire only when the required flags are set for the
   same attacker / outstation pair.

`expire 30`: the whole attack lasts 0.135 s. 30 seconds leave a large margin
for slow hosts or loaded networks, without joining unrelated sessions.

Priorities: 3 = weak indicator on its own, 2 = abnormal behaviour,
1 = full fingerprint.

| SID | Layer | Direction | Behaviour | Key match | Priority | Flag set |
| --- | --- | --- | --- | --- | --- | --- |
| `9999970` | 1 | to server | DISABLE_UNSOLICITED on classes 1-2-3 | `dnp3_func:21; dnp3_obj:60,2;` | 3 | `oida_dnp3_disable_unsol` |
| `9999971` | 1 | to server | integrity poll | `dnp3_func:1; dnp3_obj:60,2;` + `threshold limit 1/60s` | 3 | `oida_dnp3_integrity` |
| `9999972` | 1 | to server | READ all device attributes | `dnp3_func:1; dnp3_obj:0,254;` | 3 | `oida_dnp3_attrs` |
| `9999973` | 2 | to server | READ g0v0 (non-standard) | `dnp3_func:1; dnp3_obj:0,0;` | 2 | `oida_dnp3_g0v0` |
| `9999974` | 2 | to client | burst of `object_unknown` responses | `dnp3_ind:object_unknown;` + `threshold both 10/1s` | 2 | `oida_dnp3_obju_burst` |
| `9999975` | 2 | to server | READ binary output command object | `dnp3_func:1; dnp3_obj:12,0;` | 2 | `oida_dnp3_cmd_read` |
| `9999976` | 2 | to server | READ analog output command object | `dnp3_func:1; dnp3_obj:41,0;` | 2 | `oida_dnp3_cmd_read` |
| `9999980` | corr. | to server | sweep fingerprint, outstation side | disable_unsol + integrity + g0v0 + obju_burst | 1 | - |
| `9999981` | corr. | to server | sweep fingerprint, request side | disable_unsol + integrity + g0v0 + cmd_read | 1 | - |
| `9999982` | corr. | to server | possible OIDA DNP3 session (any command) | READ g0v254 + disable_unsol + integrity | 3 | - |

### Rule by rule

**9999970 - DISABLE_UNSOLICITED.** Matches the first request of every OIDA
session. `dnp3_obj:60,2` narrows it to the exact request OIDA sends (classes
1-2-3). On its own it is weak: any opendnp3-based master does the same at
startup.

**9999971 - integrity poll.** `dnp3_func:1` excludes the DISABLE_UNSOLICITED
request, which also carries g60v2 but with function code 21. `dnp3_obj:60,2`
excludes the single "Class 0" read of the sweep (g60v1 alone). The
`threshold:type limit` reduces 86 polls (or 1300 in the default capture) to one
alert per minute. Weak on its own: SCADA masters poll all the time.

**9999972 - READ g0v254.** Standard request for all device attributes, the
DNP3 equivalent of an S7 identification read. Legitimate during commissioning,
unusual in production.

**9999973 - READ g0v0.** The most OIDA-specific indicator: a request that the
standard does not define, produced by the variation selection of
`--probe-objects`. Very low false positive risk.

**9999974 - burst of `object_unknown`.** The only rule on outstation responses.
It detects the effect of the sweep rather than the exact list of groups, so it
should survive a change in that list. Threshold: 10 responses within 1 second
(17 and 16 observed in about 32 ms). One or two `object_unknown` answers can
come from a misconfigured master; ten in one second is a sweep.

**9999975 / 9999976 - READ of a command object.** Groups 12 (binary output
command, for example "open the breaker") and 41 (analog output command, for
example "change the set point") are sent to an outstation to act on the
process; reading them makes no sense for an operator. Both rules set the same
flag, so one of the two reads is enough for the correlation. They only depend
on what OIDA sends, not on what the outstation supports.

**9999980 - correlation, outstation side (rev 2).** Evaluated on every READ
sent to the outstation. Fires once when four flags are present for the same IP
pair: DISABLE_UNSOLICITED, integrity poll, g0v0 and `object_unknown`. Revision
1 also required `oida_dnp3_attrs`; it was removed after the evasion tests below
showed that `--skip-device-attrs` suppresses the g0v254 read.

**9999981 - correlation, request side.** Same logic, with the command object
read instead of the `object_unknown` burst. It does not depend on the
outstation: it still fires against a device that supports almost every swept
group and therefore rarely answers `object_unknown`. 9999980 and 9999981 are
two independent paths to the same conclusion; either one is enough.

**9999982 - possible OIDA DNP3 session.** Fires on the g0v254 read when the
DISABLE_UNSOLICITED and the integrity poll have already been seen. It flags any
`oida dnp3` command, not only `--probe-objects`. Priority 3 only: an
opendnp3-based SCADA master can produce the same sequence at startup, and
`--skip-device-attrs` removes it.

### Validation

All captures were replayed with the same rule file:

```bash
for f in oida_dnp3_probe_objects oida_dnp3_probe_objects_run2 oida_dnp3_probe_objects_skipattrs oida_dnp3_probe_objects_master5 oida_dnp3_probe_objects_complex oida_dnp3_default; do echo "=== $f ==="; rm -rf out/*; suricata -r $f.pcap -S oida_dnp3_probe_objects.rules -l out -k none --runmode single --set app-layer.protocols.dnp3.enabled=yes >/dev/null 2>&1; grep -o '\[1:[0-9]*' out/fast.log | sort | uniq -c; done
```

Alerts per SID:

| SID | probe_objects | run2 | skipattrs | master5 | complex | default |
| --- | --- | --- | --- | --- | --- | --- |
| 9999970 | 1 | 1 | 1 | 5 | 1 | 1 |
| 9999971 | 1 | 1 | 1 | 0 | 1 | 1 |
| 9999972 | 1 | 1 | 0 | 0 | 1 | 1 |
| 9999973 | 1 | 1 | 1 | 0 | 1 | 0 |
| 9999974 | 1 | 1 | 1 | 0 | 1 | 0 |
| 9999975 | 1 | 1 | 1 | 0 | 1 | 0 |
| 9999976 | 1 | 1 | 1 | 0 | 1 | 0 |
| 9999980 | 1 | 1 | 1 | 0 | 1 | 0 |
| 9999981 | 1 | 1 | 1 | 0 | 1 | 0 |
| 9999982 | 1 | 1 | 0 | 0 | 1 | 1 |

What each capture shows:

- **probe_objects / run2**: identical results on two runs. The indicators are
  stable.
- **skipattrs** (`--skip-device-attrs`): the g0v254 read disappears (9999972
  and 9999982 silent). With correlation rev 1, which required that read,
  9999980 did not fire although the sweep happened. Rev 2 and 9999981 detect it.
- **master5** (`-m 5`): not an evasion, the attack fails. The mock only accepts
  its configured master (address 1) and ignores DNP3 requests from master 5.
  OIDA reports `Integrity poll failed (no communications)` and
  `Outstation not responding (10 consecutive failures), aborting probe`, and
  learns nothing. Rule 9999970 fires 5 times because OIDA repeats its
  DISABLE_UNSOLICITED without getting an answer. The rules do not rely on the
  master address.
- **complex** (`dnp3-complex`, `-o 10`, 6140 packets): every rule fires; 16
  `object_unknown` answers, so the threshold of 10 holds. The rules are not tied
  to one device. Inside the Docker network the container listens on TCP 20000
  (20001 is only the port published on the host).
- **default** (`oida dnp3 <IP>`, no option): only the opening sequence fires.
  The sweep rules and both sweep correlations stay silent, so the correlation
  separates `--probe-objects` from a plain OIDA session.

Timing note: correlation 9999980 fires on frame 199 (t = 0.103 s), not on frame
197, the first READ after the first `object_unknown` response (frame 196). In
IDS mode, Suricata inspects the data of one direction once it has been
acknowledged by the other side, so the response in frame 196 is inspected with
the next outstation packet (frame 198). The attack is still detected 103 ms
after it starts, before the end of the sweep.

## Limitations

- **Flag of rule 9999974.** The `threshold` only controls the alert. The
  `xbits` flag is set on the first `object_unknown` response, so in correlation
  9999980 it means "at least one `object_unknown`", not "a burst".
  The correlation still requires the g0v0 flag, which is highly specific.
- **Outstation-dependent threshold.** A real device that supports almost all
  the swept groups would answer `object_unknown` fewer than 10 times; rule
  9999974 and correlation 9999980 would not fire. Correlation 9999981 covers
  this case.
- **Fixed group list.** 9999973, 9999975 and 9999976 rely on the variation
  selection of OIDA 1.0.6. A future version that changes it would need new
  captures; 9999974 is the rule most likely to survive such a change.
- **`--skip-device-attrs`** removes 9999972 and 9999982. The sweep
  correlations still fire.
- **Master address.** `-m` only works if the attacker knows the master address
  configured in the outstation; otherwise the attack fails. The rules do not
  rely on it.
- **Non-standard port.** The Suricata DNP3 parser must be told about any port
  other than 20000.
- **Mock targets only.** The rules were validated against two OIDA mocks, not
  against real devices or real SCADA traffic; false positive rates on a
  production network are not measured.
- **DNP3 over TLS** (`dnp3-tls`, `--tls`) is encrypted and out of reach of
  these rules.
