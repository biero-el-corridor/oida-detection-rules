# Stopping a Beckhoff PLC with OIDA — `oida ads <IP> --set-state <STATE> --confirm`

Prepared by Logan Barré and Brayan Kamsu.

French: [`README_FR.md`](README_FR.md).

Set state changes the PLC state: a running PLC that is set to STOP stops production remotely, and the other way round, which can overload or be dangerous. What is odd about OIDA's behaviour is that it reads the state, but sets the wanted state whatever the initial state, which is unusual.

```mermaid
sequenceDiagram
    OIDA->>PLC: ReadDeviceInfo (9999921)
    OIDA->>PLC: ReadState (9999922)
    OIDA->>PLC: WriteControl STOP (9999923)
    PLC-->>OIDA: WriteControl OK (9999928, 9999929)
```

Reference: OIDA 1.0.6 (`oida-ics`), pyads client, ADS over TCP/48898.

## Rules

| SID | Behaviour | Priority |
|-----|-----------|----------|
| 9999921 | ReadDeviceInfo, no alert | — |
| 9999922 | ReadState, no alert | — |
| 9999923 | WriteControl STOP | 2 |
| 9999924 | WriteControl RESET | 2 |
| 9999925 | WriteControl CONFIG or RECONFIG | 2 |
| 9999926 | WriteControl to another non-RUN state | 2 |
| 9999927 | WriteControl RUN | 2 |
| 9999928 | stop confirmed, any client | 1 |
| 9999929 | 9999928 with ReadDeviceInfo and ReadState: OIDA sequence | 1 |

Priority 2 flags an attempt (order sent, maybe refused), priority 1 a stop accepted by the PLC.

Captures: `pcap/` attack, `legit/` benign, `variants/` other cases. Expected SIDs are in [`resultats_tests.txt`](resultats_tests.txt).

![oida ads --set-state STOP](img/oida_ads_set_state_stop.png)

![Suricata detection](img/suricata_ads_set_state_stop.png)

## Reproduce

```bash
make test-ads
cd ads/set-state && mkdir -p logs
suricata -r pcap/oida_ads_set_state_stop.pcap -S oida_ads_set_state_detection.rules -l logs --runmode single -k none
cat logs/fast.log
```

## Known limits

- False positive: someone who discovers a PLC, reads its state, then stops it, whatever the previous state, in the same connection. The connection may exist before, and the identification is then not done at the state change.
- 9999923 and 9999928 detect every STOP on purpose, even a legitimate one: it is one of the dangerous states, so it is better to know. Starting (RUN) is also a dangerous state if not planned: 9999927 reports it with priority 2. A confirmed RUN, which starts stopped PLCs, is dangerous too: 9999928 can be extended to RUN to also catch a start, despite the risk of false positives.
- A requested state identical to the state read could deserve a rule, but comparing the two needs a Lua script.
- The captures were not made on an industrial PLC, but on a simulator.
- An attacker who splits or merges ADS messages on purpose can evade the rules, because Suricata has no ADS module. OIDA 1.0.6 does not: it sends one message per packet, so the rules detect it.
- Not tested: speed. A rule could use it, because a human stopping the PLC cannot chain the connection and the requests that fast.
