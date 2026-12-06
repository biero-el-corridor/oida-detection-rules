# IEC 60870-5-104 — OIDA

`oida iec104 <IP>[:port]` agit comme un **maître** (client) IEC 104 sur TCP,
port 2404 par défaut (19998 avec `--tls`). Il s'appuie sur la bibliothèque
`c104`, installée seulement avec l'extra : `pip install "oida-ics[iec104]"`.
Sans options, OIDA ouvre le canal (`STARTDT`) et teste la liaison (`TESTFR`).

Référence : OIDA 1.0.6. Les écritures et commandes demandent toutes `--confirm`.

| Famille | Options OIDA | Type ID IEC 104 | Dossier |
| --- | --- | --- | --- |
| Balayage des stations | `-S/--station-scan [START-END]` | 100 `C_IC_NA_1`, une CA après l'autre | — |
| Interrogation générale | `-I/--interrogate` (CA 0 si pas de `-c`) | 100 `C_IC_NA_1` | [`interrogate/`](interrogate/) |
| Interrogation par groupe | `-G/--interrogate-groups` | 100, QOI 21-36 | — |
| Compteurs | `-C/--counter-interrogation` | 101 `C_CI_NA_1` | — |
| Lecture ciblée | `-R/--read-ioa` | 102 `C_RD_NA_1` | — |
| Horloge (écrase l'heure !) | `-K/--clock-read` | 103 `C_CS_NA_1` | — |
| Commandes | `-W`, `--write-double`, `--write-step` | 45, 46, 47 | — |
| Consignes | `--write-normalized`, `--write-scaled`, `--write-float` | 48, 49, 50 | — |
| Paramètres | `--param-*` | 110-113 | — |
| Reset process | `--reset-process` | 105 `C_RP_NA_1` | — |
| Types propriétaires / fichiers | `-X`, `--probe-files` | 128-255, 120-127 | — |
| Écoute passive | `-L/--listen` | — | — |
| Fuzzing | `--fuzz`, `--test-commands` | variable | — |

Suricata **n'a pas de parseur IEC 104** : les règles visent les octets de
l'APDU (`68`, longueur, contrôle, puis Type ID à l'offset 6, cause à
l'offset 8, adresse commune aux offsets 10-11).
