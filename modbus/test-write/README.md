# OIDA Modbus — `--test-write` : sondage d'accès en écriture

Détection du comportement réseau de la commande de **test d'accès en écriture**
d'[OIDA](https://getoida.dev) sur un automate Modbus/TCP :

```bash
oida modbus <IP> --test-write                 # holding registers (FC03 read + FC06 write)
oida modbus <IP> --test-write -R coil         # coils          (FC01 read + FC05 write)
```

> **Exclusivité protocole → commande.** `--scan-fc`/`--fc-all` (reconnaissance)
> est déjà couverte par d'autres PR ; ce dossier revendique une **commande
> distincte et non prise** : `--test-write` (sondage d'accès en **écriture**).

---

## 1. Ce que fait `--test-write` (analyse du code source OIDA)

Source : [`src/oida/protocols/modbus/scanner_mixins/write_ops.py`](https://github.com/f0rw4rd/oida/blob/main/src/oida/protocols/modbus/scanner_mixins/write_ops.py).
On dispose du code → l'analyse est autant statique que réseau. En mode `safe`
(défaut), `_scan_write_access()` fait, pour une **plage d'adresses contiguë** :

1. **Lecture en lot** des valeurs courantes — `read_registers_batched(...)`
   → `FC03 Read Holding Registers` (ou `FC01 Read Coils` avec `-R coil`).
2. Pour chaque adresse, **réécriture de la même valeur** via
   `_write_register_safe()` → `client.write_register(addr, value)` =
   `FC06 Write Single Register` (ou `client.write_coil` = `FC05 Write Single Coil`).
3. Option `restore_on_exit` : réécrit la valeur d'origine (ici identique).

> Extrait : `write_result = client.write_register(address, value, device_id=self.unit_id)`
> précédé de `current_values = read_registers_batched(...)`.

Signature réseau : **lire une plage, puis réécrire la même valeur à chaque
adresse** = *sondage d'accès en écriture* (l'attaquant cherche **où** il peut
écrire). En OT, toute écriture sur un automate depuis une source non autorisée
est un **événement critique**.

## 2. Comportement réseau observé

Capture : [`test-write.pcap`](test-write.pcap) — **318 paquets, 3 connexions,
75 requêtes** (attaquant `10.0.0.10`, automate émulé `10.0.0.5:502`).

| FC | Opération | Sens | Occurrences |
|----|-----------|------|-------------|
| 03 | Read Holding Registers | lecture (pré-écriture) | 27 |
| 01 | Read Coils | lecture (pré-écriture) | 12 |
| **06** | **Write Single Register** | **écriture PLC** | **22** |
| **05** | **Write Single Coil** | **écriture PLC** | **11** |
| 17 | Report Server ID | bannière de connexion | 3 |

Octets d'une écriture (FC06) : `00 04 | 00 00 | 00 06 | 01 | 06 | 00 00 | 00 01`
→ MBAP, Unit 01, **FC 06**, adresse `0000`, valeur `0001`.

## 3. Règles de détection

Fichier : [`oida_modbus_test-write_detection.rules`](oida_modbus_test-write_detection.rules)
— **6 règles**, SID `9999990-9999995`. Bloc choisi **au-dessus** des plages déjà
prises par les PR ouvertes du dépôt (scan-fc, KNX, IEC104 et DNP3 occupent
`9999950-9999982`), pour éviter toute collision de SID.

### Choix technique : parseur Modbus natif (et non `content` brut)

> ⚠️ **Correction issue d'une revue indépendante.** Une 1ʳᵉ version ancrait le
> function code par `content:"|00 00|"; … distance:3`. C'est **non fiable** :
> Suricata inspecte le **flux TCP réassemblé** (multi-PDU), et `|00 00|` matche
> n'importe quel champ nul (adresse, valeur), l'octet lu comme « FC » pouvant
> appartenir au PDU suivant → **détection par coïncidence** (une règle FC05
> pouvait se déclencher sur un flux ne contenant que des FC06).

La version finale utilise le **parseur Modbus natif de Suricata** (mot-clé
`modbus:`), qui décode **chaque PDU** proprement → détection **fiable, par
transaction**, indépendante du réassemblage et de l'Unit ID.

**Agnosticité (remarque du prof).** Le parseur Modbus est une fonctionnalité
**standard** de Suricata. On l'active **en ligne de commande** au rejeu :

```bash
suricata -r test-write.pcap -S oida_modbus_test-write_detection.rules \
         --set app-layer.protocols.modbus.enabled=yes \
         -l out --runmode single -k none
```

→ le résultat **ne dépend pas du `suricata.yaml` du correcteur** : on fournit
l'activation au runtime. (Un IDS OT qui surveille du Modbus active de toute façon
ce parseur.)

### Les 6 règles

| SID | Détecte | Mot-clé | Prio |
|-----|---------|---------|------|
| 9999990 | FC06 Write Single Register (écriture PLC) | `modbus:function 6` + xbits | 2 |
| 9999991 | FC05 Write Single Coil (écriture PLC) | `modbus:function 5` + xbits | 2 |
| **9999992** | **Écritures registres + coils, même paire IP < 30 s** | **corrélation xbits** | **1** |
| 9999993 | (setter silencieux) lecture Modbus → flowbit | `modbus:access read` + `noalert` | — |
| 9999994 | Écriture après lecture dans la même session (read-then-write) | `modbus:access write` + flowbits | 2 |
| 9999995 | Rafale d'écritures (≥15 / 5 s, 1 source) | `modbus:access write` + detection_filter | 2 |

## 4. Résultat du rejeu (preuve)

```
   22  9999990   FC06 Write Single Register
   11  9999991   FC05 Write Single Coil
    1  9999992   *** CRITICAL — écritures registres + coils ***
   33  9999994   write-after-read (pattern test-write)
   18  9999995   rafale d'écritures vers le PLC
        9999993   setter silencieux (noalert)
```

Les comptes correspondent **exactement** aux PDU réels (22 FC06, 11 FC05).
Journal complet : [`resultats_tests.txt`](resultats_tests.txt).

### Test de non-régression (soundness)

Pour prouver que la détection de FC n'est **pas** coïncidentielle, on rejoue deux
captures mono-type :

| Capture | Alertes | FC06 (9999990) | FC05 (9999991) | Corrélation (9999992) |
|---------|---------|:---:|:---:|:---:|
| écritures **coils seules** | 9999991, 9999994 | ❌ (correct) | ✅ | ❌ (correct) |
| écritures **registres seuls** | 9999990, 9999994 | ✅ | ❌ (correct) | ❌ (correct) |

→ la corrélation « CRITICAL registres + coils » n'alerte **que** si les deux
types sont **réellement** écrits. (Chargement vérifié avec `suricata -T`.)

## 5. Faux positifs & limites (honnêteté)

- 9999990/9999991 alertent sur **toute** écriture Modbus : voulu en OT (les
  écritures doivent être tracées), à **whitelister par IP source** pour les
  maîtres/HMI légitimes.
- 9999994 (write-after-read) : un HMI légitime lit puis écrit aussi ; c'est la
  **volumétrie** (9999995) et le balayage des **deux types d'objets** (9999992)
  qui distinguent OIDA.
- Règles ciblées sur le port **502** (convention du dépôt) ; adapter `any 502`
  si l'automate écoute ailleurs (OIDA sait viser `<IP>:5020`).
- Dépendance assumée : le parseur Modbus doit être actif (cf. `--set` §3).

## 6. Reproduire

```bash
pip install -r tools/requirements.txt                 # oida-ics[modbus] + scapy
python tools/mock_modbus_server.py &                  # automate -> 127.0.0.1:5020
sleep 3
python tools/record_proxy.py test-write.pcap &        # proxy -> 127.0.0.1:5021 (pcap en 502)
sleep 2
oida modbus 127.0.0.1:5021 --test-write          ; sleep 1
oida modbus 127.0.0.1:5021 --test-write -R coil  ; sleep 1
oida modbus 127.0.0.1:5021 --test-write          ; sleep 1   # 2e passe holding (volume)
kill -TERM %2                                          # arrête le proxy -> écrit le pcap
suricata -r test-write.pcap -S oida_modbus_test-write_detection.rules \
         --set app-layer.protocols.modbus.enabled=yes -l out --runmode single -k none
cat out/fast.log
```

> Le `sleep 1` entre les lancements est nécessaire : le proxy n'enregistre une
> connexion qu'à sa fermeture complète (sinon un enchaînement trop rapide peut en
> omettre). La **validation des règles** (ci-dessus, Suricata seul) ne nécessite
> ni OIDA ni venv — uniquement le pcap et les règles livrés.

> Capture reconstruite par proxy (octets Modbus authentiques, TCP/IP synthétisé)
> faute de `root` ; capture `tcpdump` 100 % réelle possible avec `sudo` (port 502).
