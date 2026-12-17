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

Modbus n'étant **pas authentifié**, une écriture OIDA et une écriture légitime se
ressemblent **sur le fil**. Plusieurs usages normaux déclenchent donc tout ou
partie de ces règles — c'est assumé : en OT, toute écriture mérite d'être tracée,
et ces règles sont des **signaux à corréler**, pas des verdicts.

### Outils/usages légitimes qui ressemblent à `--test-write`

| Usage légitime | Ce qu'il fait | Ressemblance |
|---|---|---|
| Client de test (Modbus Poll, QModMaster, mbpoll, pymodbus) | lit des registres puis en modifie pour tester | **forte** (même enchaînement lire→écrire) |
| Mise en service / tests d'E/S | teste chaque sortie et consigne une par une | **très forte** (balaye coils + registres → déclenche 9999992) |
| Envoi de recette / MES au démarrage | pousse d'un coup toutes les consignes | **forte sur le volume** (déclenche 9999995) ; souvent en FC16 |
| Outil de config (variateur, compteur, relais) | lit une plage, change quelques valeurs, réécrit | **forte** (lit puis réécrit, mêmes valeurs) |
| IHM / SCADA (clic opérateur) | lit en continu, écrit ponctuellement | **moyenne** (jamais en rafale) |
| Watchdog / passerelle / redondance | écrit à rythme régulier, même adresse/source | **faible** (pas de balayage) |
| Scanner OT actif (Tenable OT, Claroty, Nozomi) | inventorie, lit, demande l'identité | **faible** (ne devrait pas écrire) |

### Ce que verrait chaque règle

| Situation | Écriture reg/coil (9990/9991) | **Reg + coil même IP (9992, crit.)** | Read→write (9994) | Rafale (9995) |
|---|:--:|:--:|:--:|:--:|
| IHM, clic opérateur | oui | rarement | oui | non |
| Recette en FC06 | oui | possible | oui | oui |
| Mise en service / tests E/S | oui | **oui** | oui | oui |
| Config d'un variateur | oui | possible | oui | oui |
| **OIDA `--test-write`** | **oui** | **oui** | **oui** | **oui** |

### Ce qui distingue *vraiment* OIDA (à exploiter en corrélation)

1. **La source** : ni IHM, ni SCADA, ni poste d'ingénierie connu → critère #1, à
   **whitelister par IP source**.
2. **Il réécrit exactement ce qu'il vient de lire** (lit `1234`, réécrit `1234`).
   Suricata ne compare pas les valeurs, mais **Zeek / un script sur `eve.json`** le peut.
3. **Balayage ordonné depuis l'adresse 0**, une écriture par adresse (FC05/FC06),
   là où un outil normal pousse tout le bloc en une requête (FC15/FC16).
4. **Demande d'identité avant d'écrire** (FC17 en début de connexion → écritures) :
   typique d'un outil de reconnaissance ; une IHM connaît déjà son automate.
5. **Nouvelle connexion par commande**, enchaînées très vite (une IHM garde une
   session ouverte).
6. **Hors fenêtre de maintenance/mise en service** planifiée.

### Limites assumées
- Règles ciblées sur le port **502** (convention du dépôt) ; adapter `any 502` si
  l'automate écoute ailleurs.
- Le parseur Modbus doit être actif (cf. `--set` §3).
- `drop` **volontairement jamais utilisé** : en OT la **disponibilité** prime, ces
  règles sont en `alert` pur (aucune coupure de trafic).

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

## 7. Exécution réelle de l'attaque (preuve offensive)

Run authentique d'OIDA v1.0.6 contre un automate émulé sur `10.10.0.5:502` :

![Sortie OIDA --test-write](screenshot_oida_test-write.png)

```
oida modbus 10.10.0.5 --test-write
  [!] No encryption - Modbus/TCP has no transport encryption (cleartext)
  Server ID: OIDA Mock Devices-OIDA-MOCK-001-2.0.0 (Running)
  [Test Write Access] Mode: safe (write same value)
  Register type: holding_registers   Address range: 0-10 (11 addresses)
  [Results] Writable: 11, Read-only: 0, Errors: 0
  [!] Writable access - Found 11 writable holding_registers

oida modbus 10.10.0.5 --test-write -R coil
  Register type: coils                Address range: 0-10 (11 addresses)
  [!] Writable access - Found 11 writable coils
```

On retrouve la signature détectée : bannière `FC17 Report Server ID` à la connexion,
puis sondage d'écriture sur les 11 adresses (holding registers puis coils), en mode
`safe` (réécriture de la valeur courante). C'est exactement ce que capture
`test-write.pcap` et ce que lèvent les règles `§3`.

> Le PNG `screenshot_oida_test-write.png` doit être **recadré** pour masquer la
> barre de titre du terminal et l'invite (hostname / chemin `/mnt/c/Users/...`),
> qui peuvent trahir l'identité de l'opérateur.

## 8. Cartographie MITRE ATT&CK for ICS

Deux layers Navigator importables (sur <https://mitre-attack.github.io/attack-navigator/>,
*Open Existing Layer → Upload* ; rendus `.png` associés) :

- **ICS (cadre de référence)** : [`attack_navigator_oida_test-write.json`](attack_navigator_oida_test-write.json)
  → `attack_navigator_oida_test-write.png` (layer ATT&CK v16 ; à l'import le Navigator
  propose une montée de version — dans l'ATT&CK ICS courant, **T0855** est révoquée et
  remplacée par **T1692.001 Command Message**, les autres techniques sont inchangées)
- **Enterprise (complément « standard »)** : [`attack_navigator_oida_test-write_enterprise.json`](attack_navigator_oida_test-write_enterprise.json)
  → `attack_navigator_oida_test-write_enterprise.png` (layer ATT&CK v20, import direct :
  T1046 Network Service Discovery, T1565.001 Stored Data Manipulation, T1041 Exfiltration
  Over C2 Channel ; Enterprise modélise mal l'OT, mapping volontairement restreint)

| Technique ATT&CK ICS | Tactique | Comportement OIDA | SID |
|---|---|---|---|
| **T0855** Unauthorized Command Message | Impair Process Control | écritures FC05/FC06 non autorisées vers le PLC | 9990-9992, 9994-9995 |
| **T0836** Modify Parameter | Impair Process Control | sondage d'écriture sur consignes / sorties | 9990-9992, 9994-9995 |
| **T0861** Point & Tag Identification | Collection | cartographie des adresses modifiables | 9992-9995 |
| **T0801** Monitor Process State | Collection | lecture FC03/FC01 (état courant) | 9993→9994 |
| **T0869** Standard Application Layer Protocol | Command & Control | Modbus/TCP en clair, port 502 | 9990-9995 |
| **T0888** Remote System Information Discovery | Discovery | FC17 Report Server ID (bannière) | *observé* |

> SID abrégés en `999X` (= `99999X`). Le mapping privilégie **ATT&CK for ICS**,
> cadre pertinent pour une attaque protocolaire Modbus.
