# EtherNet/IP — empreinte de `oida ethernetip --list-services`

Détection de la découverte de services EtherNet/IP d'OIDA :

```bash
oida ethernetip <cible> --list-services
```

Référence : OIDA 1.0.6 (`oida-ics`), client pycomm3, EtherNet/IP sur TCP/44818.
Les captures de [`pcap/`](pcap/) sont des exemples du comportement décrit ici ;
les règles visent le flux, pas les numéros de trame.

---

## 1. Le comportement en une page

`--list-services` n'utilise jamais une seule connexion TCP. Contre le mock OIDA,
une exécution ouvre quatre connexions en 3 secondes environ :

| Connexion | Construite par | Sender context | Ce qu'OIDA envoie |
| --- | --- | --- | --- |
| A — session | pycomm3 | `_pycomm_` | `RegisterSession`, `ListIdentity`, CIP `Unconnected Send`, `Forward Open`, environ 40 lectures CIP, `Forward Close`, `UnRegisterSession` |
| B | OIDA (brut) | zéro | un `ListIdentity`, puis fermeture |
| C | OIDA (brut) | zéro | un `ListIdentity`, puis fermeture |
| D | OIDA (brut) | zéro | un `ListServices`, puis fermeture |

Les connexions B, C et D sont ouvertes pendant que la connexion A tourne encore.

```mermaid
sequenceDiagram
    autonumber
    participant C as OIDA
    participant S as Équipement EtherNet/IP
    Note over C,S: A - session pycomm3 (sender context _pycomm_)
    C->>S: RegisterSession
    C->>S: ListIdentity
    C->>S: SendRRData - Unconnected Send / Forward Open
    Note over C,S: B, C - connexions brutes (sender context 0)
    C->>S: ListIdentity (nouvelle socket, puis fermeture)
    C->>S: ListIdentity (nouvelle socket, puis fermeture)
    Note over C,S: D - connexion brute (sender context 0)
    C->>S: ListServices (nouvelle socket, puis fermeture)
    Note over C,S: A - lectures CIP, puis fermeture
    loop environ 40 lectures
        C->>S: SendUnitData - Get_Attribute_Single
    end
    C->>S: Forward Close / UnRegisterSession
```

### Les invariants utiles pour la détection

- Trois ListIdentity par exécution : un dans la session pycomm3, deux sur des
  connexions brutes.
- Un ListServices, seul sur sa propre connexion brute, uniquement si
  `--list-services` est passé.
- `_pycomm_` dans le sender context de chaque requête de la connexion de
  session, et zéro sur les connexions brutes.
- L'exécution dure de 0,1 à 3,5 s selon l'équipement.

La requête ListServices elle-même est un en-tête de 24 octets où seul le code
de commande (`04 00`) est non nul. N'importe quel client EtherNet/IP envoie les
mêmes octets, donc la requête seule n'identifie pas OIDA.

---

## 2. Pourquoi des connexions brutes et une session pycomm3

Dans `src/oida/protocols/ethernetip/mixins/` :

- `discovery.py` appelle `_send_enip_command(host, port, ENIP_CMD_LIST_IDENTITY)`
  et `_send_enip_command(host, port, ENIP_CMD_LIST_SERVICES)`
  (codes `0x0063` et `0x0004` dans `constants.py`) ;
- `enip_commands.py` : `_build_enip_packet()` met la session, le statut, le
  sender context et les options à zéro ; `_send_enip_command()` crée une
  nouvelle socket TCP, envoie une commande, lit la réponse et ferme.

La connexion de session vient de pycomm3 (`scanner.py` charge `CIPDriver` /
`LogixDriver`). pycomm3 écrit `_pycomm_` dans le sender context.

| Élément observé | Vient de | Preuve |
| --- | --- | --- |
| connexions brutes courtes, une commande chacune, context à zéro | OIDA | `enip_commands.py` |
| session, `_pycomm_`, lectures CIP | pycomm3 | `scanner.py`, sender context dans la capture |

---

## 3. Lectures CIP de la session (mock OIDA)

Sur le mock OIDA, la session lit entre autres :

| Service CIP | Classe | Objet | Instances / attributs |
| --- | --- | --- | --- |
| `0x0E` Get_Attribute_Single | `0x5D` | CIP Security | attributs 1, 2, 3 |
| `0x0E` Get_Attribute_Single | `0x5E` | EtherNet/IP Security | attributs 1, 2, 4, 5 |
| `0x0E` Get_Attribute_Single | `0xF4` | Port | instances 1-9, attributs 2, 3, 7 |
| `0x0E` Get_Attribute_Single | `0xF5` | TCP/IP Interface | attribut 3 |

Ces lectures viennent de la vérification CIP Security, activée par défaut
(`--check-security`).

---

## 4. La même commande contre trois équipements

Les règles doivent décrire l'outil, pas le mock OIDA. La même commande a été
lancée contre trois émulateurs du lab OIDA (`python3 services.py up ethernetip`) :

| Comportement | Mock OIDA (44818) | Conpot (44823) | OpENer (44819) |
| --- | --- | --- | --- |
| session pycomm3, `_pycomm_`, ListIdentity | oui | oui (deux sessions) | oui (deux sessions) |
| 2 ListIdentity bruts | oui | oui | oui |
| 1 ListServices brut | oui | oui | oui |
| Forward Open CIP | réussit | échoue, OIDA réessaie | réussit après un premier refus |
| lectures de `0x5D` / `0x5E` | oui | jamais envoyées | envoyées, l'équipement répond par une erreur |
| énumération de l'objet Port | 27 lectures | non | 1 lecture |

La partie découverte ENIP est stable. La partie CIP dépend de l'équipement. Les
règles principales s'appuient donc sur la partie ENIP.

---

## 5. Règles

[`oida_enip_list_services.rules`](oida_enip_list_services.rules)

| SID | Priorité | Détecte | Flag posé |
| --- | --- | --- | --- |
| `9999992` | 3 | requête ENIP ListIdentity | `enip_listidentity` |
| `9999993` | 2 | rafale de ListIdentity : au moins 3 en 2 s depuis une source | `enip_listidentity_burst` |
| `9999994` | 2 | RegisterSession avec sender context `_pycomm_` | `enip_pycomm3` |
| `9999995` | 3 | requête ENIP ListServices | — |
| `9999996` | 3 | au moins 3 Get_Attribute_Single sur l'objet EtherNet/IP Security (`0x5E`) en 2 s | — |
| `9999997` | 1 | corrélation : ListServices après une session pycomm3 et une rafale de ListIdentity depuis la même paire d'IP | — |

`9999992` et `9999995` sont génériques : un IHM ou un outil d'ingénierie envoie
aussi ces requêtes, donc elles ne portent pas le nom d'OIDA. `9999997` est
l'empreinte d'OIDA. Les flags utilisent des `xbits` avec `track ip_pair`, parce
qu'OIDA répartit son exécution sur plusieurs connexions TCP.

---
## Captures de référence

Toutes les captures ont été faites en loopback (`tcpdump -i lo`) contre le lab
OIDA (`python3 services.py up ethernetip`), avec OIDA 1.0.6.

| Capture | Commande OIDA | Port |
| --- | --- | --- |
| `pcap/oida_enip_list_services_1.pcap` / `_2.pcap` | `oida ethernetip localhost --list-services` | 44818 (mock) |
| `pcap/oida_enip_list_services_conpot.pcap` | `oida ethernetip localhost -p 44823 --list-services` | 44823 (Conpot) |
| `pcap/oida_enip_list_services_opener.pcap` | `oida ethernetip localhost -p 44819 --list-services` | 44819 (OpENer) |
| `pcap/oida_enip_default.pcap` | `oida ethernetip localhost` (sans `--list-services`, test négatif) | 44818 (mock) |

<details>
<summary>Sorties OIDA correspondantes (cliquer pour afficher)</summary>

<img src="img/oida_cmd_mock.png" width="600" alt="Commande mock --list-services">
<img src="img/oida_cmd_conpot.png" width="600" alt="Commande Conpot">
<img src="img/oida_cmd_opener.png" width="600" alt="Commande OpENer">
<img src="img/oida_cmd_negatif.png" width="600" alt="Commande test négatif">

</details>

---
## 6. Validation

Suricata 8.0.8. Le parseur ENIP doit être activé et connaître les ports du lab :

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

Alertes par SID :

| SID | `_1` (mock) | `_2` (mock) | Conpot | OpENer |
| --- | --- | --- | --- | --- |
| `9999992` | 3 | 3 | 3 | 3 |
| `9999993` | 1 | 1 | 1 | 1 |
| `9999994` | 1 | 1 | 2 | 2 |
| `9999995` | 1 | 1 | 1 | 1 |
| `9999996` | 1 | 1 | 0 | 0 |
| `9999997` | 1 | 1 | 1 | 1 |

![Alertes par SID](img/suricata_alerts_per_sid.png)

La corrélation se déclenche sur les trois équipements. `9999996` ne se déclenche
que sur le mock OIDA, comme prévu d'après la section 4.

`--runmode single` est nécessaire pour le rejeu : avec deux threads de travail,
Suricata inspecte la connexion ListServices avant la session et la rafale, et
`9999997` a été manqué sur deux captures sur quatre.

### Test négatif

`pcap/oida_enip_default.pcap` : `oida ethernetip localhost`, sans `--list-services`.

| SID | Alertes |
| --- | --- |
| `9999992` | 3 |
| `9999993` | 1 |
| `9999994` | 1 |
| `9999995` | 0 |
| `9999996` | 1 |
| `9999997` | 0 |

Sans `--list-services`, OIDA n'ouvre pas la connexion ListServices : `9999995` et
`9999997` restent muettes. Le reste de l'exécution ne change pas : session
pycomm3 (`9999994`), trois ListIdentity (`9999992`) envoyés ici en 0,8 s, donc
dans la fenêtre de 2 s de `9999993`, et lectures de l'objet `0x5E` (`9999996`).
La corrélation dépend donc bien de `--list-services`.

![fast.log du test négatif](img/suricata_test_negatif.png)


### Trafic légitime (faux positifs)

Captures EtherNet/IP qui ne viennent pas d'OIDA, placées dans `legit/` (dépôt CISA
`icsnpp-enip`, dossier `testing/traces/`). Même commande que ci-dessus, avec
`legit/*` à la place de `pcap/*.pcap`. Rejoué avec Suricata 8.0.8, comme les tests
ci-dessus : les règles se chargent sans erreur et les captures d'attaque du
tableau redonnent les mêmes SID.

| Capture | Contenu ENIP (tshark) | Alertes |
| --- | --- | --- |
| `enip_cip_example.pcap` | 93 Ko : 1 ListIdentity en requête (`10.1.1.167` vers `10.1.1.164:44818`, trame 371) avec sa réponse, 267 SendUnitData | `9999992` (1) |
| `malformed_request_paths.pcapng` | 904 octets, aucune commande ENIP décodée par tshark | aucune |
| `multiple_service_packet_cip.pcapng` | 344 octets, 1 SendUnitData | aucune |
| `set_attribute_single_service_cip.pcapng` | 500 octets, 1 SendUnitData | aucune |

`9999993`, `9999994`, `9999995`, `9999996` et `9999997` ne se déclenchent sur aucune
des quatre captures. Seule `9999992` alerte, sur le ListIdentity d'un client
légitime : c'est le faux positif attendu pour une règle qui ne regarde qu'un
message de découverte.

Les fast.log de chaque rejeu sont dans [`evidence/`](evidence/).

---

## 7. Limites

- ListIdentity et ListServices sont des requêtes légitimes, donc `9999992` et
  `9999995` se déclenchent sur du trafic normal. Seule la corrélation vise à
  identifier OIDA.
- `_pycomm_` identifie la bibliothèque pycomm3, donc tout outil construit dessus
  pose `9999994`.
- `9999996` dépend de l'équipement. OIDA ne lit les objets de sécurité que si la
  connexion CIP s'ouvre, ce qui n'arrive jamais contre Conpot.
- La corrélation est sensible au timing, car elle repose sur des xbits posés
  avant que la requête ListServices soit inspectée.
- Faux positif mesuré : `9999992` se déclenche sur un ListIdentity légitime
  (`legit/enip_cip_example.pcap`, trame 371). Les règles de corrélation
  (`9999993`, `9999994`, `9999997`) restent silencieuses sur les quatre captures
  légitimes.
- Le jeu de test légitime est très petit. Une seule capture contient du trafic
  réel, avec un seul ListIdentity : la rafale de `9999993` (trois requêtes en
  2 s) et le contexte `_pycomm_` de `9999994` ne sont donc pas vraiment mis à
  l'épreuve. Les trois autres captures contiennent au plus un message. Le taux
  de faux positifs sur du trafic réel n'est pas mesuré.

---

## 8. MITRE ATT&CK for ICS

Couche Navigator : [`attack-navigator/oida_enip_list_services_layer.json`](attack-navigator/oida_enip_list_services_layer.json)
(T0846 Remote System Discovery, T0888 Remote System Information Discovery).

