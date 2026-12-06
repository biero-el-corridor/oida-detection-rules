# IEC 104 — `oida iec104 -I` (interrogation générale)

Détection Suricata de l'**interrogation générale** IEC 60870-5-104 lancée par
OIDA, en particulier de son **empreinte d'auto-découverte** : sans `-c`, OIDA
interroge l'adresse commune (CA) **0**, une adresse que la norme réserve.

> ⚠️ **Usage autorisé uniquement.** Captures réalisées contre l'émulateur
> `iec104-lib60870` d'OIDA, en local (loopback). Ne lancez jamais ces commandes
> contre un poste réel sans autorisation écrite.

| | |
|---|---|
| **Outil** | OIDA `oida-ics` 1.0.6 + extra `[iec104]` (bibliothèque `c104` 2.2.1) |
| **Cible** | émulateur `iec104-lib60870` (`python3 services.py up iec104-lib60870`), port **2404**, station **CA = 1**, 120 points |
| **Catégorie** | Reconnaissance (lecture de tous les points d'une station) |
| **Détection** | Suricata 7.0.3 et 8.0.3, règles sur octets bruts (pas de parseur IEC 104 dans Suricata) |
| **SID** | `9999990`–`9999991` |
| **ATT&CK for ICS** | [T0846](https://attack.mitre.org/techniques/T0846/), [T0888](https://attack.mitre.org/techniques/T0888/), [T0861](https://attack.mitre.org/techniques/T0861/), [T0802](https://attack.mitre.org/techniques/T0802/), [T0801](https://attack.mitre.org/techniques/T0801/) (voir § 6) |

**Pourquoi cette attaque ?** Le dépôt couvre S7 et OPC UA, et IEC 104 y est
noté « planned ». L'interrogation générale est la première chose qu'un
attaquant fait face à un serveur IEC 104 : en une seule commande, sans aucune
authentification, il obtient la liste et la valeur de **tous** les points
(disjoncteurs, mesures, compteurs).

---

## 1. Les commandes

```bash
pip install "oida-ics[iec104]"            # sans l'extra : "c104 library not available"
oida iec104 127.0.0.1 -I                  # attaque : CA auto-découverte (CA 0)
oida iec104 127.0.0.1 -I -c 7             # variante : CA devinée par l'attaquant
oida iec104 127.0.0.1 -I -c 1             # référence légitime : la vraie CA du site
```

Sortie OIDA (extrait, voir [`logs/`](logs/)) :

```text
[+] Connected via TCP (station CA=1)
[*] Performing general interrogation...
[*] Discovered 120 points, 8 type IDs
[!] Anonymous access allowed - 120 data points accessible without authentication
[*] IEC 104 scan complete: 120 points, 9 types (0 custom), file transfer: no
```

---

## 2. Rappel : une trame IEC 104

IEC 104 transporte les messages IEC 101 sur TCP, port **2404**. Chaque message
(APDU) commence par `68`, suivi de sa longueur. Il existe trois formats :

| Format | Taille | Rôle | Exemple vu dans la capture |
|---|---|---|---|
| **U** | 6 octets | gestion de la liaison | `68 04 07 00 00 00` = **STARTDT act** (« ouvre le canal de données ») |
| **S** | 6 octets | accusé de réception | `68 04 01 00 10 00` |
| **I** | 6 + ASDU | données ou commandes | l'interrogation générale ci-dessous |

L'interrogation générale envoyée par `oida iec104 -I` :

```text
68 0e 00 00 00 00 64 01 06 00 00 00 00 00 00 14
```

| Offset | Octets | Signification |
|---|---|---|
| 0 | `68` | début de trame |
| 1 | `0e` | 14 octets suivent |
| 2-5 | `00 00 00 00` | numéros de séquence émission/réception (variables en général) |
| **6** | **`64`** | **Type ID 100 = `C_IC_NA_1`, interrogation générale** |
| 7 | `01` | un seul objet |
| **8** | **`06`** | **cause de transmission 6 = activation (une demande)** |
| 9 | `00` | adresse de l'émetteur |
| **10-11** | **`00 00`** | **adresse commune (CA) = 0**, petit-boutiste |
| 12-14 | `00 00 00` | adresse d'objet 0 |
| 15 | `14` | QOI 20 = interrogation de toute la station |

Valeurs possibles de la CA dans la norme : **0 = non utilisée**, 1 à 65534 =
une station, 65535 = toutes les stations (diffusion).

---

## 3. Comportement réseau

Capture : [`pcap/iec104_interrogate.pcap`](pcap/iec104_interrogate.pcap),
**une seule connexion TCP**, environ 6 secondes.

| Temps | Sens | Trame | Rôle |
|---|---|---|---|
| 0 s | OIDA → station | U `STARTDT act` | ouverture du canal |
| 0 s | station → OIDA | U `STARTDT con` | confirmation |
| 1,1 s | OIDA → station | I `C_IC_NA_1` act, **CA 0** | interrogation générale |
| 1,1 s | station → OIDA | 8 × I (`M_SP`, `M_DP`, `M_ST`, `M_BO`, `M_ME` ×3, `M_IT`) | les 120 valeurs de la station |
| 1,1 s | station → OIDA | I `C_IC_NA_1` ActTerm | « fin d'interrogation » |
| 1,1 s | OIDA → station | S | accusé de réception |
| 6,1 s | OIDA → station | S, puis `FIN` | fermeture, **sans** `STOPDT` |

Ce qu'il faut retenir :

- **Une seule requête suffit** à lire toute la station : c'est le principe de
  l'interrogation générale.
- **Tout est en clair**, sans aucune authentification : n'importe quel hôte qui
  joint le port 2404 obtient les 120 points.
- **La CA 0** : sans `-c`, OIDA ne connaît pas la station. Il interroge la CA 0
  et lit la vraie CA dans la réponse (« Connected via TCP (station CA=1) »). Un
  SCADA configuré connaît ses stations et ne l'utilise jamais. **C'est une
  empreinte de l'outil.**
- **Session courte** : OIDA se connecte, lit et repart en 6 s. Un vrai SCADA
  garde la connexion ouverte en permanence et reçoit ensuite les changements
  spontanés.
- Particularité de l'émulateur : il répond à **n'importe quelle** CA avec les
  données de la CA 1. Un vrai équipement répondrait à la CA 0 par une
  confirmation négative (cause 46, CA inconnue), ce qui produirait la même
  requête et donc la même alerte.

### Les deux captures de comparaison

| Capture | Commande | Seule différence avec l'attaque |
|---|---|---|
| [`iec104_benign.pcap`](pcap/iec104_benign.pcap) | `-I -c 1` | CA `01 00` : la vraie station, comme un SCADA |
| [`iec104_interrogate_unknown_ca.pcap`](pcap/iec104_interrogate_unknown_ca.pcap) | `-I -c 7` | CA `07 00` : une station qui n'existe pas sur le site |

Les trois sessions sont identiques octet pour octet, **sauf les offsets 10-11**.

---

## 4. Règles

Fichier : [`oida_iec104_interrogate.rules`](oida_iec104_interrogate.rules).

Suricata n'a **pas de parseur IEC 104** : il n'existe pas de mot-clé
`iec104.type`. Les règles visent donc les octets à des positions fixes
(`offset` / `depth`), paquet par paquet (`no_stream`), sur le port 2404. Base
commune aux deux règles : `68 0e` en tête, `64` à l'offset 6, `06` à
l'offset 8, c'est-à-dire « interrogation générale, activation ».

| SID | Prio | Ce qui déclenche | Pourquoi |
|---|---|---|---|
| `9999990` | 2 | interrogation générale vers la **CA 0** (`00 00` à l'offset 10) | adresse réservée : empreinte de `oida iec104 -I` sans `-c` ; un seul paquet suffit, aucune configuration |
| `9999991` | 3 | interrogation générale vers une CA **absente de la liste du site** (ni `01 00`, ni `00 00`), limitée à 1 alerte / 5 min / source | attrape `-I -c <CA devinée>` ; **à adapter** à chaque site |

Les deux règles se complètent : la **9999990** vise le comportement par défaut
d'OIDA et marche partout, et la **9999991** couvre l'attaquant qui passe `-c`,
à condition de connaître les stations du site.

---

## 5. Résultats

Rejoue de chaque capture avec `suricata -r <pcap> -k none -S oida_iec104_interrogate.rules`.
Testé sous Suricata 7.0.3 et 8.0.3, avec les mêmes résultats.

| Capture | 9999990 CA 0 | 9999991 CA inconnue | Total |
|---|---|---|---|
| `iec104_interrogate.pcap` (`-I`) | 1 | 0 | **1** |
| `iec104_benign.pcap` (`-I -c 1`) | 0 | 0 | **0** |
| `iec104_interrogate_unknown_ca.pcap` (`-I -c 7`) | 0 | 1 | **1** |

Sorties Suricata complètes dans [`evidence/`](evidence/).

---

## 6. Matrice MITRE ATT&CK for ICS

Couche ATT&CK Navigator prête à l'emploi :
[`attack-navigator/oida_iec104_interrogate_layer.json`](attack-navigator/oida_iec104_interrogate_layer.json).
Pour l'ouvrir : <https://mitre-attack.github.io/attack-navigator/>, puis
**Open Existing Layer** → **Upload from local**. Domaine *ICS*, ATT&CK v20. Survole une case pour lire le détail.

| Tactique | Technique | Ce que fait `oida iec104 -I` | Règle | Couverture |
|---|---|---|---|---|
| Discovery | [T0846 Remote System Discovery](https://attack.mitre.org/techniques/T0846/) | cherche la station : CA 0 (sans `-c`) ou CA devinée | 9999990, 9999991 | 🟩 validée |
| Discovery | [T0888 Remote System Information Discovery](https://attack.mitre.org/techniques/T0888/) | apprend la configuration : CA, 8 Type ID supportés, pas de chiffrement, accès anonyme | 9999990, 9999991 | 🟩 validée |
| Collection | [T0861 Point & Tag Identification](https://attack.mitre.org/techniques/T0861/) | obtient la liste des 120 points en une requête | 9999990, 9999991 | 🟩 validée |
| Collection | [T0802 Automated Collection](https://attack.mitre.org/techniques/T0802/) | connexion, collecte et tri automatiques des 120 points en ~6 s | 9999990, 9999991 | 🟩 validée |
| Collection | [T0801 Monitor Process State](https://attack.mitre.org/techniques/T0801/) | lit la valeur courante de chaque point | 9999990, 9999991 | 🟨 partielle : `-I -c 1` (bonne CA) passe inaperçu |

---

## 7. Limites et faux positifs

- **`-I -c <bonne CA>` n'est pas détectable par le contenu.** Si l'attaquant
  connaît la CA, sa requête est identique octet pour octet à celle d'un SCADA
  (c'est la capture `iec104_benign.pcap`). Il faut alors une règle sur la
  **source** : alerter quand une interrogation vient d'une IP qui n'est pas un
  maître SCADA connu (`alert tcp !$SCADA_MASTERS any -> any 2404 (...)`). Ce
  n'est pas démontrable ici, car l'attaquant et le « SCADA » sont tous les deux
  `127.0.0.1`.
- **Liste du site.** La 9999991 suppose qu'on connaît les CA légitimes. Ici, il
  n'y en a qu'une (`01 00`). Sur un vrai site, on ajoute un
  `content:!"|xx xx|"; offset:10; depth:2;` par station.
- **Port.** Les règles visent le port 2404. Un serveur sur un autre port, ou
  IEC 104 sur TLS (port 19998, IEC 62351-3), y échappe : le contenu est chiffré.
- **Plusieurs APDU dans un paquet.** Les offsets supposent que l'interrogation
  est le premier APDU du segment TCP. C'est le cas pour OIDA, qui l'envoie seule
  1,1 s après le `STARTDT`.
- **Diffusion.** Une interrogation vers la CA `ff ff` (toutes les stations)
  déclencherait la 9999991. OIDA ne l'utilise pas.

---

## 8. Reproduire

```bash
# 1. Émulateur (Docker requis ; pip n'installe que le CLI)
git clone https://github.com/f0rw4rd/oida && cd oida
python3 services.py up iec104-lib60870

# 2. OIDA avec le module IEC 104 (c104 se compile : build-essential, cmake)
pip install "oida-ics[iec104]"

# 3. Capture, en parallèle de l'attaque (OIDA ne capture pas lui-même)
sudo tcpdump -i lo -Z "$USER" -w iec104_interrogate.pcap 'tcp port 2404' &
sleep 2; oida iec104 127.0.0.1 -I --quiet; sleep 2
sudo pkill -INT tcpdump             # comme Ctrl+C : ferme le fichier proprement

# 4. Lecture des trames
tshark -r iec104_interrogate.pcap -d tcp.port==2404,iec60870_104 \
  -Y 'tcp.dstport==2404 and iec60870_104' -T fields -e tcp.payload -e _ws.col.Info

# 5. Détection (-k none : sommes de contrôle invalides sur loopback)
suricata -r iec104_interrogate.pcap -k none \
  -S oida_iec104_interrogate.rules -l out/
cat out/fast.log
```

---

## 9. Arborescence

```text
IEC104/interrogate/
├── README.md                              # ce document
├── oida_iec104_interrogate.rules          # SID 9999990-9999991
├── pcap/
│   ├── iec104_interrogate.pcap            # oida iec104 -I (CA 0)
│   ├── iec104_benign.pcap                 # oida iec104 -I -c 1 (référence légitime)
│   └── iec104_interrogate_unknown_ca.pcap # oida iec104 -I -c 7
├── attack-navigator/                      # couche ATT&CK Navigator (matrice ICS)
├── evidence/                              # fast.log Suricata de chaque capture
└── logs/                                  # sorties console d'OIDA
```
