# EtherNet/IP — capacités d'OIDA

Moteur EtherNet/IP d'OIDA sur TCP/44818. Cette page liste les commandes
`oida ethernetip` ; l'analyse de chaque commande se trouve dans les
sous-dossiers.

Version de référence : OIDA 1.0.6. Port par défaut : `44818` (un port indiqué
dans la cible l'emporte sur `-p/--port`).

OIDA parle EtherNet/IP de deux façons :

1. **Commandes ENIP brutes**, construites par OIDA lui-même
   (`src/oida/protocols/ethernetip/mixins/enip_commands.py`) :
   `_build_enip_packet()` écrit un en-tête d'encapsulation de 24 octets où la
   session, le statut, le sender context et les options sont tous à zéro, et
   `_send_enip_command()` ouvre une nouvelle connexion TCP pour chaque commande.
   ListIdentity et ListServices sont envoyés ainsi.
2. **Une session pycomm3** (`CIPDriver`, ou `LogixDriver` pour les automates
   Rockwell Logix, chargée dans `scanner.py`) : `RegisterSession`, requêtes CIP
   portées par `SendRRData` / `SendUnitData`, `UnRegisterSession`. pycomm3
   remplit le sender context avec `_pycomm_`.

Un simple `oida ethernetip <cible>` ouvre déjà la session pycomm3 (identité,
vérification de sécurité CIP, objets Port) et deux connexions ListIdentity
brutes. Le comportement de `--list-services` est décrit dans
[`list-services/README.md`](list-services/README.md).

## Contenu

| Chemin | Contenu |
| --- | --- |
| [`list-services/`](list-services/) | empreinte de `oida ethernetip <cible> --list-services` |
| [`list-services/README.md`](list-services/README.md) | connexions, séquence ENIP/CIP, tests sur 3 équipements, règles, validation |
| [`list-services/oida_enip_list_services.rules`](list-services/oida_enip_list_services.rules) | règles Suricata, SID `9999992`-`9999997` |
| [`list-services/pcap/`](list-services/pcap/) | captures de référence (mock OIDA, Conpot, OpENer) |

## Les commandes

### Cible et connexion

| Option | Rôle | Défaut |
| --- | --- | --- |
| cible (positionnelle) | IP, CIDR, plage, nom d'hôte ou fichier (peut porter un port) | — |
| `-p/--port` | port TCP (un port dans la cible l'emporte) | `44818` |
| `--timeout` | délai de connexion (s) | `2` |

### Découverte

| Option | Capacité | Écrit |
| --- | --- | --- |
| `-a/--enumerate-all` | identité, services, interfaces, objets, sécurité | non |
| `--list-services` | ENIP ListServices (énumération des services CIP) | non |
| `--list-interfaces` | ENIP ListInterfaces | non |
| `-e/--enumerate-objects` | énumère les objets CIP (classes `0x01`-`0xFF`) | non |
| `-d/--deep-scan` | analyse les objets CIP complexes (Parameter, File, Port, vendeur) | non |
| `--full-scan` | charge la base de tags et les UDT (Rockwell Logix uniquement) | non |
| `--show-udts` | affiche les définitions UDT/AOI (Rockwell Logix uniquement) | non |
| `--enumerate-slot-objects` | objets CIP par slot de fond de panier (nécessite `--discover-routes`) | non |
| `--read-slot-io` | lit les assemblages d'E/S par slot (nécessite `--discover-routes`) | non |
| `--full-enum` | teste toutes les classes au lieu de la liste du Message Router | non |
| `--dump-tags` | lit tous les tags avec leurs valeurs (Rockwell Logix uniquement) | non |

### Options CIP

| Option | Rôle | Défaut |
| --- | --- | --- |
| `--maxclass` | classe CIP la plus haute à tester (`0` = découverte par tags) | `0` |
| `--exploreclass` | classes CIP à énumérer en détail | — |
| `--maxattributes` | nombre max d'attributs par classe | `100` |
| `--route-path` | chemin de routage CIP pour le fond de panier | — |
| `--slot` | slot CPU cible | `0` |
| `--discover-routes` | topologie du châssis : ports, slots, routes | — |

### Sécurité

| Option | Capacité | Écrit |
| --- | --- | --- |
| `--check-security` | vérifie le support CIP Security | activé par défaut |
| `--no-check-security` | désactive la vérification CIP Security | — |
| `--dump-security` | réglages CIP Security, certificats, Password Authenticator (`0x61`) | non |
| `--write` | teste l'accès en écriture aux attributs | `--confirm` |

### Opérations sur fichiers

| Option | Capacité | Défaut |
| --- | --- | --- |
| `-D/--download-files` | télécharge des fichiers de l'objet File (`0x37`) | — |
| `--file-output` | dossier de sortie | dossier courant |
| `--max-file-size` | taille max de fichier (octets) | `65536` |

## Opérations dangereuses

Ces options modifient l'état de l'automate ou peuvent le perturber, et sont
refusées sans `--confirm` :

- `--write`
- `--fuzz` (`--fuzz-iterations`)
- `--cpu-stop`
- `--crash-ethernet`
- `--reset-ethernet`
- `--crash-cpu`

## Empreintes

| Commande | Sous-dossier | Détection |
| --- | --- | --- |
| `oida ethernetip <cible> --list-services` | [`list-services/`](list-services/) | 6 règles : ListIdentity, rafale de ListIdentity, session pycomm3, ListServices, lecture de l'objet EtherNet/IP Security, corrélation `9999997` |

SID `9999992`-`9999997`.

## Références

- [`list-services/README.md`](list-services/README.md) — comportement,
  connexions brutes et session pycomm3, tests sur plusieurs équipements, règles.
- Code source d'OIDA : `src/oida/protocols/ethernetip/constants.py`,
  `mixins/discovery.py`, `mixins/enip_commands.py`, `scanner.py`.
- Mots-clés ENIP/CIP de Suricata :
  <https://docs.suricata.io/en/latest/rules/enip-keyword.html>.
