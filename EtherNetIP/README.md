# EtherNet/IP - Carte des commandes OIDA

OIDA implémente l'évaluation EtherNet/IP / CIP au-dessus de `pycomm3` (et de commandes d'encapsulation brutes pour `ListIdentity`, `ListServices` et `ListInterfaces`). Le port standard d'encapsulation est `44818` en TCP et UDP ; les captures de référence utilisent TCP.

Version de référence du lab : OIDA `v1.0.6` (commit `42b72a011ebedb1aa21b02547077ef4c614fc49e`), rejeu sur le corpus fourni avec Suricata 8.0.8.

## Contenu

| Chemin | Contenu |
| --- | --- |
| [dump-security/](dump-security/) | Empreinte de `oida ethernetip <IP> --dump-security` |
| [README de la commande](dump-security/README.md) | Comportement observé, règles, rejeu, validation et limites |
| [Règles Suricata](dump-security/oida_enip_dump_security.rules) | 10 règles (`9999801`-`9999810`) : 4 alertes unitaires, transitions, garde-fous, corrélation et lecture de certificat |
| [Captures PCAP](dump-security/pcap/) | 3 captures d'inspection, 3 témoins et 2 références originales capturées côté client et serveur |
| [Résultats](dump-security/resultats.txt) | SID déclenchés sur les huit captures fournies |
| [MITRE ATT&CK ICS](dump-security/mitre/) | Correspondance `T0888` et couche Navigator |

## Commandes OIDA (`oida ethernetip --help`)

> Note : `ListIdentity` (`0x0063`) est exécuté **automatiquement** à chaque scan sans drapeau dédié (l'option `-i` mentionnée dans certains exemples de documentation n'existe pas dans la CLI d'OIDA). De même, `--check-security` est activé par défaut.

### Découverte et informations système

| Option | Fonction |
| --- | --- |
| *(défaut)* | Connexion CIP (`LogixDriver` puis repli `CIPDriver`), `ListIdentity` et contrôle léger `--check-security` (`0x5D` et `0x5E`) |
| `--list-services` | Envoyer `ListServices` (`0x0004`) pour lister les services d'encapsulation annoncés |
| `--list-interfaces` | Envoyer `ListInterfaces` (`0x0064`) pour lister les interfaces réseau |
| `-a`, `--enumerate-all` | Activer toute l'énumération (identité, services, interfaces, objets CIP, sécurité complète `--dump-security`) |

### Objets CIP et topologie châssis

| Option | Fonction |
| --- | --- |
| `-e`, `--enumerate-objects` | Énumérer les classes CIP (liste du Message Router ou sondage `0x01`-`0xFF`) |
| `--full-enum` | Sonder toutes les classes CIP `0x01` à `0xFF` au lieu d'utiliser la liste du Message Router |
| `--exploreclass`, `--maxclass`, `--maxattributes` | Cibler des classes CIP précises et borner le nombre de classes/attributs testés |
| `-d`, `--deep-scan` | Analyser les objets CIP complexes (Parameter, File, Port, classes constructeur) |
| `--discover-routes`, `--route-path`, `--slot` | Découvrir la topologie châssis ou router vers un slot fond de panier (`1/2,1/0`) |
| `--enumerate-slot-objects`, `--read-slot-io` | Lire les objets CIP et les assemblages d'E/S par slot (requiert `--discover-routes`) |

### Tags, fichiers et sécurité CIP

| Option | Fonction |
| --- | --- |
| `--full-scan`, `--show-udts`, `--dump-tags`, `--tag-output` | Explorer et exporter la base de tags et les UDT/AOI (Rockwell Logix uniquement) |
| `-D`, `--download-files`, `--file-output`, `--max-file-size` | Télécharger les fichiers exposés par le File Object (`0x37`) |
| `--check-security` *(défaut)* / `--no-check-security` | Activer ou désactiver le contrôle léger CIP Security (`0x5D` et `0x5E`) |
| `--dump-security` / `--no-dump-security` | Activer ou désactiver l'extraction complète CIP Security (`0x5D`, `0x5E`, `0x5F` + certificats, `0x61`) |

### Écriture, fuzzing et commandes destructives (`--confirm` requis)

| Option | Fonction |
| --- | --- |
| `--confirm` | Confirmer explicitement les opérations intrusives ou destructives |
| `--write` | Tester l'accès en écriture (`Set_Attribute_Single`) sur les attributs découverts |
| `--fuzz`, `--fuzz-iterations` | Fuzzer les attributs accessibles en écriture |
| `--cpu-stop`, `--crash-cpu`, `--crash-ethernet`, `--reset-ethernet` | Commandes d'arrêt CPU, de réinitialisation ou de déni de service sur l'automate / la carte Ethernet |

## Empreintes couvertes

| Commande | Dossier | Détection |
| --- | --- | --- |
| `oida ethernetip <IP> --dump-security` | [dump-security/](dump-security/) | Lectures `0x5D/1/1 -> 0x5E/1/1 -> 0x5F/1/1 -> 0x61/1/1` (avec garde-fous `0x60/1/1` et `0x5F/1/6`) + téléchargement de certificat `0x5F/>0/4` |

[Documentation EtherNet/IP d'OIDA](https://getoida.dev/protocols/ethernetip/)
