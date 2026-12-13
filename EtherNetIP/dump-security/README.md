# Inspection CIP Security avec OIDA - `oida ethernetip <IP> --dump-security`

Réalisé par Guillaume FARHI-RIVASSEAU, Mathieu FOURNET et Romain LEFEBVRE - OCC2.

## Comportement observé

Lorsque `oida ethernetip <IP> --dump-security` est exécuté, OIDA ouvre une session CIP connectée via `pycomm3` (`RegisterSession` -> `Forward Open` -> `SendUnitData`, commande ENIP `0x0070` / `112`), puis appelle `_dump_security_settings()` (`src/oida/protocols/ethernetip/mixins/cip_security.py`).

Pour chacun des quatre objets CIP Security, OIDA envoie en début de lecture de classe une requête `Get Attribute Single` (`0x0E` / `14`) sur **l'instance `1`, attribut `1` (`State`)** :

1. **A** - Classe `0x5D` (`93`) - *CIP Security*, instance `1`, attribut `1` (émis par `--check-security` et `--dump-security`).
2. **B** - Classe `0x5E` (`94`) - *EtherNet/IP Security*, instance `1`, attribut `1` (émis par `--check-security` et `--dump-security`).
3. **C** - Classe `0x5F` (`95`) - *Certificate Management*, instance `1`, attribut `1` (inspection approfondie de `--dump-security`).
4. **D** - Classe `0x61` (`97`) - *Password Authenticator*, instance `1`, attribut `1` (inspection approfondie de `--dump-security`).

Si un objet n'est pas implémenté par la cible (erreur CIP `0x05 Path destination unknown`, comme dans la capture OpENer), OIDA interrompt la lecture de cet objet après l'attribut `1` et passe au suivant. L'ancrage sur l'attribut `1` permet de détecter les sondes même lorsque la lecture de la classe échoue. Ce comportement est vérifié dans les captures OIDA. Sur OIDA `>= 1.1.0`, le code de `_class_replies_trustworthy()` peut interrompre plus tôt la lecture des attributs de `0x5D` et `0x5E` face aux réponses courtes de `cpppo`.

Lorsque la classe `0x5F` répond, OIDA lit les attributs `1`, `2`, `3` et `6` (`Device Cert CN`), puis, si au moins un certificat installé est annoncé (`0x5F/1/3 >= 1`), télécharge chaque certificat d'instance `1..N` via `0x5F / <instance> / 4` avant d'interroger `0x61`.

## Règles Suricata (`oida_enip_dump_security.rules`)

| SID | Classe / instance / attribut | Rôle | Priorité |
| --- | --- | --- | --- |
| `9999801` | `0x5D / 1 / 1` | **A** - Lecture CIP Security (`State`, check et dump) ; pose `oida_enip_dump_a` | 3 |
| `9999802` | `0x5E / 1 / 1` | **B** - Lecture EtherNet/IP Security (`State`, check et dump) | 3 |
| `9999803` | `0x5F / 1 / 1` | **C** - Lecture Certificate Management (`State`), si `oida_enip_dump_c_cn` non actif | 3 |
| `9999804` | `0x61 / 1 / 1` | **D** - Lecture Password Authenticator (`State`) | 3 |
| `9999805` | `0x5E / 1 / 1` | Transition ordonnée `A -> B` (`noalert`), pose `oida_enip_dump_ab` | 3 |
| `9999806` | `0x5F / 1 / 1` | Transition ordonnée `A -> B -> C` (`noalert`), pose `oida_enip_dump_abc` | 3 |
| `9999807` | `0x5F / 1 / 6` | Jalon `Device Cert CN` après `A -> B -> C` (`noalert`), pose `oida_enip_dump_c_cn` | 3 |
| `9999808` | `0x60 / 1 / 1` | Réinitialisation inconditionnelle de tous les `flowbits` (`noalert`) sur balayage linéaire (`--full-enum`) | 3 |
| `9999809` | `0x61 / 1 / 1` | **Corrélation** ordonnée `A -> B -> C -> D` sur le même flux TCP (efface les `flowbits`) | 1 |
| `9999810` | `0x5F / >0 / 4` | **Requête de lecture de certificat** CIP Security après `A -> B -> C` et `0x5F/1/6` | 2 |

Pourquoi les deux garde-fous `9999807` et `9999808` :
- **`9999808` (`0x60/1/1`)** : un balayage linéaire `-e --full-enum` parcourt les classes `0x01` à `0xFF` en lisant l'attribut `1` et interroge donc `0x60/1/1` (*Authority*) entre `0x5F` et `0x61`, ce que `--dump-security` ne fait jamais. La réinitialisation sur `0x60/1/1` empêche la corrélation dans le témoin de balayage linéaire fourni.
- **`9999807` (`0x5F/1/6`)** : lors d'un vrai téléchargement de certificat, OIDA lit `0x5F/1/6` *avant* d'itérer sur `0x5F/1/1..4`. Ce jalon évite le double déclenchement de `9999803` sur l'instance `1` dans la capture avec certificat. Il réduit aussi les faux positifs lors d'une exploration séquentielle des attributs sur une seule instance.

## Captures fournies (`pcap/`)

| Capture | Description | Paquets | Flux TCP | Requêtes `0x0E` (sécurité) |
| --- | --- | --- | --- | --- |
| [oida_enip_dump_security_cpppo.pcap](pcap/oida_enip_dump_security_cpppo.pcap) | `oida ethernetip <IP> --dump-security` (`v1.0.6`) contre le mock Docker `cpppo` | 139 | 3 | 46 (17 sécurité) |
| [oida_enip_dump_security_opener.pcap](pcap/oida_enip_dump_security_opener.pcap) | `oida ethernetip <IP> --dump-security` (`v1.0.6`) contre `OpENer` (réponses erreur CIP `0x05`) | 63 | 4 | 7 (4 sécurité) |
| [oida_enip_dump_security_cert.pcap](pcap/oida_enip_dump_security_cert.pcap) | `oida ethernetip <IP> --dump-security` (`v1.0.6`) contre mock CIP Security avec certificat X.509 DER (758 octets téléchargé via `0x5F/1/4`) | 89 | 4 | 23 (21 sécurité) |
| [temoin_check_security_only.pcap](pcap/temoin_check_security_only.pcap) | Témoin négatif : scan par défaut `oida ethernetip <IP>` (`--check-security` seul) contre `OpENer` | 59 | 4 | 5 (2 sécurité) |
| [temoin_ordre_inverse_bacd.pcap](pcap/temoin_ordre_inverse_bacd.pcap) | Témoin négatif : lectures en ordre inversé `B -> A -> C -> D` (`0x5E -> 0x5D -> 0x5F -> 0x61`) via `pycomm3` contre `OpENer` | 23 | 1 | 4 (4 sécurité) |
| [temoin_full_enum_nocheck.pcap](pcap/temoin_full_enum_nocheck.pcap) | Témoin négatif : `oida ethernetip <IP> -e --full-enum --no-check-security` contre `OpENer` (valide le reset `0x60/1/1`) | 1824 | 4 | 887 (8 sécurité) |
| [oida_enip_dump_security_client.pcapng](pcap/oida_enip_dump_security_client.pcapng) | Capture originale du dump côté client (même exécution que la capture serveur) | 136 | 3 | 46 (17 sécurité) |
| [oida_enip_dump_security_serveur.pcapng](pcap/oida_enip_dump_security_serveur.pcapng) | Capture originale du dump côté serveur | 145 | 5 (3 OIDA) | 46 (17 sécurité) |

## Reproduire le rejeu

**Prérequis** : Suricata **8.0.x** requis pour le mot-clé `enip.cip_instance` avec le parseur ENIP activé (`app-layer.protocols.enip.enabled=yes`, désactivé par défaut dans `suricata.yaml`).

Depuis le répertoire `EtherNetIP/dump-security` :

```bash
# 1. Vérifier le chargement des 10 règles sans erreur
sudo suricata -T -c /etc/suricata/suricata.yaml \
  --set app-layer.protocols.enip.enabled=yes --init-errors-fatal \
  -S oida_enip_dump_security.rules

# 2. Rejouer toutes les captures fournies
for p in pcap/*.pcap pcap/*.pcapng; do
  name=$(basename "$p")
  log_dir=$(mktemp -d "/tmp/oida-enip-${name%.*}-XXXXXX")
  sudo suricata -c /etc/suricata/suricata.yaml \
    --set app-layer.protocols.enip.enabled=yes --init-errors-fatal \
    -r "$p" -S oida_enip_dump_security.rules \
    -l "$log_dir" --runmode single -k none || break
  printf '%-45s => ' "$name"
  sudo grep -o '\[1:[0-9]*' "$log_dir/fast.log" | sed 's/\[1://' | tr '\n' ' '; echo
  rm -rf "$log_dir"
done
```

Le test de chargement doit afficher dix règles chargées, aucune règle rejetée.

## Validation (Suricata 8.0.8, `--runmode single -k none`)

Les résultats détaillés sont consignés dans [resultats.txt](resultats.txt) :

| Capture / Scénario | `9999801` (A) | `9999802` (B) | `9999803` (C) | `9999804` (D) | `9999809` (Corr. P1) | `9999810` (Cert P2) |
| --- | :---: | :---: | :---: | :---: | :---: | :---: |
| `oida_enip_dump_security_cpppo.pcap` (`v1.0.6`) | 1 | 1 | 1 | 1 | **1** | 0 |
| `oida_enip_dump_security_opener.pcap` (`v1.0.6`, err `0x05`) | 1 | 1 | 1 | 1 | **1** | 0 |
| `oida_enip_dump_security_cert.pcap` (`v1.0.6`, cert X.509) | 1 | 1 | 1 | 1 | **1** | **1** |
| `temoin_check_security_only.pcap` (`--check-security` seul) | 1 | 1 | 0 | 0 | **0** | 0 |
| `temoin_ordre_inverse_bacd.pcap` (`B -> A -> C -> D`) | 1 | 1 | 1 | 1 | **0** | 0 |
| `temoin_full_enum_nocheck.pcap` (`-e --full-enum`) | 2 | 2 | 2 | 2 | **0** | 0 |
| `oida_enip_dump_security_client.pcapng` (client) | 1 | 1 | 1 | 1 | **1** | 0 |
| `oida_enip_dump_security_serveur.pcapng` (serveur) | 1 | 1 | 1 | 1 | **1** | 0 |

Les huit captures fournies ont été rejouées indépendamment avec Suricata 8.0.8 : dix règles chargées, zéro erreur et aucune règle ignorée pour chaque trace.

## Limites connues

- **Autres opérations de reconnaissance** : une exploration des classes `0x5F` et `0x61` après le check de sécurité peut reproduire la corrélation. Le chemin rapide d'énumération via le Message Router peut également la déclencher si les classes sont lues dans le même ordre sans passer par `0x60/1/1`. Avec plusieurs instances de `0x5F`, le jalon CN peut rester actif et entraîner une alerte de lecture de certificat lors d'une exploration.
- **Énumération complète** : `--enumerate-all` inclut le dump de sécurité. La corrélation peut également se déclencher pendant la phase d'énumération selon le chemin utilisé, avec plusieurs alertes pour une même exécution.
- **Équipements refusant `Forward Open`** : certains émulateurs (comme Conpot) rejettent `Large Forward Open` (`0x5B`) avant tout `SendUnitData` (`0x0070`) ; OIDA ne peut alors émettre aucune lecture CIP Security.
- **Portée des `flowbits`** : la corrélation repose sur un seul flux TCP (`flowbits`) sans expiration temporelle tant que la connexion TCP reste ouverte. Une reconnexion entre deux jalons empêche la corrélation ; inversement, une séquence interrompue laisse les marqueurs actifs jusqu'à `0x60/1/1`, à une corrélation complète ou à la fin du flux.
- **Portée des alertes** : les règles inspectent les requêtes CIP émises par le client ; déterminer si la cible supporte effectivement CIP Security ou a livré un certificat nécessite l'analyse des réponses serveur.

[Correspondance MITRE ATT&CK ICS T0888](mitre/README.md)
