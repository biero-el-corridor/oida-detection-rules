# DNP3 empreinte de `oida dnp3 -r`

```bash
oida dnp3 <IP> -r 1-100
```

Testé avec OIDA 1.0.6 contre une outstation `dnp3demo` (adresse 50) sur 127.0.0.1:20000.
Captures : `oida_dnp3_-r.pcapng` pour le scan, `oida_dnp3_poll_legit.pcapng` pour du trafic normal.

Retour à la [page DNP3](../README.md).

## Ce que fait `-r`

En DNP3, chaque équipement a une adresse (de 0 à 65519). Quand on arrive sur un réseau qu'on ne connaît pas, on ne sait pas quelles adresses sont utilisées. L'option `-r` sert à ça : OIDA prend la plage donnée et teste les adresses une par une.

Pour chaque adresse, il ouvre une nouvelle connexion TCP et envoie un `DISABLE_UNSOLICITED` (code fonction 21, sur les classes 1, 2 et 3). S'il n'a pas de réponse au bout d'environ 0,5 s, il ferme et passe à la suivante. Une seule adresse répond, celle de l'outstation.

On s'attendait à voir des lectures (FC 1), comme l'indique la doc d'OIDA. En pratique, dans nos captures, il n'y a que des `DISABLE_UNSOLICITED`. C'est la bibliothèque opendnp3 qui l'envoie automatiquement à l'ouverture de chaque session, et la connexion est fermée avant la lecture.

## Séquence observée

```mermaid
sequenceDiagram
    participant O as OIDA (adr. 1)
    participant T as Cible :20000
    O->>T: FC 21 vers adr. 1
    Note over O,T: pas de réponse, fermeture
    O->>T: FC 21 vers adr. 2
    Note over O,T: ... jusqu'à 49
    O->>T: FC 21 vers adr. 50
    T-->>O: réponse (FC 129)
    O->>T: FC 21 vers adr. 51 ... 100
```

Dans Wireshark, avec le filtre `dnp3 && tcp.dstport == 20000` et les colonnes Destination et Function Code, on voit l'adresse augmenter de 1 à chaque paquet :

![Wireshark](wireshark_dnp3.png)

## Règles

| SID | Ce qu'elle détecte | Priorité |
| --- | --- | --- |
| `9999980` | une requête `DISABLE_UNSOLICITED` | 3 |
| `9999981` | au moins 10 `DISABLE_UNSOLICITED` en 20 s depuis la même IP | 1 |

```
alert dnp3 any any -> any any (msg:"DNP3 Disable Unsolicited request (FC 21)"; flow:to_server,established; dnp3_func:21; classtype:attempted-recon; priority:3; sid:9999980; rev:1;)

alert dnp3 any any -> any any (msg:"DNP3 RECON outstation address sweep (>=10 Disable Unsolicited in 20s, OIDA dnp3 -r)"; flow:to_server,established; dnp3_func:21; threshold:type both, track by_src, count 10, seconds 20; classtype:attempted-recon; priority:1; sid:9999981; rev:1;)
```

On utilise le mot-clé `dnp3_func` de Suricata plutôt que des offsets d'octets : c'est le parseur qui décode la trame.

La 9999980 seule ne veut rien dire. Un vrai maître SCADA envoie aussi un `DISABLE_UNSOLICITED` à chaque connexion. Elle est là pour donner du contexte, d'où la priorité 3.

### Corrélation

Ce qui trahit le scan, c'est la répétition. Un maître normal reste connecté longtemps à une ou deux outstations. OIDA, lui, ouvre une connexion par adresse, deux fois par seconde.

Comme chaque essai est une connexion TCP différente, un flowbit ne suffit pas (il ne vit que dans une connexion). On compte donc par IP source avec `threshold` : à partir de 10 requêtes en 20 s, la 9999981 sonne. Avec `type both`, elle ne sonne qu'une fois par fenêtre, ce qui évite d'avoir 90 alertes pour un seul scan.

## Sortie d'OIDA

```text
DNP3  127.0.0.1:20000 [*] Scanning addresses 1-100 on 127.0.0.1:20000...
DNP3  127.0.0.1:20000 [*]   Address 50: ...
DNP3  127.0.0.1:20000 [*] Scan complete: 1 outstation(s) found
```

## Validation

```bash
suricata -r oida_dnp3_-r.pcapng -S oida_dnp3_-r_detection.rules -l out_scan -k none --set app-layer.protocols.dnp3.enabled=yes
cat out_scan/fast.log

suricata -r oida_dnp3_poll_legit.pcapng -S oida_dnp3_-r_detection.rules -l out_legit -k none --set app-layer.protocols.dnp3.enabled=yes
cat out_legit/fast.log
```

| Capture | 9999980 | 9999981 |
| --- | --- | --- |
| scan `-r 1-100` | `100` | `2` |
| poll normal (`-o 50`) | `1` | 0 |

Deux remarques sur la commande :
- le parseur DNP3 est désactivé par défaut dans le `suricata.yaml` d'Ubuntu, d'où le `--set` ;
- `-k none` est nécessaire parce que les paquets capturés sur `lo` ont de mauvais checksums ; sans ça, Suricata les ignore.

## Limites et faux positifs

- **Scan lent** : un attaquant qui teste moins de 10 adresses en 20 s passe en dessous du seuil.
- **Maître qui se reconnecte en boucle** : si une outstation tombe, le maître peut retenter souvent. En général il espace ses essais (quelques secondes, de plus en plus), donc il reste sous le seuil. Ce n'est pas garanti pour tous les logiciels.
- **Adresses distinctes** : la règle compte les requêtes, pas le nombre d'adresses différentes. Pour être plus précis, il faudrait un script Lua.
- **NAT** : plusieurs maîtres derrière la même IP s'additionnent.

## MITRE ATT&CK for ICS

T0846 — Remote System Discovery. Couche Navigator : `oida_dnp3_-r.navigator.json`.