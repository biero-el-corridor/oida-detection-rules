# Modbus TCP — empreinte de `oida modbus <IP> -i`

```bash
oida modbus <IP> -i
```

Référence : OIDA 1.0.6, Modbus TCP, port 502. Moteur de test : Suricata 8.0.8.
Capture de référence : `oida_modbus_-i.pcapng` (7 lancements de `-i`, un par
variante, contre un équipement non-OIDA, avec une IHM légitime en fond).

Sortie de la commande : `oida_modbus_i.png`.

## Ce que fait `-i`

`-i` identifie l'équipement : fabricant, référence, version du firmware, puis
URL, nom du produit, modèle et nom de l'application. C'est la première étape
d'une attaque (MITRE ATT&CK ICS **T0888** Remote System Information
Discovery) : elle permet de chercher les vulnérabilités connues du modèle et
de la version exacte.

Chaque lancement ouvre **une seule connexion TCP** et envoie, dans cet ordre :

| # | Requête | Octets (PDU) | Origine dans OIDA |
| --- | --- | --- | --- |
| 1 | 0x03 Read Holding Registers, adresse 0, 1 registre | `03 00 00 00 01` | `verify_responsive()` : sonde « est-ce du Modbus ? » (repli 0x01, puis 0x11 si pas de réponse) |
| 2 | 0x11 Report Server ID | `11` | `_get_server_info()` → `read_server_id()` |
| 3 | 0x2B/0x0E Read Device Identification, catégorie 01 | `2B 0E 01 00` | `_read_device_identification()` |
| 4 | 0x2B/0x0E catégorie 02 | `2B 0E 02 00` | idem |
| 5 | 0x2B/0x0E catégorie 03 | `2B 0E 03 00` | idem |

L'option `--mei-object` change les requêtes 3 à 5 (vérifié dans le code et
dans la capture) :

| Variante | Requêtes 0x2B/0x0E |
| --- | --- |
| défaut, `--mei-object all`, `--mei-object-id N` seul | 01, 02, 03 |
| `--mei-object basic` / `regular` / `extended` | 01 / 02 / 03 seulement |
| `--mei-object specific --mei-object-id N` | 04, objet N |

Si l'équipement annonce d'autres objets (`More Follows`), OIDA envoie des
requêtes supplémentaires de la même catégorie. Si la réponse est invalide, il
renvoie la demande en trame brute (identifiant de transaction `0xF000`) : ce
cas n'existe que face à un équipement qui répond mal, il n'est pas utilisé
comme signature.

Réponse d'un automate (exemple de la capture) :
`Schneider Electric / BMXP342020 / 3.40`, puis `https://www.se.com`,
`Modicon M340`, `BMX P34 2020`, `Station de pompage`.

## Empreinte retenue

| Trait | Niveau | Invariant ? | Utilisé |
| --- | --- | --- | --- |
| requête 0x11 | paquet | oui, toutes variantes | 9999951 |
| requête 0x2B, type MEI 0x0E, catégorie 01-04 | paquet | oui | 9999952-9999955 |
| 0x11 puis 0x2B/0x0E dans la même connexion | séquence | oui, toutes variantes | 9999956 |
| catégories 01, 02 puis 03 dans la même connexion | séquence | oui, mode par défaut | 9999957 |
| réponse 0x2B/0x0E contenant des objets | impact | dépend de la cible | 9999958 |
| sonde 0x03 adresse 0 | paquet | oui, mais identique à une lecture d'IHM | non |
| TID `0xF000` | paquet | non, seulement contre une cible qui répond mal | non |
| durée (< 5 ms) | comportement | dépend du réseau | non |

Une IHM lit et écrit des registres (codes 3, 6, 16). Elle n'a pas de raison de
redemander l'identité de l'automate, et encore moins les trois catégories à la
suite.

## Règles

Fichier : `oida_modbus_-i_detection.rules`.

| SID | Détection | Priorité |
| --- | --- | --- |
| 9999951 | requête 0x11 Report Server ID | 3 |
| 9999952 | requête 0x2B/0x0E catégorie 01 (basique) | 3 |
| 9999953 | requête 0x2B/0x0E catégorie 02 (normale) | 3 |
| 9999954 | requête 0x2B/0x0E catégorie 03 (étendue) | 3 |
| 9999955 | requête 0x2B/0x0E catégorie 04 (objet précis) | 3 |
| 9999956 | corrélation : 0x11 puis 0x2B/0x0E, même connexion | 2 |
| 9999957 | corrélation : catégories 01 et 02 puis 03, même connexion | 1 |
| 9999958 | impact : l'équipement a renvoyé son identité | 2 |

Chaque règle alerte au plus une fois par connexion.

Choix de conception, chacun vérifié en test :

- **Corrélation sur la requête, pas sur la réponse.** 9999956 et 9999957
  sonnent aussi face au simulateur OIDA, qui répond mal. La détection ne
  dépend pas de la cible. 9999958 mesure séparément la fuite réelle.
- **Flowbits plutôt que xbits.** `-i` fait tout dans une connexion. Avec
  `xbits track ip_pair, expire 5`, Suricata 8.0.8 ne réarme pas un xbit expiré
  qui n'a pas encore été nettoyé : deux lancements rapprochés se gênaient,
  et 4 variantes sur 7 seulement étaient corrélées. Avec une expiration de 30 s,
  des lancements séparés se mélangeaient (faux 9999957 sur `extended`).
- **`alert tcp` vers le port 502 plutôt que `alert modbus` pour les requêtes.**
  Suricata ne reconnaît le Modbus qu'après le premier échange. Une règle
  `alert modbus` ne voit donc la première requête d'une connexion qu'à sa
  fermeture. Un client qui commence directement par 0x11 échappait à 9999956.
  `modbus:function 17` alerte à temps, mais son flowbit n'est pas vu par la
  requête suivante. Le contrôle de l'en-tête MBAP (`00 00`, octets 2-3) et la
  position fixe du code fonction (octet 7) gardent la règle sur du Modbus TCP.
  Le type MEI et la catégorie ne sont de toute façon pas lisibles par
  `modbus:`.
- **La réponse (9999958) utilise le module Modbus** (`app-layer-protocol:modbus`) :
  à ce moment le protocole est reconnu. Le module doit être activé dans
  `suricata.yaml`.

## Reproduire

Le module Modbus est activé en ligne de commande (`--set`), ou dans
`suricata.yaml` (`app-layer.protocols.modbus.enabled: yes`).

```bash
suricata -r "modbus/modbus -i/oida_modbus_-i.pcapng" \
  -S "modbus/modbus -i/oida_modbus_-i_detection.rules" \
  -l /tmp/oida-modbus-i --runmode single -k none \
  --set app-layer.protocols.modbus.enabled=yes

grep -o '\[1:[0-9]*' /tmp/oida-modbus-i/fast.log | sed 's/\[1://' | sort -nu
```

SID attendus : `9999951` à `9999958`.

Le dossier `lab/` contient de quoi refaire les captures :

- `automate_identifiable.py` : équipement Modbus non-OIDA (pymodbus) qui répond
  à 0x11 et 0x2B/0x0E avec une identité Schneider M340 (`python automate_identifiable.py 502`) ;
- `ihm.py` : IHM légitime, lecture 0x03 chaque seconde, écriture 0x06 toutes
  les 15 s, depuis 127.0.0.20 ;
- `clients_test.py` : clients de validation non-OIDA (outils légitimes, autre
  outil de recon, contournement).

## Résultats

Détail complet : `resultats_tests.txt`.

| Capture | Contenu | Résultat |
| --- | --- | --- |
| `normal_ihm.pcapng` | IHM seule, 3 min, 190 requêtes 0x03/0x06 | 0 alerte |
| `oida_modbus_-i.pcapng` | 7 variantes de `-i` + IHM | 9999956 : 7/7 ; 9999957 : 3/3 balayages, aucun sur les variantes à une catégorie ; 9999958 : 7/7 ; IHM : 0 |
| `validation_clients.pcapng` | outils légitimes, autre outil, contournement + IHM | outils légitimes : priorité 3 et 9999958 seulement ; autre outil (pymodbus) : détecté comme `-i` ; contournement : indicateurs seulement |

Contre le simulateur OIDA (`ghcr.io/f0rw4rd/oida-mock-modbus`), 9999956 et
9999957 sonnent aussi ; 9999958 reste muet, car le simulateur ne renvoie pas
d'objet valide.

## Limites assumées

- Les corrélations sont par connexion : une reconnaissance répartie sur
  plusieurs connexions n'est vue que par les indicateurs et par 9999958.
- Un outil d'inventaire qui balaie 01, 02 et 03 sur une connexion déclenche
  9999957 : c'est le même comportement. En production, lister les stations
  d'ingénierie autorisées.
- Requêtes surveillées sur le port 502 uniquement.
- Les règles détectent le comportement, pas OIDA : un script pymodbus qui
  envoie la même séquence est détecté de la même façon (testé). Les autres
  outils de recon Modbus (smod, Metasploit, Nmap) n'ont pas été testés.
