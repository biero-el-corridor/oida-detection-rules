# Projet Industrial Security — Purple Team OT : Détection Suricata d'OIDA sur Modbus TCP
# Romain Gopelein

## 1. Contexte et objectif
Étude du comportement réseau d'**OIDA** (`oida-ics v1.0.6`) sur **Modbus TCP (port 502)**, protocole non encore couvert dans [`biero-el-corridor/oida-detection-rules`](https://github.com/biero-el-corridor/oida-detection-rules).

- **Commande analysée :** `oida modbus <IP_CIBLE> --scan-fc`
- **Cible émulée :** Automate Schneider Electric Modicon M340 (`BMX P34 2020`, Unit ID `1`, `TCP/502`).
- **Contenu du rendu :**
  - `oida_modbus_scan_fc.pcap` : capture réseau complète de l'attaque (38 paquets).
  - `oida_modbus_scan_fc.rules` : 7 règles Suricata (6 atomiques `xbits` + 1 corrélation `CRITICAL`, `SID 9999960–9999970`).
  - `README.md` : analyse réseau, anatomie des signatures et validation Suricata.

## 2. Comportement réseau observé (`oida modbus --scan-fc`)
OIDA ouvre une session TCP unique vers `TCP/502` et émet **15 requêtes Modbus TCP** :
1. **Découverte initiale (`TID 0x0001–0x0002`) :** lecture d'un registre (`FC 03`, adresse `0x0000`) puis `Report Server ID` (`FC 17 / 0x11`).
2. **Énumération des Function Codes (`TID 0x0003–0x000e`) :**
   - Ignore les fonctions d'écriture directe (`FC 5, 6, 15, 16, 23`) sans `--confirm`.
   - Envoie des **sondes tronquées de 2 octets** (`MBAP Length = 0x0002`, sans paramètres) sur `FC 08` (*Diagnostics*), `FC 20` (*Read File Record*) et `FC 21` (*Write File Record*).
   - Envoie un **Mask Write Register neutre** (`FC 22 / 0x16`) sur `0x0000` avec `AND=0xFFFF` et `OR=0x0000` (`16 00 00 ff ff 00 00`).
3. **Identification MEI (`TID 0x000f`) :** `Read Device Identification` (`FC 43 / MEI 14` — `2b 0e 01 00`).

## 3. Règles Suricata (`oida_modbus_scan_fc.rules`)
| SID | Indicateur détecté | Octets ciblés (MBAP + PDU) | Priorité |
| --- | --- | --- | --- |
| `9999960` | Report Server ID (`FC 17`) | `00 00 00 02` (off. 2) + `11` (off. 7) | 3 (Medium) |
| `9999961` | Diagnostics tronqué (`FC 08`) | `00 00 00 02` (off. 2) + `08` (off. 7) | 3 (Medium) |
| `9999962` | Read File Record tronqué (`FC 20`) | `00 00 00 02` (off. 2) + `14` (off. 7) | 3 (Medium) |
| `9999963` | Write File Record tronqué (`FC 21`) | `00 00 00 02` (off. 2) + `15` (off. 7) | 2 (High) |
| `9999964` | Mask Write Register neutre (`FC 22`) | `00 00 00 08` + `16 00 00 ff ff 00 00` | 2 (High) |
| `9999965` | MEI Device Identification (`FC 43/14`) | `00 00 00 05` + `2b 0e 01 00` | 3 (Medium) |
| `9999970` | **Corrélation complète `--scan-fc` (6/6)** | 6 `xbits` actifs en < 5 s (`to_client`) | **1 (Critical)** |

## 4. Validation et faux positifs
- **Rejeu Suricata :** `suricata -r oida_modbus_scan_fc.pcap -S oida_modbus_scan_fc.rules -l /tmp/oida-modbus --runmode single -k none` déclenche les 7 SIDs (`9999960` x2, `9999961–9999965` x1, `9999970` x1 sur la réponse finale).
- **Faux positifs :** Les trames tronquées (`MBAP Length = 2` sur `FC 08/20/21`) et le masque neutre `0xFFFF/0x0000` ne sont jamais émis par un SCADA légitime. La corrélation 6/6 (`SID 9999970`) garantit l'absence de faux positifs.
