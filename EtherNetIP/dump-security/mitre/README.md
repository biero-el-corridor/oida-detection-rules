# MITRE ATT&CK ICS

## Technique couverte

| Technique | Tactique | Comportement observé | Détection |
| --- | --- | --- | --- |
| [T0888 - Remote System Information Discovery](https://attack.mitre.org/techniques/T0888/) | Discovery | Lecture distante de la configuration de sécurité d'un équipement EtherNet/IP. OIDA interroge successivement l'attribut `1` (*State*) des classes CIP `0x5D`, `0x5E`, `0x5F` et `0x61`, puis télécharge les certificats installés (`0x5F/>0/4`) le cas échéant. | SID `9999801` et `9999802` (check et dump), `9999803` et `9999804` (inspection approfondie), `9999809` (corrélation ordonnée `A -> B -> C -> D` sur le même flux TCP, P1), `9999810` (requête de téléchargement de certificat après `0x5F/1/6`, P2). |

Les SID `9999805`-`9999808` gèrent les transitions intermédiaires (`A -> B`, `A -> B -> C`, jalon `0x5F/1/6`) et la réinitialisation sur `0x60/1/1` sans produire d'alerte (`flowbits:noalert`).

Les résultats et les traces témoins sont décrits dans le [README de la commande](../README.md).

## Ouvrir la couche Navigator

Dans [MITRE ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/), choisir **Open Existing Layer**, puis **Upload from local** et sélectionner [oida_enip_dump_security_mitre_ics.json](oida_enip_dump_security_mitre_ics.json). La cellule `T0888` est surlignée dans la tactique *Discovery* avec les SID associés en commentaire.

![Matrice ICS](navigator_ics_matrix.png)
