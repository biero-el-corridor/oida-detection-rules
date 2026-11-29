# OIDA Modbus --scan-fc

## La commande

oida modbus <IP> --scan-fc

Testé avec OIDA 1.0.6 contre le routeur Modbus simulé du lab OIDA, sur le port 502.

## Ce que fait l'attaque

Cette commande sert à reconnaître un automate. OIDA lui envoie une série de codes de fonction Modbus pour voir lesquels il accepte, un peu comme on essaierait toutes les clés d'un trousseau. Tout se fait en une fraction de seconde, bien plus vite qu'une supervision normale, et ça laisse une trace très reconnaissable sur le réseau.

## Les règles

| SID | Code détecté | Priorité | Rôle |
|---|---|---|---|
| 9999960 | 7 Read Exception Status | 3 | atomique |
| 9999961 | 12 Get Comm Event Log | 3 | atomique |
| 9999962 | 11 Get Comm Event Counter | 3 | atomique |
| 9999963 | 17 Report Server ID | 3 | atomique |
| 9999964 | 20 Read File Record | 3 | atomique |
| 9999970 | 43 après 7, 11, 12, 17 et 20 | 1 | corrélation |

L'idée est simple. J'ai repéré les codes qu'on ne voit presque jamais dans un trafic normal et j'ai écrit une règle pour chacun. Chacune lève une petite alerte quand elle voit son code. La dernière règle, la plus importante, ne se déclenche que lorsque toute la série a été vue depuis la même machine. C'est elle qui identifie vraiment OIDA, parce qu'une seule de ces requêtes peut arriver par hasard, mais toutes ensemble non.

Les règles regardent le contenu Modbus lui-même et pas le numéro de port, donc elles marchent même si l'attaquant change de port.

## Les tests

Les résultats sont dans resultats_tests.txt. Les deux captures de l'attaque déclenchent bien toutes les règles. Un trafic normal n'en déclenche aucune.

En testant, j'ai remarqué qu'OIDA envoie déjà toute cette série même pour une simple lecture. Les règles repèrent donc n'importe quelle utilisation d'OIDA sur du Modbus, pas seulement cette commande.

## Les limites

Un outil de maintenance autorisé peut parfois envoyer un ou deux de ces codes, ce qui peut créer une fausse alerte isolée. Et si une future version d'OIDA change sa liste de codes, la règle principale pourrait ne plus se déclencher. Dans ce cas il suffira de mettre la liste à jour.

## Utilisation de l'IA

J'ai utilisé une IA comme assistant pour me détailler les bibliothèques et outils à utiliser.
