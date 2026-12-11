# Arrêt d'un automate Beckhoff avec OIDA — oida ads <IP> --set-state <ETAT> --confirm

Dans une seule connexion TCP, OIDA lit l'identité de l'automate (ReadDeviceInfo), puis son état (ReadState), puis envoie un `WriteControl` vers l'état demandé : STOP 6, RESET 2, CONFIG 15 ou RECONFIG 16. Les règles détectent tout ordre qui fait sortir l'automate de RUN, son acceptation par l'automate, et l'arrêt précédé d'une identification. Elles visent ce comportement, pas l'outil : tout client qui agit de même les déclenche.

**Pourquoi.** Un automate qui sort de RUN n'exécute plus son programme : la machine s'arrête, ou reste dans l'état où elle était. Les règles graduent l'alerte :
- **priorité 2** (9999923, 9999924) : un automate a reçu un ordre d'arrêt. Cela peut être de la maintenance : vérifier que la source est un poste d'ingénierie autorisé.
- **priorité 1** (9999929) : l'arrêt a été précédé d'une identification de l'automate dans la même connexion. C'est le schéma d'un outil d'attaque comme OIDA : à traiter comme un incident.

Règles :

| SID | Comportement | Priorité |
|-----|--------------|----------|
| 9999921 | ReadDeviceInfo : pose un marqueur, sans alerte | — |
| 9999922 | ReadState : pose un marqueur, sans alerte | — |
| 9999923 | WriteControl vers un état autre que RUN : pose le marqueur « arrêt demandé » | 2 |
| 9999924 | l'automate accepte, et le marqueur « arrêt demandé » est présent | 2 |
| 9999925 | WriteControl RUN : efface le marqueur « arrêt demandé », sans alerte. La réponse de l'automate ne contient pas l'état demandé : sans cette règle, le « OK » d'un redémarrage serait pris pour un arrêt accepté | — |
| 9999929 | arrêt accepté avec les trois marqueurs présents dans la même connexion | 1 |

Différences avec un arrêt de maintenance (indices pour l'analyste, non utilisés par les règles) :

| Indice | Arrêt par OIDA (observé) | Arrêt de maintenance (attendu) |
|--------|--------------------------|--------------------------------|
| Vitesse | identification, lecture d'état puis STOP enchaînés sans délai : 0,36 ms entre ReadDeviceInfo et WriteControl sur la capture locale, soit trois allers-retours réseau sur un vrai réseau | un opérateur clique : plusieurs secondes entre la connexion et l'ordre |
| Connexion | neuve, InvokeId 1, 2, 3, fermée juste après l'ordre | ouverte en continu par l'outil d'ingénierie |
| Logique | STOP envoyé même si l'automate est déjà en STOP | arrêt d'un automate en RUN |
| Cibles | `oida ads <plage> --set-state STOP` arrête plusieurs automates en parallèle | un automate à la fois |
| Source | n'importe quel poste, parfois après une découverte (`--udp-discovery`, UDP 48899), un ajout de route (`--add-route`, ADS Write vers le port AMS 10000) ou une énumération (`oida ads -e`). Ces actions préalables ne sont pas détectées par ces règles. | poste d'ingénierie connu, route AMS configurée de longue date |
| Moment | n'importe quand | fenêtre de maintenance, ticket de changement |

Position des octets testés, comptée depuis le début des données TCP : 0..1 réservé `00 00`, 22..23 CmdId, 24..25 StateFlags (`04 00` requête, `05 00` réponse), 30..33 ErrorCode, 38..39 état demandé ou 38..41 Result.

Les marqueurs sont des flowbits, liés à la connexion TCP, plutôt que des xbits, liés à la paire d'adresses IP : OIDA fait tout dans une seule connexion, et deux postes derrière un même NAT ne se mélangent pas.

Captures contre un serveur ADS simulé, port 48898 :
- `set-state.pcap` : OIDA 1.0.6, STOP, RESET, CONFIG, RECONFIG, une connexion chacun.
- `benign.pcap` : OIDA 1.0.6 `-i` et `--set-state RUN`, puis une supervision pyads qui lit l'état et remet en RUN.
- `stop_then_run.pcap` : client ADS de test, arrêt puis remise en RUN dans la même connexion (OIDA n'envoie qu'un ordre par connexion). Une seule alerte par SID : la remise en RUN n'alerte pas.

Les règles ne regardent que l'en-tête AMS et les champs ADS standard, pas le contenu propre au simulateur.

Reproduire :
- `suricata -r set-state.pcap -S oida_ads_set_state_detection.rules -l logs --runmode single -k none`
- `cat logs/fast.log`

Résultats : `resultats_tests.txt`. Chaque état d'arrêt déclenche 9999923, 9999924 et 9999929. Le trafic bénin reste silencieux. Un arrêt sans lecture préalable déclenche 9999923 et 9999924, mais pas 9999929. Un script pyads qui lit l'identité et l'état avant d'arrêter déclenche les trois.

Limites assumées :
- Un arrêt de maintenance légitime, par exemple depuis TwinCAT XAE, déclenche 9999923 et 9999924. En production, filtrer les postes d'ingénierie autorisés.
- Position fixe, paquet par paquet : un message AMS n'est vu que s'il commence au début d'un segment TCP et y tient en entier. Plusieurs messages regroupés dans un segment, ou un message découpé sur plusieurs segments, ne déclenchent aucune règle (testé). OIDA et pyads envoient une requête par segment ; un client forgé à la main peut contourner les règles. Le corriger demande un module ADS dans Suricata.
- Port 48898 en dur. Adapter si le routeur AMS écoute ailleurs.
- Secure ADS (TLS, port 8016) : trafic chiffré, non couvert.
