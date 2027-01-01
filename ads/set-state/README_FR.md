# Arrêt d'un automate Beckhoff avec OIDA — `oida ads <IP> --set-state <ETAT> --confirm`

Préparé par Logan Barré et Brayan Kamsu.

Version française. English: [`README.md`](README.md).

Set state permet de modifier l'état de l'automate : un automate en cours d'exécution qui est mis en STOP arrête la production à distance, et inversement, ce qui peut surcharger ou être dangereux. Ce qui est étrange avec le comportement d'OIDA, c'est qu'il lit l'état, mais met l'état voulu peu importe l'état initial, ce qui est inhabituel.

```mermaid
sequenceDiagram
    OIDA->>PLC: ReadDeviceInfo (9999921)
    OIDA->>PLC: ReadState (9999922)
    OIDA->>PLC: WriteControl STOP (9999923)
    PLC-->>OIDA: WriteControl OK (9999928, 9999929)
```

Référence : OIDA 1.0.6 (`oida-ics`), client pyads, ADS sur TCP/48898.

## Règles

| SID | Comportement | Priorité |
|-----|--------------|----------|
| 9999921 | ReadDeviceInfo, sans alerte | — |
| 9999922 | ReadState, sans alerte | — |
| 9999923 | WriteControl STOP | 2 |
| 9999924 | WriteControl RESET | 2 |
| 9999925 | WriteControl CONFIG ou RECONFIG | 2 |
| 9999926 | WriteControl vers un autre état hors RUN | 2 |
| 9999927 | WriteControl RUN | 2 |
| 9999928 | arrêt confirmé, tout client | 1 |
| 9999929 | 9999928 avec ReadDeviceInfo et ReadState : séquence d'OIDA | 1 |

La priorité 2 signale une tentative (ordre envoyé, peut-être refusé), la priorité 1 un arrêt accepté par l'automate.

Captures : `pcap/` attaque, `legit/` bénin, `variants/` autres cas. Les SIDs attendus sont dans [`resultats_tests.txt`](resultats_tests.txt).

![oida ads --set-state STOP](img/oida_ads_set_state_stop.png)

![Détection Suricata](img/suricata_ads_set_state_stop.png)

## Reproduire

```bash
make test-ads
cd ads/set-state && mkdir -p logs
suricata -r pcap/oida_ads_set_state_stop.pcap -S oida_ads_set_state_detection.rules -l logs --runmode single -k none
cat logs/fast.log
```

## Limites assumées

- Faux positif : si on découvre un automate et regarde son état, puis qu'on le stoppe, peu importe l'état précédent, dans la même connexion. La connexion peut exister avant, et l'identification n'est alors pas faite lors du changement d'état.
- 9999923 et 9999928 détectent volontairement tout STOP, même légitime : c'est un des états dangereux, donc il vaut mieux le savoir. Le lancement (RUN) est aussi un état dangereux s'il n'est pas prévu : 9999927 le signale en priorité 2. Un RUN confirmé, qui lance des automates arrêtés, est dangereux également : on peut généraliser 9999928 au RUN pour détecter aussi un démarrage, malgré les risques de faux positifs.
- Un état demandé identique à l'état lu pourrait nécessiter une règle, mais il faut un script Lua pour comparer les deux.
- Les captures n'ont pas été faites sur un automate d'entreprise, mais sur un simulateur.
- Un attaquant qui découpe ou regroupe exprès ses messages ADS peut échapper aux règles, car Suricata n'a pas de module ADS. OIDA 1.0.6 ne le fait pas : il envoie un message par paquet, donc les règles le détectent.
- Non testé : la rapidité. Une règle pourrait s'en servir, car un humain qui stoppe l'automate ne peut pas enchaîner la connexion et les requêtes aussi vite.
