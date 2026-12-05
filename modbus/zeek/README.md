# Détection Zeek, scan de codes de fonction Modbus

Deuxième angle de détection, par comportement. Complète les règles Suricata qui, elles, détectent par signature de code.

Principe :
- Suricata matche un code précis, donc rate un code non prévu.
- Zeek compte les codes distincts par source, donc attrape tout balayage.

Fichiers :
- `modbus_scan.zeek` : script de détection, seuil 6 codes distincts sur 60 s.
- `resultats_zeek.txt` : preuve obtenue sur `../scan-fc/scan-fc.pcap`.

Analyse d'une capture :
```
zeek -C -r scan-fc.pcap
zeek-cut id.orig_h func < modbus.log | sort -u | cut -f1 | uniq -c | sort -rn
```

Alerte automatique :
```
zeek -C -r scan-fc.pcap modbus_scan.zeek
cat notice.log
```

En direct :
```
sudo /opt/zeek/bin/zeek -C -i lo modbus_scan.zeek
```

Limite assumée : le parseur Modbus de base de Zeek ne décode pas tous les codes. Sur la capture de référence il en journalise 10 alors qu'elle en contient 13, les codes 21, 22 et 43 manquent. Pour une couverture complète, utiliser le paquet ICSNPP-Modbus de l'Idaho National Lab.
