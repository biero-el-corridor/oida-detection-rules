# Detection Zeek - scan de codes de fonction Modbus

Deuxieme angle de detection, par comportement. Complete les regles Suricata (par signature).

## Principe
- Suricata : matche un code precis -> rate les codes non prevus
- Zeek : compte les codes distincts par source -> attrape tout balayage

## Fichiers
- `modbus_scan.zeek` : script de detection (seuil 6 codes distincts / 60s)

## Analyse d'une capture
```
zeek -C -r scan-fc.pcap                       # genere modbus.log
zeek-cut id.orig_h func < modbus.log | sort -u | cut -f1 | uniq -c | sort -rn
```

## Alerte automatique
```
zeek -C -r scan-fc.pcap modbus_scan.zeek
cat notice.log                                # ligne Function_Scan
```

## En direct
```
sudo /opt/zeek/bin/zeek -C -i lo modbus_scan.zeek
```

## Resultat observe (scan-fc.pcap)
- 10 codes distincts depuis 127.0.0.1
- 57 ms, reparti sur 2 connexions TCP
- detection par source -> rattrape le scan malgre la coupure en 2 connexions
