# KNXnet/IP - carte des capacités OIDA

Version française de [`README.md`](README.md) (la version anglaise fait foi).

Le moteur KNX d'OIDA (xknx) face à KNXnet/IP sur UDP/TCP 3671. Cette page
décrit la surface de commande `oida knx` ; les notes de détection par commande
sont dans les sous-dossiers d'empreintes.

Version de référence : OIDA 1.0.6 (installer la dépendance xknx avec
`pip install "oida-ics[knx]"`). KNX n'a ni chiffrement ni authentification au
niveau protocole ; OIDA affiche les deux avertissements à chaque run.

## Contenu

| Chemin | Contenu |
| --- | --- |
| [`oida-gateway-scan-tcp/`](oida-gateway-scan-tcp/) | empreinte de `oida knx <IP> -p 3671 --gateway-scan --tcp` |
| [`oida-gateway-scan-tcp/README.md`](oida-gateway-scan-tcp/README.md) | séquence PDU, table des règles, validation |
| [`oida-gateway-scan-tcp/oida_knx_gateway_scan.rules`](oida-gateway-scan-tcp/oida_knx_gateway_scan.rules) | règles Suricata |
| [`oida-gateway-scan-tcp/oida_knx_gateway_scan.pcapng`](oida-gateway-scan-tcp/oida_knx_gateway_scan.pcapng) | capture de référence, 3256 paquets |
| [`oida-gateway-scan-tcp/oida_knx_tcp_discovery.pcapng`](oida-gateway-scan-tcp/oida_knx_tcp_discovery.pcapng) | capture complémentaire de découverte multicast, 10 paquets |
| [`oida-gateway-scan-tcp/oida_knx_tcp_discovery.txt`](oida-gateway-scan-tcp/oida_knx_tcp_discovery.txt) | sortie OIDA du scan TCP court de découverte |
| [`oida-gateway-scan-udp/`](oida-gateway-scan-udp/) | même attaque via un tunnel UDP (lab bridge) |
| [`oida-gateway-scan-udp/capture_udp.py`](oida-gateway-scan-udp/capture_udp.py) | capture pcapng compatible rootless, arrêt par fichier marqueur |
| [`nmap-gateway-scan/`](nmap-gateway-scan/) | empreinte des scripts NSE standard de Nmap `knx-gateway-discover` / `knx-gateway-info` |

## Surface de commande

### Connexion

| Option | Signification | Défaut |
| --- | --- | --- |
| `-p/--port` | port KNXnet/IP | `3671` |
| `-t/--timeout` | timeout de connexion (s) | `5.0` |
| `--tcp` | tunneling TCP au lieu du tunneling UDP | UDP |
| `--no-nat` | désactive le mode NAT (IP locale explicite dans les requêtes) | NAT actif |
| `--interface` | lie la découverte à une interface locale ou une IPv4 | auto |

Le tunneling UDP est refusé par beaucoup de routeurs IP et par les cibles
loopback/NAT ; `--tcp` est le mode fiable dans ces cas. Sur un réseau de labo
routable (bridge podman), le tunneling UDP fonctionne avec `--no-nat`
(voir `oida-gateway-scan-udp/`).

### Reconnaissance

| Option | Capacité |
| --- | --- |
| `--gateway-scan` | découvre les passerelles KNX/IP : SEARCH_REQUEST multicast, DESCRIPTION_REQUEST unicast, puis scan des devices |
| `--bus-scan` | balaye les devices du bus et écoute le trafic |
| `--listen` / `-L SECONDS` | monitoring passif, sans sondes |
| `-r/--scan-range` | plage d'adresses individuelles personnalisée (ex. `1.1.1-1.1.255`) |
| `--serial-scan`, `--domain-serial` | localise un device par numéro de série / adresse de domaine |
| `--slow-scan` | vérification lente des adresses individuelles |

### Opérations sur les devices

| Option | Capacité | Écritures |
| --- | --- | --- |
| `--device-info` | descripteur, numéro de série, fabricant | non |
| `--firmware-info` | informations firmware et BCU | non |
| `--enumerate-objects`, `--vendor-objects` | objets d'interface, plage vendeur 200-255 | non |
| `--prop-read`, `--prop-desc`, `--prop-dump` | propriétés des objets d'interface | non |
| `--memory-dump`, `--memory-ext`, `--memory-user` | lecture de plages mémoire | non |
| `--adc-read` | lecture d'un canal ADC | non |
| `--memory-write`, `--property-write`, `--fuzz-property` | écriture mémoire / propriété | `--confirm` |
| `--group-write ADDR:VALUE` | écriture d'une adresse de groupe | `--confirm` |
| `--restart`, `--master-reset MODE` | reboot / master reset d'un BCU | `-i`, `--confirm` |

### Authentification (clés BCU)

| Option | Capacité | Écritures |
| --- | --- | --- |
| `--auth-test [KEY]`, `--key-file`, `--key-range` | test de clés BCU (clé usine par défaut `FFFFFFFF`) | sonde |
| `--key-write KEY:LEVEL` | écriture d'une clé BCU | DANGEREUX |

### Fichiers projet

| Option | Capacité |
| --- | --- |
| `--knxproj FILE` avec `--knxproj-password` / `--knxproj-wordlist` / `--knxproj-hash` | déchiffre et parse les fichiers projet ETS |

## Empreintes

| Commande | Sous-dossier | Détection |
| --- | --- | --- |
| `oida knx <IP> -p 3671 --gateway-scan --tcp` | [`oida-gateway-scan-tcp/`](oida-gateway-scan-tcp/) | CONNECT_REQUEST, balayage DeviceDescriptorRead, DESCRIPTION_REQUEST de la passerelle, corrélés par xbits |
| `oida knx <IP> -p 3671 --gateway-scan --no-nat` (UDP, lab bridge) | [`oida-gateway-scan-udp/`](oida-gateway-scan-udp/) | idem en tunnel UDP, port data éphémère, cEMI `2E 00 B0 60`, SIDs 9999974-9999977 |
| `nmap -sU -p 3671 --script knx-gateway-info` + `--script knx-gateway-discover` | [`nmap-gateway-scan/`](nmap-gateway-scan/) | trames `knx.query()` de 14 octets (`00 0E 08 01`) : SEARCH_REQUEST multicast + DESCRIPTION_REQUEST UDP, SIDs 9999970-9999973 |
