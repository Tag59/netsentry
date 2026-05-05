# NetSentry — Scanner de sécurité réseau

![CI](https://github.com/Tag59/netsentry/actions/workflows/security.yml/badge.svg)
![Python](https://img.shields.io/badge/python-3.12%2B-blue)
![License](https://img.shields.io/badge/license-MIT-green)
![Platform](https://img.shields.io/badge/platform-Linux-lightgrey)

NetSentry est un scanner de sécurité réseau écrit intégralement en Python, conçu pour couvrir les fonctionnalités courantes de nmap sans en dépendre. Il permet la découverte d'hôtes, le scan de ports TCP/UDP, la détection de services et le fingerprinting d'OS, avec des exports JSON et HTML.

Développé par **Ethan Joets** dans le cadre de son portfolio cybersécurité (Master Cyber-Défense & Sécurité de l'Information, UPHF Valenciennes).

> ⚠️ **Usage éthique uniquement.** Ne scanner que des systèmes dont vous avez l'autorisation explicite. Voir la section [Disclaimer](#disclaimer).

---

## Comparaison avec nmap

| Fonctionnalité | nmap | NetSentry |
|---|:---:|:---:|
| Découverte ARP | ✅ | ✅ |
| Découverte ICMP | ✅ | ✅ |
| TCP Ping (SYN sur port) | ✅ | ✅ |
| TCP SYN scan (`-sS`) | ✅ | ✅ |
| TCP Connect scan (`-sT`) | ✅ | ✅ |
| UDP scan (`-sU`) | ✅ | ✅ |
| Détection de services (`-sV`) | ✅ | ✅ |
| Grab de bannières | ✅ | ✅ |
| Fingerprinting OS (`-O`) | ✅ | ✅ (heuristique TTL/fenêtre) |
| Export JSON | ✅ | ✅ |
| Rapport HTML | ✅ | ✅ |
| Pipeline DevSecOps (CI) | ❌ | ✅ |
| Scripts NSE | ✅ | ❌ |
| Scan massif (masscan-like) | ✅ | ❌ |
| IPv6 | ✅ | ❌ |
| Évasion de firewall avancée | ✅ | ❌ |

---

## Capture d'écran

> *Screenshots à venir — lancer `sudo python -m netsentry 192.168.1.0/24 -sV --top-ports 100` pour voir le résultat.*

---

## Installation

Prérequis : Python 3.12+, Linux (les raw sockets scapy nécessitent un OS POSIX).

```bash
git clone https://github.com/Tag59/netsentry.git
cd netsentry
pip install -r requirements.txt
```

Pour le scan SYN, la découverte ARP et le scan UDP, `sudo` est requis (raw sockets) :

```bash
sudo pip install -r requirements.txt
```

### Via Docker

```bash
docker build -t netsentry .
docker run --rm --network host --cap-add NET_ADMIN --cap-add NET_RAW netsentry 192.168.1.0/24 -sn
```

---

## Usage

### Découverte d'hôtes uniquement

```bash
# ARP scan sur le réseau local (recommandé, rapide)
sudo python -m netsentry 192.168.1.0/24 -sn

# ICMP sur une plage d'IPs
sudo python -m netsentry 10.0.0.1-50 -sn

# Forcer la méthode TCP ping (utile quand ICMP est filtré)
sudo python -m netsentry 192.168.1.0/24 -sn --discovery-method tcp
```

### Scan de ports

```bash
# SYN scan sur les 100 ports les plus courants (défaut)
sudo python -m netsentry 192.168.1.1 --top-ports 100

# Ports spécifiques
sudo python -m netsentry 192.168.1.1 -p 22,80,443,8080

# Plage de ports
sudo python -m netsentry 192.168.1.1 -p 1-1024

# TCP Connect scan (pas besoin de root, plus lent)
python -m netsentry 192.168.1.1 -sT -p 22,80,443

# UDP scan
sudo python -m netsentry 192.168.1.1 -sU -p 53,161,500
```

### Détection de services et OS

```bash
# Détection de version des services
sudo python -m netsentry 192.168.1.1 -sV --top-ports 100

# Fingerprinting OS
sudo python -m netsentry 192.168.1.1 -O

# Scan complet
sudo python -m netsentry 192.168.1.1 -sV -O --top-ports 100
```

### Export des résultats

```bash
# Export JSON
sudo python -m netsentry 192.168.1.0/24 -sV -oJ results.json

# Rapport HTML
sudo python -m netsentry 192.168.1.0/24 -sV -oH report.html

# Les deux en même temps
sudo python -m netsentry 192.168.1.0/24 -sV --top-ports 100 -oJ results.json -oH report.html
```

### Options avancées

```bash
# Augmenter les threads pour un scan plus rapide
sudo python -m netsentry 192.168.1.0/24 --top-ports 100 --threads 200

# Réduire le timeout (réseau local rapide)
sudo python -m netsentry 192.168.1.1 --top-ports 100 --timeout 0.5

# Mode verbeux
sudo python -m netsentry 192.168.1.1 -sV -v

# Désactiver les couleurs (pour logs, pipes)
python -m netsentry 192.168.1.1 -sT -p 80,443 --no-color
```

### Référence complète des options

```
usage: netsentry [-h] [--version] [-sn] [-p PORTS | --top-ports N]
                 [-sS | -sT | -sU] [-sV] [-O]
                 [--timeout SECONDS] [--threads N]
                 [-oJ FILE] [-oH FILE] [-v] [--no-color]
                 target

Arguments positionnels :
  target              IP, CIDR ou plage (ex: 192.168.1.0/24, 10.0.0.1-50)

Découverte :
  -sn                 Découverte d'hôtes uniquement (pas de scan de ports)

Sélection des ports :
  -p PORTS            Ports à scanner (ex: 22,80,443 ou 1-1024)
  --top-ports N       Scanner les N ports les plus courants

Type de scan :
  -sS                 TCP SYN scan (défaut, nécessite root)
  -sT                 TCP Connect scan (pas besoin de root)
  -sU                 UDP scan (nécessite root)

Détection :
  -sV                 Détection de version des services
  -O                  Fingerprinting d'OS

Performance :
  --timeout SECONDS   Timeout par requête en secondes (défaut: 2)
  --threads N         Nombre de threads (défaut: 100)

Sortie :
  -oJ FILE            Export JSON
  -oH FILE            Rapport HTML
  -v                  Mode verbeux
  --no-color          Désactiver les couleurs
```

---

## Architecture

```
netsentry/
├── __main__.py          ← Point d'entrée CLI
├── cli.py               ← Parsing argparse
├── core/
│   ├── host_discovery.py  ← ARP / ICMP / TCP ping → Host
│   ├── port_scanner.py    ← SYN / Connect / UDP → PortResult
│   ├── service_detection.py ← Bannières + regex → service/version
│   ├── os_fingerprint.py  ← TTL + TCP window → OS guess
│   └── utils.py           ← validate_target, is_root
└── output/
    ├── console.py         ← Affichage rich
    ├── json_export.py     ← Export JSON
    └── html_report.py     ← Rapport Jinja2
```

**Flux de données :**

```
target (str)
    │
    ▼
validate_target()  →  list[str] (IPs)
    │
    ▼
discover_hosts()   →  list[Host]
    │
    ▼
scan_ports()       →  Host.ports = list[PortResult]
    │
    ▼
detect_services()  →  PortResult.service / version / banner
    │
    ▼
guess_os()         →  Host.os_guess
    │
    ▼
output (console / JSON / HTML)
```

---

## Fonctionnalités détaillées

### Découverte d'hôtes

- **ARP** (`--discovery-method arp`) : envoi de requêtes ARP broadcast via scapy. Méthode la plus fiable sur un réseau local — récupère aussi les adresses MAC.
- **ICMP** (`--discovery-method icmp`) : envoi d'ICMP Echo Request. Compatible avec les réseaux non-locaux.
- **TCP Ping** (`--discovery-method tcp`) : envoi d'un SYN sur le port 80. Détecte les hôtes qui filtrent ICMP.
- **Auto** (défaut) : choisit ARP si le réseau est local et root, sinon ICMP + TCP ping en complément.

### Scan de ports TCP

- **SYN scan** (`-sS`, défaut) : envoie un SYN, analyse la réponse (SYN-ACK = open, RST = closed, silence = filtered). N'établit jamais de connexion complète — discret et rapide. Nécessite root.
- **Connect scan** (`-sT`) : connexion TCP complète via `socket.connect_ex()`. Plus lent mais ne nécessite pas root. Compatible Windows.

### Scan UDP (`-sU`)

Envoie un datagramme vide, analyse la réponse ICMP "port unreachable" (→ closed) ou le silence (→ open|filtered). UDP est naturellement moins fiable que TCP.

### Détection de services (`-sV`)

Connexion sur les ports ouverts avec des probes spécifiques par protocole (HEAD HTTP, lecture de bannière SSH/FTP/SMTP, greeting MySQL...). Identification via regex sur la bannière.

### Fingerprinting OS (`-O`)

Heuristique basée sur :
- **TTL** de la réponse ICMP : 64 → Linux/macOS, 128 → Windows, 255 → équipement réseau
- **Taille de fenêtre TCP** du SYN-ACK : 5840/14600/29200 → Linux, 65535/8192 → Windows
- **Ports ouverts** : 135+445+3389 → probablement Windows

> *Note : fingerprinting simplifié. nmap utilise des techniques bien plus sophistiquées (P0f, analyse de la pile TCP/IP complète). Les résultats sont indicatifs.*

---

## Limitations

- **Linux uniquement** pour les fonctions nécessitant les raw sockets (SYN scan, ARP, UDP, ICMP). Le TCP Connect scan fonctionne sur tous les OS.
- **Pas de scripts NSE** : NetSentry ne supporte pas les scripts de détection de vulnérabilités intégrés à nmap.
- **Pas de scan massif** : pas d'optimisations type masscan (envoi à plusieurs Mpps). NetSentry est adapté aux audits ciblés, pas aux scans de l'internet entier.
- **IPv6 non supporté** : uniquement IPv4.
- **Fingerprinting OS basique** : heuristique TTL uniquement. Beaucoup moins précis que nmap's OS detection.
- **Pas d'évasion de firewall** : pas de fragmentation de paquets, pas de decoys, pas de spoofing source.

---

## Roadmap

- [ ] Détection de services (`-sV`) — étape 3
- [ ] Fingerprinting OS (`-O`) — étape 4
- [ ] Exports JSON et HTML (`-oJ`, `-oH`) — étape 5
- [ ] Pipeline DevSecOps (Bandit + Safety + Gitleaks + Trivy) — étape 6
- [ ] Support IPv6
- [ ] Mode verbeux enrichi (timing par port, TTL, fenêtre TCP)
- [ ] Intégration CVE lookup (via NVD API)

---

## Tests

```bash
# Lancer tous les tests
pytest

# Avec coverage
pytest --cov=netsentry --cov-report=term-missing

# Un module spécifique
pytest tests/test_port_scanner.py -v
```

Les tests unitaires mockent scapy et les sockets — aucun trafic réseau réel n'est émis.

---

## Disclaimer

NetSentry est développé à des fins **éducatives et d'audit autorisé uniquement**.

- Ne jamais scanner un réseau ou un système sans autorisation explicite du propriétaire.
- L'utilisation non autorisée peut constituer une infraction pénale (article 323-1 du Code pénal en France).
- L'auteur décline toute responsabilité en cas d'utilisation malveillante ou illégale de cet outil.

---

## Auteur

**Ethan Joets**
Étudiant en Master Cyber-Défense & Sécurité de l'Information — UPHF Valenciennes

- Email : ethanj010304@gmail.com
- GitHub : [@Tag59](https://github.com/Tag59)

---

*Projet réalisé dans le cadre d'un portfolio cybersécurité pour une recherche d'alternance.*
