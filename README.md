# InfraSentinel-CI

InfraSentinel-CI est un agent autonome de cyberdefense concu pour proteger des PME dans des environnements a connectivite faible, intermittente ou instable.

Le projet repose sur une architecture hybride :

- **offline-first** : les fonctions critiques continuent de fonctionner localement sans internet ;
- **online intelligent** : quand la connexion est disponible, le systeme enrichit son analyse et sa supervision.

Le detail de la solution hybride finale est documente dans [SOLUTION_HYBRIDE.md](SOLUTION_HYBRIDE.md).

## Etat actuel du projet

Le projet dispose deja d'un noyau technique fonctionnel :

- capture reseau en temps reel avec Scapy
- detection d'anomalies par IA avec Isolation Forest
- scoring dynamique du risque
- blocage automatique des IPs critiques
- dashboard local FastAPI avec WebSocket
- carte 3D des menaces geolocalisees
- gestion des faux positifs et de la whitelist
- stockage local SQLite
- chatbot IA hybride (assistant local embarque + cloud optionnel)

Les briques suivantes sont presentes partiellement ou a renforcer :

- scan de ports conditionnel selon l'environnement
- notifications externes
- reentrainement automatique
- synchronisation hybride online/offline

## Démo rapide (sans Npcap ni droits administrateur)

Le mode démonstration rejoue un scénario d'attaques (scan de ports, brute force,
DoS, exfiltration) dans la même chaîne que le trafic réel :
IA -> score de risque -> décision -> blocage (simulé) -> journal -> dashboard.

- Windows : double-cliquez sur `run_demo.bat`
- Linux : `./hackathon.sh demo`
- Ou dans `.env` : `CAPTURE_MODE=demo`

Un bandeau « MODE DEMONSTRATION » s'affiche dans le dashboard. Aucune règle de
pare-feu n'est créée. Les attaquants utilisent les plages d'adresses réservées
à la documentation (RFC 5737).

## Installation

### Windows

1. Installez Npcap :
   - https://npcap.com/dist/Npcap-1.79.exe
   - activez le mode "WinPcap API-compatible Mode"

2. Lancez l'installation automatique :

```cmd
python setup_hackathon.py
```

3. Demarrez le systeme :

```cmd
venv\Scripts\python.exe main.py
```

Ou double-cliquez sur `run_hackathon.bat`.

### Linux

```bash
sudo apt update
sudo apt install libpcap-dev iptables python3-venv
python3 setup_hackathon.py
sudo ./hackathon.sh start
```

## Configuration

Le fichier `.env` est cree automatiquement avec une configuration locale simple :

```env
DB_TYPE=sqlite
DB_SQLITE_PATH=data/ids.db
DASHBOARD_HOST=127.0.0.1
DASHBOARD_PORT=9090
DASHBOARD_USER=admin
DASHBOARD_PASSWORD=<genere aleatoirement par setup_hackathon.py>
CAPTURE_MODE=live
```

Si `DASHBOARD_PASSWORD` est vide ou trivial (`admin`...), un mot de passe
aléatoire est généré à chaque démarrage et affiché une seule fois dans la
console (jamais dans les fichiers de log).

### Chatbot IA local (Ollama, recommandé)

Par défaut, le chatbot utilise un modèle de langage **exécuté sur la machine**
via [Ollama](https://ollama.com) : les journaux de sécurité ne sont jamais
envoyés à un service externe, et l'assistant fonctionne sans Internet.

1. Installer Ollama depuis https://ollama.com/download (Windows, macOS, Linux)
2. Télécharger le modèle (environ 2 Go, une seule fois) : `ollama pull qwen2.5:3b`
3. Vérifier : `ollama run qwen2.5:3b "Bonjour"`
4. Démarrer InfraSentinel CI : le badge du chatbot affiche « IA locale (qwen2.5:3b) »

Si Ollama n'est pas lancé ou si le modèle est absent, le chatbot répond avec
l'assistant intégré (réponses préparées à partir des statistiques de l'agent) :
la démo ne plante pas. Il réessaie Ollama toutes les 30 secondes.
Autre modèle léger possible : `llama3.2:3b` (`OLLAMA_MODEL=llama3.2:3b`).

### Chatbot cloud (optionnel)

Pour utiliser Gemini à la place :

```env
CHATBOT_PROVIDER=gemini
CHATBOT_MODEL=gemini-2.0-flash
GEMINI_API_KEY=votre_cle_api_gemini
```

## Acces dashboard

- URL : `http://localhost:9090` (accessible uniquement depuis la machine par défaut)
- Login : `admin` / mot de passe du fichier `.env` (ou affiché au démarrage)
- Rapport d'audit : bouton « Rapport d'audit (24 h) » dans l'onglet incidents,
  ou `GET /api/rapport-audit?hours=24` (Markdown horodaté + empreinte SHA-256)

## Commandes utiles

### Windows

- `run_hackathon.bat` : demarrage rapide
- `venv\Scripts\python.exe main.py` : lancement direct

### Linux

- `./hackathon.sh start` : demarrer
- `./hackathon.sh stop` : arreter
- `./hackathon.sh status` : verifier le statut
- `./hackathon.sh reset` : reinitialiser la base

## Architecture du code

```text
main.py            -> point d'entree
core/agent.py      -> orchestrateur principal
capture/           -> sniffer, scanner, logs, geolocalisation
ai_engine/         -> detection anomalie, scoring
ips/               -> blocage, alertes, journalisation
dashboard/         -> application web FastAPI
database/          -> modeles et acces SQLite/PostgreSQL
```

## Vision hybride

### Mode connecte

Quand internet est disponible, InfraSentinel-CI peut :

- enrichir les incidents avec la geolocalisation IP
- diffuser des alertes en temps reel
- activer l'enrichissement cloud du chatbot (avec fallback local automatique)
- exposer le dashboard avec une supervision plus riche
- preparer la synchronisation vers une architecture cible centralisee

### Mode hors connexion

Quand internet est indisponible, InfraSentinel-CI continue a assurer :

- la capture reseau
- l'analyse IA locale
- le scoring du risque
- le blocage automatique local
- le stockage local SQLite
- le dashboard local embarque

## Tests et mesure de la détection

```bash
pip install pytest
python -m pytest tests -q            # tests automatises du moteur de detection
python tests/evaluer_detection.py    # taux de detection sur les donnees etiquetees
```

Résultat actuel : 100 % des attaques signalées, 94 % des scans et 100 % des DoS
bloqués automatiquement, 0 % de trafic normal bloqué. Ces données de test sont
générées : voir les limites dans [CONFORMITE.md](CONFORMITE.md).

## Documentation complementaire

- [CONFORMITE.md](CONFORMITE.md) : correspondance avec l'annexe A de l'ISO/IEC 27001:2022 et preuves produites
- [docs/exemple_rapport_audit.md](docs/exemple_rapport_audit.md) : exemple de rapport d'audit généré en mode démo
- [SOLUTION_HYBRIDE.md](SOLUTION_HYBRIDE.md) : description finale de la solution hybride en mode connecte et hors connexion
- [RAPPORT_SYSTEME.txt](RAPPORT_SYSTEME.txt) : rapport technique detaille
