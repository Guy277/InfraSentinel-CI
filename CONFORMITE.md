# InfraSentinel CI et la conformité

Ce document relie les fonctions d'InfraSentinel CI aux mesures de sécurité de
l'**annexe A de l'ISO/IEC 27001:2022**. Il sert à répondre à une question simple
d'auditeur : *« Quelle exigence cet outil aide-t-il à satisfaire, et quelle
preuve produit-il ? »*

> InfraSentinel CI est un **prototype**. Il ne rend pas une organisation
> conforme à lui seul : il fournit des **moyens techniques** et des **preuves**
> que l'organisation doit intégrer dans son SMSI (politique, procédures, revue).

## 1. Correspondance avec l'annexe A (ISO/IEC 27001:2022)

| Mesure de l'annexe A | Ce que fait InfraSentinel CI | Preuve produite | Limite actuelle |
|---|---|---|---|
| **5.7** Renseignement sur les menaces | Géolocalisation des IP sources, carte des menaces | Carte, champ pays dans les incidents | Pas encore de flux de renseignement (IoC) externe |
| **5.24** Planification de la gestion des incidents | Politique de réponse paramétrable (seuils, blocage auto, durée) | Section « Politique en vigueur » du rapport d'audit | La procédure humaine reste à écrire par l'organisation |
| **5.25** Appréciation des événements et décision | Score de risque (IA + comportement + vulnérabilités), niveaux faible / moyen / critique | Score et niveau enregistrés pour chaque événement | Modèle entraîné sur données synthétiques |
| **5.26** Réponse aux incidents | Blocage automatique des risques critiques, alertes (dashboard, e-mail, webhooks) | Table des IP bloquées, journal des alertes | Pas de confinement au-delà du blocage d'IP |
| **5.27** Tirer des enseignements des incidents | Déclaration de faux positifs, réentraînement du modèle | Statistiques de faux positifs, historique par IP | Réentraînement désactivé par défaut |
| **5.28** Collecte de preuves | Rapport de surveillance horodaté avec empreinte SHA-256, exports JSON / CSV | `/api/rapport-audit`, bouton « Rapport d'audit » | Pas de signature ni de stockage WORM |
| **8.15** Journalisation | Journal des incidents, alertes et blocages en base SQLite ; logs applicatifs avec rotation | Base `data/ids.db`, `logs/ids_ips.log` | Pas de protection d'intégrité des journaux |
| **8.16** Activités de surveillance | Capture réseau temps réel, détection par signatures et par anomalies | Dashboard temps réel, décisions de l'agent | Une seule sonde, pas de corrélation multi-sites |
| **8.20** Sécurité des réseaux | Blocage des sources malveillantes sur le pare-feu (iptables / Windows Firewall) | Règles `IDS_BLOCK_*`, table des IP bloquées | Agit sur l'hôte, pas sur l'équipement périmétrique |
| **8.5** Authentification sécurisée | Accès au dashboard protégé ; mot de passe trivial refusé et remplacé | Configuration `.env` | Authentification HTTP Basic, sans MFA |
| **8.9** Gestion des configurations | Paramètres centralisés dans `.env`, valeurs par défaut durcies | `.env.example` commenté | Pas de contrôle de dérive de configuration |
| **5.34** Vie privée et protection des données personnelles | Chatbot IA exécuté en local (llama.cpp ou Ollama) par défaut : aucune donnée envoyée à un tiers. En mode cloud optionnel, masquage des IP avant envoi | `CHATBOT_PROVIDER=llamacpp` ou `ollama`, option `CHATBOT_REDACT_IPS_FOR_CLOUD` | Durée de conservation des journaux à définir |

## 2. Cadre ivoirien

- **Protection des données personnelles** (loi n° 2013-450) : une adresse IP peut
  être une donnée personnelle. Le mode hors connexion et le masquage des IP vers
  le cloud limitent les transferts. La durée de conservation des journaux doit
  être fixée par l'organisation.
- **Audits de sécurité obligatoires** : le rapport horodaté et les exports
  fournissent des éléments factuels sur la surveillance et la réponse aux
  incidents, que l'auditeur peut vérifier.
- **Prochaine étape** : établir la même correspondance avec le référentiel
  **RGSSI** de l'ANSSI Côte d'Ivoire.

## 3. Résultats mesurés du moteur de détection

Mesure faite avec `python tests/evaluer_detection.py` sur les jeux de données
étiquetés du dossier `tests/` (1 000 échantillons normaux, 100 attaques) :

| Indicateur | Avant correction | Après correction |
|---|---|---|
| Attaques signalées (moyen ou critique) | 83 % | 100 % |
| Attaques bloquées automatiquement | 0 % | 45 % (94 % des scans, 100 % des DoS) |
| Trafic normal bloqué (faux positifs) | 0 % | 0 % |

### Matrice de confusion (après correction)

Positif = attaque, négatif = trafic normal. 1 100 échantillons (100 attaques, 1 000 normaux).

**Détection** (alerte = niveau moyen ou critique) :

| | Prédit attaque | Prédit normal |
|---|---|---|
| **Attaque réelle** | VP = 100 | FN = 0 |
| **Normal réel** | FP = 6 | VN = 994 |

Précision 0,943 · Rappel 1,000 · F1 0,971 · Exactitude 0,995
(avant correction : VP 83, FN 17, FP 0, VN 1 000 ; rappel 0,830, F1 0,907)

**Blocage automatique** :

| | Prédit attaque | Prédit normal |
|---|---|---|
| **Attaque réelle** | VP = 45 | FN = 55 |
| **Normal réel** | FP = 0 | VN = 1 000 |

Précision 1,000 · Rappel 0,450 · F1 0,621 (avant correction : aucun blocage, rappel 0)
Par type : scans 16/17, DoS 29/29, brute force 0/26, exfiltration 0/28.

Les 55 « faux négatifs » du blocage sont tous **détectés et alertés** : c'est un
choix de politique (validation humaine), pas un raté de détection.

Le brute force et l'exfiltration restent au niveau « moyen » : ils déclenchent
une **alerte pour validation humaine**, pas un blocage automatique.

**Limite importante** : ces données de test sont elles aussi générées. Les
chiffres valident la logique du prototype, pas ses performances sur un vrai
réseau. Une validation sur un jeu de données public (par exemple CIC-IDS2017)
reste à faire.
