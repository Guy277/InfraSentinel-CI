# Rapport de surveillance InfraSentinel CI

- Genere le : 20/12/2026 20:19:17
- Periode couverte : 20/12/2026 19:19 -> 20/12/2026 20:19 (1 h)
- Version de l'agent : 1.0.0
- **Mode demonstration : donnees rejouees, blocages simules.**

## 1. Synthese

- Evenements evalues : 122
- Evenements ayant donne lieu a une alerte ou un blocage : 8
- IP bloquees (historique) : 2
- Faux positifs declares (total) : 0 (taux : 0.0 %)

## 2. Repartition par niveau de risque

| Niveau | Nombre |
|---|---|
| critique | 2 |
| moyen | 6 |
| faible | 114 |

## 3. Actions de l'agent

| Action | Nombre |
|---|---|
| bloque | 2 |
| alerte | 6 |
| surveille | 114 |

## 4. Types de menace (alertes et blocages)

| Type | Nombre |
|---|---|
| data_exfiltration | 3 |
| brute_force | 3 |
| dos_attack | 1 |
| port_scan | 1 |

## 5. Sources les plus actives (alertes et blocages)

| IP | Evenements |
|---|---|
| 203.0.113.6 | 3 |
| 203.0.113.4 | 3 |
| 198.51.100.5 | 1 |
| 203.0.113.2 | 1 |

## 6. IP bloquees

| IP | Bloquee le | Jusqu'au | Motif | Active |
|---|---|---|---|---|
| 203.0.113.2 | 2026-12-20T20:19:01 | 2026-12-20T21:19:01.294191 | Auto-block: critical risk level | oui |
| 198.51.100.5 | 2026-12-20T20:19:10 | 2026-12-20T21:19:10.613585 | Auto-block: critical risk level | oui |

## 7. Politique en vigueur

- Blocage automatique des risques critiques : oui
- Blocage automatique des scans / DoS de niveau moyen : non
- Seuils : faible <= 0.3, moyen <= 0.7, critique au-dela
- Duree de blocage de base : 3600 s

## Limites

Ce rapport decrit l'activite de l'agent (prototype). Il ne remplace pas un audit :
il fournit des elements de preuve a verifier par l'auditeur.

---
Empreinte SHA-256 du rapport (hors cette ligne) : `f869133b99f36ae4a1d73cd96921ae14b7981ee7874c7f08014cdfb890e5f9ea`
