"""Rapport de surveillance destine a servir de preuve lors d'un audit.

Le rapport resume, sur une periode donnee, ce que l'agent a detecte et
fait : volumes par niveau de risque, actions (surveillance, alerte,
blocage), types de menace, IP bloquees, faux positifs et configuration de
la politique en vigueur. Il est horodate et accompagne de son empreinte
SHA-256 pour pouvoir verifier ensuite qu'il n'a pas ete modifie.

Mesures ISO/IEC 27001:2022 (annexe A) auxquelles il apporte des elements :
5.25 (appreciation des evenements), 5.26 (reponse aux incidents),
5.28 (collecte de preuves), 8.15 (journalisation), 8.16 (surveillance).
"""
import hashlib
from collections import Counter
from datetime import datetime, timedelta

LEVELS = ["critique", "moyen", "faible"]
ACTIONS = {"blocked": "bloque", "alerted": "alerte", "monitored": "surveille"}


def _threat(incident: dict) -> str:
    details = incident.get("details") or {}
    if isinstance(details, dict):
        threat = details.get("threat_type") or "non classe"
        mitre = details.get("mitre")
        return f"{threat} (ATT&CK {mitre['id']})" if mitre else threat
    return "non classe"


def build_audit_report(incident_logger, agent=None, hours: int = 24) -> dict:
    """Construit le rapport (Markdown) et son empreinte SHA-256."""
    now = datetime.now()
    start = now - timedelta(hours=hours)
    incidents = incident_logger.get_incidents(limit=100000, start_date=start)
    blocked = incident_logger.get_blocked_ips(active_only=False)
    fp_stats = incident_logger.get_fp_stats() or {}

    by_level = Counter(i.get("risk_level") or "inconnu" for i in incidents)
    by_action = Counter(i.get("action_taken") or "inconnu" for i in incidents)
    significant = [i for i in incidents if i.get("action_taken") in ("blocked", "alerted")]
    by_threat = Counter(_threat(i) for i in significant)
    top_ips = Counter(i.get("ip_address") for i in significant).most_common(10)

    lines = [
        "# Rapport de surveillance InfraSentinel CI",
        "",
        f"- Genere le : {now.strftime('%d/%m/%Y %H:%M:%S')}",
        f"- Periode couverte : {start.strftime('%d/%m/%Y %H:%M')} -> {now.strftime('%d/%m/%Y %H:%M')} ({hours} h)",
    ]
    if agent is not None:
        lines.append(f"- Version de l'agent : {getattr(agent, 'VERSION', '?')}")
        if getattr(agent, "demo_mode", False):
            lines.append("- **Mode demonstration : donnees rejouees, blocages simules.**")
    lines += [
        "",
        "## 1. Synthese",
        "",
        f"- Evenements evalues : {len(incidents)}",
        f"- Evenements ayant donne lieu a une alerte ou un blocage : {len(significant)}",
        f"- IP bloquees (historique) : {len(blocked)}",
        f"- Faux positifs declares (total) : {fp_stats.get('total_false_positives', 0)}"
        f" (taux : {fp_stats.get('fp_rate', 0)} %)",
        "",
        "## 2. Repartition par niveau de risque",
        "",
        "| Niveau | Nombre |",
        "|---|---|",
    ]
    lines += [f"| {lvl} | {by_level.get(lvl, 0)} |" for lvl in LEVELS]
    lines += ["", "## 3. Actions de l'agent", "", "| Action | Nombre |", "|---|---|"]
    lines += [f"| {label} | {by_action.get(code, 0)} |" for code, label in ACTIONS.items()]
    lines += ["", "## 4. Types de menace (alertes et blocages)", "", "| Type | Nombre |", "|---|---|"]
    lines += [f"| {t} | {n} |" for t, n in by_threat.most_common()] or ["| - | 0 |"]
    lines += ["", "## 5. Sources les plus actives (alertes et blocages)", "", "| IP | Evenements |", "|---|---|"]
    lines += [f"| {ip} | {n} |" for ip, n in top_ips] or ["| - | 0 |"]
    lines += ["", "## 6. IP bloquees", "", "| IP | Bloquee le | Jusqu'au | Motif | Active |", "|---|---|---|---|---|"]
    lines += [
        f"| {b.get('ip_address')} | {b.get('blocked_at')} | {b.get('block_until')} | "
        f"{(b.get('reason') or '').replace('|', '/')} | {'oui' if b.get('is_active') else 'non'} |"
        for b in blocked[:50]
    ] or ["| - | - | - | - | - |"]

    if agent is not None and getattr(agent, "policy", None) is not None:
        p = agent.policy
        lines += [
            "",
            "## 7. Politique en vigueur",
            "",
            f"- Blocage automatique des risques critiques : {'oui' if p.auto_block_critical else 'non'}",
            f"- Blocage automatique des scans / DoS de niveau moyen : {'oui' if p.auto_block_medium_threats else 'non'}",
            f"- Seuils : faible <= {p.risk_low_max}, moyen <= {p.risk_medium_max}, critique au-dela",
            f"- Duree de blocage de base : {p.base_block_duration} s",
        ]

    lines += [
        "",
        "## Limites",
        "",
        "Ce rapport decrit l'activite de l'agent (prototype). Il ne remplace pas un audit :",
        "il fournit des elements de preuve a verifier par l'auditeur.",
        "",
    ]
    body = "\n".join(lines)
    digest = hashlib.sha256(body.encode("utf-8")).hexdigest()
    return {
        "markdown": body + f"\n---\nEmpreinte SHA-256 du rapport (hors cette ligne) : `{digest}`\n",
        "sha256": digest,
        "generated_at": now.isoformat(),
    }
