"""Correspondance des types de menace avec MITRE ATT&CK (Enterprise).

Permet de parler le langage commun des SOC : chaque detection est reliee a
une tactique (le "pourquoi" de l'attaquant) et, quand le comportement observe
suffit, a une technique precise. https://attack.mitre.org
"""

MITRE_ATTACK = {
    "port_scan": {
        "id": "T1046", "name": "Network Service Discovery",
        "tactic": "Discovery", "tactic_id": "TA0007",
    },
    "dos_attack": {
        "id": "T1498", "name": "Network Denial of Service",
        "tactic": "Impact", "tactic_id": "TA0040",
    },
    "brute_force": {
        "id": "T1110", "name": "Brute Force",
        "tactic": "Credential Access", "tactic_id": "TA0006",
    },
    # Un gros volume sortant ne dit pas par quel canal : on s'arrete a la
    # tactique plutot que d'affirmer une technique non verifiee.
    "data_exfiltration": {
        "id": "TA0010", "name": "Exfiltration (technique a confirmer)",
        "tactic": "Exfiltration", "tactic_id": "TA0010",
    },
}


def mitre_for(threat_type: str):
    """Retourne la correspondance ATT&CK (copie) ou None (anomalie, inconnu)."""
    entry = MITRE_ATTACK.get(threat_type)
    if not entry:
        return None
    result = dict(entry)
    path = "tactics" if result["id"].startswith("TA") else "techniques"
    result["url"] = f"https://attack.mitre.org/{path}/{result['id']}/"
    return result
