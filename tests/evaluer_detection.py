"""Evalue la detection d'InfraSentinel CI sur les jeux de donnees etiquetes.

Usage :  python tests/evaluer_detection.py

Le script entraine le modele (donnees synthetiques, comme au demarrage de
l'agent), puis passe chaque echantillon de tests/data_normal_traffic.json et
tests/data_attack_traffic.json dans la meme chaine que l'agent :
Isolation Forest -> score de risque combine -> politique de blocage.

Il affiche, par type de trafic, la repartition faible / moyen / critique et
le pourcentage d'IP qui seraient bloquees automatiquement.

Limite a garder en tete : les donnees de test sont elles aussi generees
(tests/generate_test_data.py). Ces chiffres valident la logique du
prototype, pas ses performances sur un vrai reseau.
"""
import json
import logging
import sys
import tempfile
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))
logging.disable(logging.CRITICAL)

import ai_engine.anomaly_detector as anomaly_detector  # noqa: E402
from ai_engine.risk_scorer import RiskScorer, classify_threat  # noqa: E402
from config.settings import AUTO_BLOCK_CRITICAL, AUTO_BLOCK_MEDIUM  # noqa: E402

BLOCKABLE_MEDIUM = {"port_scan", "dos_attack"}


def would_block(level: str, threat: str) -> bool:
    """Reprend la politique de SecurityAgent._make_decision."""
    if level == "critique":
        return AUTO_BLOCK_CRITICAL
    if level == "moyen" and threat in BLOCKABLE_MEDIUM:
        return AUTO_BLOCK_MEDIUM
    return False


def evaluate():
    # Modele dans un dossier temporaire : ne touche pas au modele de l'agent
    anomaly_detector.MODEL_PATH = Path(tempfile.mkdtemp()) / "eval_model.pkl"
    detector = anomaly_detector.AnomalyDetector()
    detector.train()

    samples = []
    for row in json.loads((ROOT / "tests" / "data_normal_traffic.json").read_text()):
        samples.append(("normal", row))
    for row in json.loads((ROOT / "tests" / "data_attack_traffic.json").read_text()):
        samples.append((row["attack_type"], row))

    levels = defaultdict(Counter)
    blocked = Counter()
    totals = Counter()
    scorer = RiskScorer()
    for i, (label, row) in enumerate(samples):
        key = f"{row['ip_address']}#{i}"  # un historique par echantillon
        prediction = detector.predict({key: row})[key]
        risk = scorer.calculate_risk(key, prediction)
        threat = classify_threat(row, risk)
        levels[label][risk["risk_level"]] += 1
        totals[label] += 1
        if would_block(risk["risk_level"], threat):
            blocked[label] += 1
    return levels, blocked, totals


def main():
    levels, blocked, totals = evaluate()
    print(f"{'Trafic':<12}{'N':>6}{'faible':>9}{'moyen':>9}{'critique':>10}{'bloque':>9}")
    for label in ["normal", "port_scan", "dos_flood", "brute_force", "data_exfil"]:
        n = totals[label]
        if not n:
            continue
        pct = lambda c: f"{100 * c / n:.0f}%"  # noqa: E731
        print(
            f"{label:<12}{n:>6}{pct(levels[label]['faible']):>9}"
            f"{pct(levels[label]['moyen']):>9}{pct(levels[label]['critique']):>10}"
            f"{pct(blocked[label]):>9}"
        )
    attacks = [l for l in totals if l != "normal"]
    detected = sum(totals[l] - levels[l]["faible"] for l in attacks)
    n_attacks = sum(totals[l] for l in attacks)
    print()
    print(f"Attaques signalees (moyen ou critique) : {100 * detected / n_attacks:.0f}%")
    print(f"Attaques bloquees automatiquement     : {100 * sum(blocked[l] for l in attacks) / n_attacks:.0f}%")
    print(f"Trafic normal bloque (faux positifs)  : {100 * blocked['normal'] / totals['normal']:.1f}%")


if __name__ == "__main__":
    main()
