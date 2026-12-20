"""Tests automatises du moteur de detection.  Lancer : python -m pytest tests -q"""
import logging
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
logging.disable(logging.CRITICAL)

import ai_engine.anomaly_detector as anomaly_detector  # noqa: E402
from ai_engine.risk_scorer import RiskScorer, classify_threat  # noqa: E402

NORMAL = dict(packet_count=50, total_bytes=5000, unique_ports=3, frequency=2,
              unique_dst_ips=2, syn_count=1)
PORT_SCAN = dict(packet_count=2000, total_bytes=120000, unique_ports=1000,
                 frequency=200, unique_dst_ips=1, syn_count=1990)
DDOS = dict(packet_count=50000, total_bytes=50_000_000, unique_ports=1,
            frequency=5000, unique_dst_ips=1, syn_count=49000)


@pytest.fixture(scope="module")
def detector(tmp_path_factory):
    anomaly_detector.MODEL_PATH = tmp_path_factory.mktemp("model") / "m.pkl"
    d = anomaly_detector.AnomalyDetector()
    d.train(n_samples=3000)
    return d


def score(detector, stats):
    pred = detector.predict({"ip": stats})["ip"]
    return pred, RiskScorer().calculate_risk("ip", pred)


def test_ai_score_uses_full_range(detector):
    """L'ancienne sigmoide bloquait le score IA entre ~0.38 et ~0.62."""
    normal, _ = score(detector, NORMAL)
    scan, _ = score(detector, PORT_SCAN)
    assert normal["risk_score"] < 0.3
    assert scan["risk_score"] > 0.9


def test_normal_traffic_is_low_risk(detector):
    _, risk = score(detector, NORMAL)
    assert risk["risk_level"] == "faible"


@pytest.mark.parametrize("stats", [PORT_SCAN, DDOS], ids=["port_scan", "ddos"])
def test_attacks_reach_critical(detector, stats):
    _, risk = score(detector, stats)
    assert risk["risk_level"] == "critique"


def test_threat_classification():
    assert classify_threat(PORT_SCAN, {}) == "port_scan"
    assert classify_threat(DDOS, {}) == "dos_attack"
    assert classify_threat(NORMAL, {}) == "unknown"


def test_calibration_survives_save_and_load(detector):
    reloaded = anomaly_detector.AnomalyDetector()
    assert reloaded.load_model()
    a = detector.predict({"ip": PORT_SCAN})["ip"]["risk_score"]
    b = reloaded.predict({"ip": PORT_SCAN})["ip"]["risk_score"]
    assert a == b


def test_false_positive_reduces_score(detector):
    pred = detector.predict({"ip": PORT_SCAN})["ip"]
    scorer = RiskScorer()
    before = scorer.calculate_risk("ip", pred)["combined_score"]
    scorer.record_false_positive("ip", before)
    after = scorer.calculate_risk("ip", pred)["combined_score"]
    assert after < before
