"""Mode demonstration : rejoue un scenario d'attaques sans capture reseau.

Active avec CAPTURE_MODE=demo dans le fichier .env.

Pourquoi : la capture reelle demande Npcap (Windows) ou les droits root
(Linux) et du trafic d'attaque. Pour une presentation, ce mode rejoue des
echantillons etiquetes de tests/data_*.json dans la meme chaine que le
trafic reel : Isolation Forest -> score de risque -> decision -> blocage
(simule) -> journalisation -> dashboard.

Scenario (une etape toutes les DEMO_STEP_SECONDS secondes, puis en boucle) :
    trafic normal -> scan de ports -> trafic normal -> brute force
    -> DoS -> exfiltration de donnees

Les attaquants utilisent les plages d'adresses reservees a la documentation
(RFC 5737 : 198.51.100.0/24, 203.0.113.0/24) pour ne viser personne de reel.
"""
import json
import logging
import os
import random
import threading
import time
from pathlib import Path

logger = logging.getLogger(__name__)

DATA_DIR = Path(__file__).resolve().parent.parent / "tests"
DEMO_STEP_SECONDS = int(os.getenv("DEMO_STEP_SECONDS", 15))

SCENARIO = [None, "port_scan", None, "brute_force", "dos_flood", "data_exfil"]
SCENARIO_LABELS = {
    None: "trafic normal",
    "port_scan": "scan de ports",
    "brute_force": "brute force",
    "dos_flood": "deni de service (DoS)",
    "data_exfil": "exfiltration de donnees",
}


# Localisations fictives des attaquants de demonstration : les adresses
# RFC 5737 ne sont pas geolocalisables. Clairement marquees "(demo)".
DEMO_LOCATIONS = [
    {"city": "Lagos", "country": "Nigeria (demo)", "country_code": "NG", "continent": "Afrique", "lat": 6.5244, "lon": 3.3792},
    {"city": "Moscou", "country": "Russie (demo)", "country_code": "RU", "continent": "Europe", "lat": 55.7558, "lon": 37.6173},
    {"city": "Sao Paulo", "country": "Bresil (demo)", "country_code": "BR", "continent": "Amerique du Sud", "lat": -23.5505, "lon": -46.6333},
    {"city": "Pekin", "country": "Chine (demo)", "country_code": "CN", "continent": "Asie", "lat": 39.9042, "lon": 116.4074},
    {"city": "Amsterdam", "country": "Pays-Bas (demo)", "country_code": "NL", "continent": "Europe", "lat": 52.3676, "lon": 4.9041},
    {"city": "Accra", "country": "Ghana (demo)", "country_code": "GH", "continent": "Afrique", "lat": 5.6037, "lon": -0.1870},
    {"city": "Ashburn", "country": "Etats-Unis (demo)", "country_code": "US", "continent": "Amerique du Nord", "lat": 39.0438, "lon": -77.4874},
]
DEMO_NETWORKS = ("198.51.100.", "203.0.113.")


def demo_geolocation(ip: str):
    """Position fictive (stable) pour une IP d'attaquant de demonstration."""
    if not ip or not ip.startswith(DEMO_NETWORKS):
        return None
    try:
        n = int(ip.rsplit(".", 1)[1])
    except ValueError:
        return None
    return dict(DEMO_LOCATIONS[n % len(DEMO_LOCATIONS)])


def _load(name):
    try:
        return json.loads((DATA_DIR / name).read_text(encoding="utf-8"))
    except (OSError, ValueError) as e:
        logger.error(f"Demo: impossible de lire {name}: {e}")
        return []


class DemoAggregator:
    """Meme interface que capture.sniffer.TrafficAggregator."""

    NORMAL_HOSTS = 6

    def __init__(self, step_seconds=DEMO_STEP_SECONDS):
        self.step_seconds = max(step_seconds, 1)
        self._start = time.time()
        self._rng = random.Random(42)
        self._normal = _load("data_normal_traffic.json")
        attacks = _load("data_attack_traffic.json")
        self._attacks = {}
        for row in attacks:
            self._attacks.setdefault(row.get("attack_type"), []).append(row)
        self._lock = threading.Lock()
        self._cache_step = None
        self._cache = {}

    def _current_step(self):
        return int((time.time() - self._start) // self.step_seconds)

    def current_phase(self):
        step = self._current_step()
        return SCENARIO_LABELS[SCENARIO[step % len(SCENARIO)]]

    @staticmethod
    def _to_stats(row, now):
        stats = {k: row[k] for k in (
            "packet_count", "total_bytes", "unique_ports", "frequency",
            "unique_dst_ips", "syn_count",
        )}
        stats["protocols"] = list(row.get("protocols", ["TCP"]))
        stats["ports"] = []
        stats["first_seen"] = now - 10
        stats["last_seen"] = now
        return stats

    def _build(self, step):
        now = time.time()
        result = {}
        if self._normal:
            for i, row in enumerate(self._rng.sample(self._normal, min(self.NORMAL_HOSTS, len(self._normal)))):
                result[f"192.168.1.{20 + i}"] = self._to_stats(row, now)

        attack_type = SCENARIO[step % len(SCENARIO)]
        if attack_type and self._attacks.get(attack_type):
            row = self._rng.choice(self._attacks[attack_type])
            # Une nouvelle IP d'attaquant par etape (les IP deja bloquees sont ignorees par l'agent)
            n = step % 250
            prefix = "203.0.113" if n % 2 else "198.51.100"
            ip = f"{prefix}.{n + 1}"
            result[ip] = self._to_stats(row, now)
            logger.warning(f"[DEMO] Etape {step}: {SCENARIO_LABELS[attack_type]} simule depuis {ip}")
        else:
            logger.info(f"[DEMO] Etape {step}: trafic normal uniquement")
        return result

    def get_aggregated(self):
        with self._lock:
            step = self._current_step()
            if step != self._cache_step:
                self._cache = self._build(step)
                self._cache_step = step
            return {ip: dict(s) for ip, s in self._cache.items()}

    def reset_old(self, max_age=None):
        """Rien a nettoyer : chaque etape remplace la precedente."""


class DemoSniffer:
    """Remplace capture.sniffer.NetworkSniffer en mode demonstration."""

    def __init__(self, step_seconds=DEMO_STEP_SECONDS):
        self.interface = "demo (rejeu de scenario)"
        self.filter = ""
        self.packet_callback = None
        self.aggregator = DemoAggregator(step_seconds)
        self._running = False
        self._start_time = None

    def start(self):
        self._running = True
        self._start_time = time.time()
        logger.warning(
            "MODE DEMO actif : aucun paquet reel n'est capture, "
            "un scenario d'attaques est rejoue."
        )

    def stop(self):
        self._running = False

    def get_stats(self):
        elapsed = time.time() - self._start_time if self._start_time else 0
        packets = sum(s["packet_count"] for s in self.aggregator.get_aggregated().values())
        return {
            "interface": self.interface,
            "packets_captured": packets,
            "elapsed_seconds": round(elapsed, 2),
            "packets_per_second": 0,
            "running": self._running,
            "demo": True,
            "demo_phase": self.aggregator.current_phase(),
        }
