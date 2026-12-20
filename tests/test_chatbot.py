"""Le chatbot ne doit jamais planter, meme si Ollama n'est pas lance."""
import logging
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
logging.disable(logging.CRITICAL)

import chatbot.security_chatbot as sc  # noqa: E402


class FakeAgent:
    def get_stats(self):
        return {"incidents_detected": 1}

    def get_recent_decisions(self, n):
        return []

    def get_whitelist(self):
        return []

    def get_incident_logger(self):
        return None


def test_fallback_when_ollama_is_down(monkeypatch):
    # ports fermes : aucun LLM local ne repond
    monkeypatch.setattr(sc, "OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(sc, "LLAMACPP_URL", "http://127.0.0.1:9")
    bot = sc.SecurityChatbot(agent=FakeAgent())
    if not bot.is_local_llm:
        return  # fournisseur cloud configure dans .env : test non applicable
    assert bot.enable()
    assert bot.get_status()["cloud_enabled"] is False
    reply = bot.chat("Bonjour")
    assert reply["type"] in ("chat", "error") and reply["response"]


def test_offline_does_not_disable_local_llm(monkeypatch):
    monkeypatch.setattr(sc, "OLLAMA_URL", "http://127.0.0.1:9")
    monkeypatch.setattr(sc, "LLAMACPP_URL", "http://127.0.0.1:9")
    bot = sc.SecurityChatbot(agent=FakeAgent())
    if not bot.is_local_llm:
        return
    bot.enable()
    bot.cloud_available = True  # comme si Ollama repondait
    bot.set_cloud_enabled(False, "hors connexion")
    assert bot.cloud_runtime_enabled is True
