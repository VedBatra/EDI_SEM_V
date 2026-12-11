"""Thin local LLM client over Ollama's HTTP API (offline, no cloud calls).

If Ollama is not running, callers get `OllamaUnavailable` and must fall back
to deterministic analysis, marking llm_used=False. Never fabricate LLM output.
"""
from __future__ import annotations

import json
import logging

import httpx

from backend.config import get_settings

log = logging.getLogger(__name__)
settings = get_settings()


class OllamaUnavailable(RuntimeError):
    pass


def is_available() -> bool:
    try:
        r = httpx.get(f"{settings.ollama_base_url}/api/tags",
                      timeout=3.0, trust_env=False)
        return r.status_code == 200
    except Exception:
        return False


def list_models() -> list[str]:
    try:
        r = httpx.get(f"{settings.ollama_base_url}/api/tags",
                      timeout=3.0, trust_env=False)
        r.raise_for_status()
        return [m.get("name", "?") for m in r.json().get("models", [])]
    except Exception:
        return []


def generate(prompt: str, system: str | None = None,
             model: str | None = None,
             timeout: float | None = None) -> str:
    """Call /api/generate; returns the response text or raises."""
    payload = {
        "model": model or settings.ollama_model,
        "prompt": prompt,
        "stream": False,
        "options": {"temperature": 0.2, "num_predict": 512},
    }
    if system:
        payload["system"] = system
    try:
        r = httpx.post(f"{settings.ollama_base_url}/api/generate",
                       json=payload,
                       timeout=timeout or settings.ollama_timeout_seconds,
                       trust_env=False)
        r.raise_for_status()
        data = r.json()
        text = data.get("response", "").strip()
        if not text:
            raise OllamaUnavailable("empty response from Ollama")
        return text
    except (httpx.HTTPError, json.JSONDecodeError) as exc:
        raise OllamaUnavailable(f"Ollama call failed: {exc}") from exc
