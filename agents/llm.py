#!/usr/bin/env python3
"""
LLM client
==========
One small interface for the agents that write text (the Analyst and the
Briefer), with three backends:

- anthropic  Claude through the official Anthropic SDK (hosted)
- ollama     a local model through Ollama (free, private, slower)
- none       no model; callers fall back to plain templates

LLM_PROVIDER=auto (the default) picks Claude when Anthropic credentials are
set in the environment, otherwise Ollama when it is running, otherwise none.
A failed call returns None, so the pipeline never stops because of the AI.
"""

import os
import sys
import time

import requests

import settings
import runlog


class LLMClient:
    def __init__(self, provider=None):
        self.provider = (provider or settings.LLM_PROVIDER or "auto").lower()
        if self.provider == "auto":
            self.provider = self._detect()
        self._anthropic = None

    # ── provider choice ───────────────────────────────────────────────────
    @staticmethod
    def _anthropic_credentials_present():
        return any(os.getenv(k) for k in ("ANTHROPIC_API_KEY", "ANTHROPIC_AUTH_TOKEN", "ANTHROPIC_PROFILE"))

    @staticmethod
    def _ollama_running():
        try:
            return requests.get(f"{settings.OLLAMA_URL}/api/tags", timeout=2).status_code == 200
        except Exception:
            return False

    def _detect(self):
        if self._anthropic_credentials_present():
            try:
                import anthropic  # noqa: F401
                return "anthropic"
            except ImportError:
                pass
        if self._ollama_running():
            return "ollama"
        return "none"

    @property
    def available(self):
        return self.provider in ("anthropic", "ollama")

    @property
    def model_name(self):
        return {"anthropic": settings.ANTHROPIC_MODEL, "ollama": settings.OLLAMA_MODEL}.get(self.provider, "none")

    # ── generation ────────────────────────────────────────────────────────
    def generate(self, prompt, system=None, max_tokens=2000):
        """Return the model's text, or None if no model is available or the call failed.

        Every call is written to the run log with the agent that made it.
        """
        self.last_error = None
        started, text = time.time(), None
        try:
            if self.provider == "anthropic":
                text = self._generate_anthropic(prompt, system, max_tokens)
            elif self.provider == "ollama":
                text = self._generate_ollama(prompt, system, max_tokens)
            else:
                return None
        except Exception as e:  # never let the AI step stop the pipeline
            self.last_error = str(e)[:200]
        caller = sys._getframe(1).f_globals.get("__name__", "unknown")
        runlog.log_llm_call(caller, self.provider, self.model_name, prompt, system, text,
                            self.last_error, time.time() - started)
        return text

    def _generate_anthropic(self, prompt, system, max_tokens):
        import anthropic

        if self._anthropic is None:
            self._anthropic = anthropic.Anthropic()   # reads ANTHROPIC_API_KEY or an `ant auth login` profile
        kwargs = dict(
            model=settings.ANTHROPIC_MODEL,
            max_tokens=max_tokens,
            messages=[{"role": "user", "content": prompt}],
            output_config={"effort": settings.ANTHROPIC_EFFORT},
            # If a safety classifier declines, the API retries on a fallback model in the same call
            betas=["server-side-fallback-2026-07-01"],
            fallbacks="default",
        )
        if system:
            kwargs["system"] = system
        response = self._anthropic.beta.messages.create(**kwargs)
        if response.stop_reason == "refusal":
            self.last_error = "model declined the request"
            return None
        text = "".join(b.text for b in response.content if b.type == "text").strip()
        return text or None

    def _generate_ollama(self, prompt, system, max_tokens):
        body = {
            "model": settings.OLLAMA_MODEL,
            "prompt": prompt,
            "stream": False,
            "options": {"temperature": 0.2, "num_predict": max_tokens},
        }
        if system:
            body["system"] = system
        r = requests.post(f"{settings.OLLAMA_URL}/api/generate", json=body, timeout=180)
        if r.status_code != 200:
            self.last_error = f"Ollama returned {r.status_code}"
            return None
        return (r.json().get("response") or "").strip() or None
