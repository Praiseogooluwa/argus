"""LLM client supporting Groq (default) and OpenRouter via a single OpenAI-compatible API."""

import os
from typing import Optional

from openai import OpenAI

GROQ_BASE_URL = "https://api.groq.com/openai/v1"
OPENROUTER_BASE_URL = "https://openrouter.ai/api/v1"


def get_provider() -> str:
    return os.getenv("LLM_PROVIDER", "groq").lower()


def has_llm_key() -> bool:
    if get_provider() == "openrouter":
        return bool(os.getenv("OPENROUTER_API_KEY"))
    return bool(os.getenv("GROQ_API_KEY"))


def get_client() -> OpenAI:
    provider = get_provider()
    if provider == "openrouter":
        api_key = os.getenv("OPENROUTER_API_KEY")
        base_url = OPENROUTER_BASE_URL
        key_name = "OPENROUTER_API_KEY"
    else:
        api_key = os.getenv("GROQ_API_KEY")
        base_url = GROQ_BASE_URL
        key_name = "GROQ_API_KEY"

    if not api_key:
        raise ValueError(
            f"{key_name} is not set. "
            "Copy .env.example to .env and add your key. "
            "Free Groq key: https://console.groq.com/keys (use LLM_PROVIDER=groq). "
            "Or OpenRouter: https://openrouter.ai/keys (use LLM_PROVIDER=openrouter)."
        )
    return OpenAI(base_url=base_url, api_key=api_key)


def call_llm(
    system_prompt: str,
    user_prompt: str,
    model: Optional[str] = None,
    temperature: float = 0.3,
    max_tokens: int = 4096,
) -> str:
    client = get_client()
    model = model or os.getenv("REPORTER_MODEL", "llama-3.3-70b-versatile")
    response = client.chat.completions.create(
        model=model,
        temperature=temperature,
        max_tokens=max_tokens,
        messages=[
            {"role": "system", "content": system_prompt},
            {"role": "user", "content": user_prompt},
        ],
    )
    return response.choices[0].message.content.strip()