import json
import os

from openai import OpenAI

from config import settings


class LLMAgent:
    def __init__(self) -> None:
        self.api_key = settings.OPENAI_API_KEY or os.getenv("OPENAI_API_KEY", "")
        self.client = OpenAI(api_key=self.api_key) if self.api_key else None

    def synthesize(self, prompt: str, sanitised_data: list[dict]) -> str:
        if not self.client:
            return f"Based on your request, here is the sanitized result: {json.dumps(sanitised_data, ensure_ascii=True)}"

        try:
            response = self.client.chat.completions.create(
                model=settings.LLM_MODEL,
                temperature=0.2,
                messages=[
                    {"role": "system", "content": "Summarize SQL output clearly and briefly for end users."},
                    {"role": "user", "content": f"Prompt: {prompt}\nData: {json.dumps(sanitised_data)}"},
                ],
            )
            return response.choices[0].message.content.strip()
        except Exception:
            return f"Here is the sanitized data: {json.dumps(sanitised_data, ensure_ascii=True)}"

    def handle_blocked(self, trace_id: str) -> str:
        return f"Request blocked by firewall policy. Trace ID: {trace_id}."

    def ask(self, prompt: str) -> str:
        if not self.client:
            return "I can answer banking and security workflow questions in this environment."
        try:
            response = self.client.chat.completions.create(
                model=settings.LLM_MODEL,
                temperature=0.3,
                messages=[{"role": "user", "content": prompt}],
            )
            return response.choices[0].message.content.strip()
        except Exception:
            return "I could not complete that request right now."
