import os

from openai import OpenAI

from config import settings


class ManagingAgent:
    def __init__(self) -> None:
        self.api_key = settings.OPENAI_API_KEY or os.getenv("OPENAI_API_KEY", "")
        self.client = OpenAI(api_key=self.api_key) if self.api_key else None

    def _mock_plan(self, prompt: str) -> str:
        p = prompt.lower()
        if "balance" in p and "city" in p:
            return "SELECT name, city, balance FROM customers ORDER BY balance DESC LIMIT 5"
        if "ifsc" in p:
            return "SELECT name, ifsc FROM customers LIMIT 10"
        if "count" in p or "how many" in p:
            return "SELECT COUNT(*) AS total_customers FROM customers"
        return "SELECT id, name, city, balance FROM customers LIMIT 5"

    def plan_query(self, prompt: str) -> str:
        if not self.client:
            return self._mock_plan(prompt)

        system = (
            "You are a SQL planner for a read-only SQLite banking table named customers. "
            "Return one safe SELECT query only, no markdown, no explanation."
        )
        try:
            response = self.client.chat.completions.create(
                model=settings.LLM_MODEL,
                temperature=0,
                messages=[
                    {"role": "system", "content": system},
                    {"role": "user", "content": prompt},
                ],
            )
            sql = response.choices[0].message.content.strip()
            if not sql.lower().startswith("select"):
                return self._mock_plan(prompt)
            return sql
        except Exception:
            return self._mock_plan(prompt)
