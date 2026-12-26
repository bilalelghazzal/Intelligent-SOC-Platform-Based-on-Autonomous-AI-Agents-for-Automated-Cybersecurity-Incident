from abc import ABC, abstractmethod
from app.llm.client import llm
import json
import re


class BaseAgent(ABC):
    system_prompt = ""

    def __init__(self):
        self.llm = llm

    def ask(self, user_prompt: str) -> str:
        messages = [
            ("system", self.system_prompt),
            ("human", user_prompt),
        ]

        response = self.llm.invoke(messages)  

        return response.content
    
    def ask_json(self, user_prompt: str) -> dict:
        text = self.ask(user_prompt)
        match = re.search(r"\{.*\}", text, re.DOTALL)
        if not match:
            raise ValueError(f"Réponse du LLM sans JSON : {text[:200]}")
        return json.loads(match.group(0))

    @abstractmethod
    def run(self, context: dict) -> dict:
        ...
        ...