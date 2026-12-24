from abc import ABC, abstractmethod
from app.llm.client import llm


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

    @abstractmethod
    def run(self, context: dict) -> dict:
        ...
        ...