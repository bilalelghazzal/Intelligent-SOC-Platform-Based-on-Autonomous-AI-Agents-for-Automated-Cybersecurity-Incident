from abc import ABC, abstractmethod
from app.llm.client import llm 


#llm is the grop llm from llm/client.py
#each agent will herite from the base agent

# à concevoir après .......
class BaseAgent(ABC):
    system_prompt = ""

    def __init__(self):
        self.llm = llm

    def ask(self, user_prompt: str) -> str:
        messages = [("system", self.system_prompt), ("human", user_prompt)]
        return self.llm.invoke(messages).content

    @abstractmethod
    def run(self, context: dict) -> dict:
        ...