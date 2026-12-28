from app.llm.client import llm

print(llm.invoke("Réponds en une phrase : qu'est-ce qu'une attaque DoS ?").content)