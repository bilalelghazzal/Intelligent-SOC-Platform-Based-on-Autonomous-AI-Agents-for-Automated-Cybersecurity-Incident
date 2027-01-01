from langchain_groq import ChatGroq

from app.core.config import GROQ_MODEL

llm = ChatGroq(
    model=GROQ_MODEL,
    temperature=0,
    max_retries=3,
    reasoning_effort="low",
)
