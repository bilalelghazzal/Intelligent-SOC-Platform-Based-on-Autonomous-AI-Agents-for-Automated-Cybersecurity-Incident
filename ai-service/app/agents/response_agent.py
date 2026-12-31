from app.rag.vector_store import search_playbook
from app.schemas.alert import Alert
from app.schemas.engine_result import EngineResult

from .base_agent import BaseAgent


class ResponseAgent(BaseAgent):
    """Recherche le playbook Markdown le plus pertinent via vector_store."""

    system_prompt = (
        "Tu es un assistant de réponse aux incidents SOC. "
        "Tu recommandes des actions à partir des playbooks sans les exécuter."
    )

    def run(self, context: dict) -> dict:
        alert: Alert = context["alert"]
        engine: EngineResult = context["engineResult"]
        investigation: dict = context.get("investigation") or {}

        if engine.falsePositive or engine.attackType == "BENIGN":
            return {
                "matchedPlaybook": None,
                "distance": None,
                "content": None,
                "note": "Alerte classée faux positif ou trafic bénin : aucun playbook requis.",
            }

        parts = [f"Playbook attaque {engine.attackType}", f"port {alert.dstPort}"]
        if investigation.get("summary"):
            parts.append(str(investigation["summary"]))

        results = search_playbook(" - ".join(parts), n=1)
        if not results:
            return {
                "matchedPlaybook": None,
                "distance": None,
                "content": None,
            }

        best = results[0]
        return {
            "matchedPlaybook": best["name"],
            "distance": round(best["distance"], 4),
            "content": best["content"],
        }
