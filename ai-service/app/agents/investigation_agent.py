import json
from .base_agent import BaseAgent
from app.schemas.alert import Alert
from app.schemas.engine_result import EngineResult

"""
Examiner les événements et logs, corréler les éléments et 
expliquer ce qui s'est passé dans l'environnement surveillé.
"""

class InvestigationAgent(BaseAgent):
    system_prompt=(
        "Tu es un analyste SOC de niveau 1. Tu reçois une alerte réseau et le résultat d'un "
        "moteur de détection (score de 0 à 100, famille d'attaque probable, probabilités, "
        "caractéristiques statistiques du flux). Analyse l'alerte uniquement à partir de ces "
        "données, sans inventer d'information. Réponds en français, avec UNIQUEMENT un objet "
        "Le protocole est donné par son numéro IP (6 = TCP, 17 = UDP, 1 = ICMP)"
        "JSON de la forme :\n"
        '{"summary": "2 à 3 phrases", "severity": "low|medium|high|critical", '
        '"evidence": ["éléments chiffrés qui justifient la détection"], '
        '"confidence": "low|medium|high"}'
    )

    def run(self,context:dict) -> dict:
        alert: Alert = context["alert"]
        engine: EngineResult = context["engineResult"]

        top = sorted(engine.probabilities.items(), key=lambda kv: kv[1], reverse=True)[:3]
        data = {
            "alerte": {
                "ip_source": alert.srcIP,
                "port_source": alert.srcPort,
                "ip_destination": alert.dstIP,
                "port_destination": alert.dstPort,
                "protocole": alert.protocol,
            },
            "moteur": {
                "score": engine.score,
                "famille_probable": engine.attackType,
                "probabilites_top3": {name: round(p, 3) for name, p in top},
                "caracteristiques_du_flux": engine.features,
            },
        }
        return self.ask_json(json.dumps(data, ensure_ascii=False))