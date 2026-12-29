import json

from app.engine.ioc_extractor import extract_ioc
from app.schemas.alert import Alert
from app.schemas.engine_result import EngineResult
from app.tools.ioc_lookup import enrich_iocs

from .base_agent import BaseAgent


class ThreatintelligentAgent(BaseAgent):
    """Enrichit les IOC d'une alerte via la base Threat Intelligence locale."""

    system_prompt = (
        "Tu es un analyste Threat Intelligence SOC de niveau 1. "
        "Tu reçois une alerte réseau (adresses, ports, protocole IP où 6 = TCP, "
        "17 = UDP, 1 = ICMP) et la liste des IOC déjà enrichis à partir de la base "
        "locale (portée réseau privée/publique, réputation connue éventuelle, "
        "correspondance port/service). Appuie-toi UNIQUEMENT sur ces données : "
        "n'invente jamais de réputation externe, de CVE ou d'historique absent.\n"
        "Règles d'interprétation :\n"
        "- Si aucune IP n'est présente dans malicious_ips (reputation = 'unknown'), "
        "conserve 'unknown' comme threat_level et ne déclare pas l'IP malveillante.\n"
        "- Si une IP possède une entrée threat_intel, cite explicitement sa source, "
        "sa date (last_seen) et les types de menaces associés, tout en rappelant que "
        "ce signalement doit être corrélé avec le trafic observé.\n"
        "- Si les deux IP sont privées (is_private = true), indique qu'il s'agit d'un "
        "trafic interne (mouvement latéral, poste compromis ou test interne possible).\n"
        "Réponds en français, avec UNIQUEMENT un objet JSON de la forme :\n"
        '{"threat_level": "unknown|benign|suspicious|malicious", '
        '"summary": "2 à 3 phrases synthétisant le renseignement sur les IOC et le service ciblé", '
        '"findings": ["constats factuels citant IP, portée, port/service, source et date disponibles"], '
        '"confidence": "low|medium|high"}'
    )

    def enricheiocs(self, alert: Alert, engine: EngineResult) -> list[dict]:
        """Normalise et enrichit les IOC depuis EngineResult (ou Alert en repli)."""
        if engine.iocs:
            raw_iocs = [
                {"type": ioc.type, "value": ioc.value, "role": ioc.role}
                for ioc in engine.iocs
            ]
        else:
            raw_iocs = extract_ioc(alert)
        return enrich_iocs(raw_iocs)

    def run(self, context: dict) -> dict:
        alert: Alert = context["alert"]
        engine: EngineResult = context["engineResult"]

        enriched_iocs = self.enricheiocs(alert, engine)

        payload = {
            "alerte": {
                "id": alert.id,
                "timestamp": alert.timestamp,
                "srcIP": alert.srcIP,
                "srcPort": alert.srcPort,
                "dstIP": alert.dstIP,
                "dstPort": alert.dstPort,
                "protocol": alert.protocol,
            },
            "iocs_enrichis": enriched_iocs,
        }

        analysis = self.ask_json(json.dumps(payload, ensure_ascii=False, default=str))

        return {
            "enrichedIOCs": enriched_iocs,
            **analysis,
        }
