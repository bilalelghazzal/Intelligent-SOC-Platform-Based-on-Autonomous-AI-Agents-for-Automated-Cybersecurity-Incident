import json

from app.agents.ThreatintelligentAgent import ThreatintelligentAgent
from app.schemas.alert import Alert
from app.schemas.engine_result import EngineResult, IOC

# Scénario 1 : IP privée connue dans la base TI locale (172.16.0.1 -> 192.168.10.50:80)
context_private_known = {
    "alert": Alert(
        id="test-ti-1",
        timestamp="2017-07-05T10:42:11",
        srcIP="172.16.0.1",
        srcPort=51234,
        dstIP="192.168.10.50",
        dstPort=80,
        protocol=6,
    ),
    "engineResult": EngineResult(
        iocs=[
            IOC(type="ip", value="172.16.0.1", role="source"),
            IOC(type="ip", value="192.168.10.50", role="destination"),
            IOC(type="port", value=80, role="target_service"),
        ],
        features={"Flow Duration": 1200, "Destination Port": 80},
        score=97.4,
        falsePositive=False,
        attackType="DoS",
        probabilities={"BENIGN": 0.026, "DoS": 0.94, "DDoS": 0.034},
    ),
}

# Scénario 2 : IP publique C2 connue dans la base TI locale (192.168.10.8 -> 205.174.165.73:444)
context_public_known = {
    "alert": Alert(
        id="test-ti-2",
        timestamp="2017-07-06T03:19:00",
        srcIP="192.168.10.8",
        srcPort=1260,
        dstIP="205.174.165.73",
        dstPort=444,
        protocol=6,
    ),
    "engineResult": EngineResult(
        iocs=[
            IOC(type="ip", value="192.168.10.8", role="source"),
            IOC(type="ip", value="205.174.165.73", role="destination"),
            IOC(type="port", value=444, role="target_service"),
        ],
        features={"Flow Duration": 101086104, "Destination Port": 444},
        score=85.0,
        falsePositive=False,
        attackType="Infiltration",
        probabilities={"BENIGN": 0.15, "Infiltration": 0.85},
    ),
}

# Scénario 3 : IP privées inconnues de la base locale (doit rester "unknown")
context_unknown = {
    "alert": Alert(
        id="test-ti-3",
        timestamp="2017-07-07T11:00:00",
        srcIP="192.168.10.14",
        srcPort=52001,
        dstIP="192.168.10.99",
        dstPort=4444,
        protocol=6,
    ),
    "engineResult": EngineResult(
        iocs=[],
        features={"Flow Duration": 500, "Destination Port": 4444},
        score=65.0,
        falsePositive=False,
        attackType="PortScan",
        probabilities={"BENIGN": 0.35, "PortScan": 0.65},
    ),
}


if __name__ == "__main__":
    agent = ThreatintelligentAgent()

    print("=== SCÉNARIO 1 : IP privée malveillante connue ===")
    print(json.dumps(agent.run(context_private_known), indent=2, ensure_ascii=False))

    print("\n=== SCÉNARIO 2 : IP publique C2 connue ===")
    print(json.dumps(agent.run(context_public_known), indent=2, ensure_ascii=False))

    print("\n=== SCÉNARIO 3 : IOC inconnus de la base locale ===")
    print(json.dumps(agent.run(context_unknown), indent=2, ensure_ascii=False))
