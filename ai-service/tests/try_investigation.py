import json

from app.agents.investigation_agent import InvestigationAgent
from app.schemas.alert import Alert as alert
from app.schemas.engine_result import EngineResult as engineresult

# Valeurs INVENTÉES pour l'exemple (une attaque DoS probable)
context = {
    "alert": alert(
        id="test-flow-1", timestamp="2017-07-05T10:42:11",
        srcIP="172.16.0.1", srcPort=51234,
        dstIP="192.168.10.50", dstPort=80, protocol=6,
    ),
    "engineResult": engineresult(
        iocs=[],
        features={
            "Flow Duration": 1200,
            "Total Fwd Packets": 3,
            "Total Backward Packets": 0,
            "Total Length of Fwd Packets": 180,
            "Total Length of Bwd Packets": 0,
            "Flow Bytes/s": 150000,
            "Flow Packets/s": 2500,
            "SYN Flag Count": 3,
            "ACK Flag Count": 0,
            "Flow IAT Mean": 400,
            "Flow IAT Std": 20,
            "Packet Length Mean": 60,
            "Packet Length Std": 0,
            "Protocol": 6,
            "Destination Port": 80,
        },
        score=97.4, falsePositive=False, attackType="DoS",
        probabilities={"BENIGN": 0.026, "DoS": 0.94, "DDoS": 0.03, "BruteForce": 0.004},
    ),
}

result = InvestigationAgent().run(context)
print(json.dumps(result, indent=2, ensure_ascii=False))