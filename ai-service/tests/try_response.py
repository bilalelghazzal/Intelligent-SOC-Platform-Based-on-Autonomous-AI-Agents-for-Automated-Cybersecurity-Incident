import json

from app.agents.response_agent import ResponseAgent
from app.rag.vector_store import index_playbooks
from app.schemas.alert import Alert
from app.schemas.engine_result import EngineResult

SAMPLES = [
    ("DoS", 80, "Trafic HTTP massif avec flags SYN répétés depuis une seule IP source."),
    ("PortScan", 1233, "Multiples connexions très courtes vers différents ports."),
    ("BruteForce", 22, "Tentatives répétées de connexion SSH sur le port 22."),
    ("Bot", 8080, "Connexions périodiques vers un serveur C2 externe sur le port 8080."),
]


if __name__ == "__main__":
    print("Playbooks indexés :", index_playbooks())
    agent = ResponseAgent()

    for attack_type, dst_port, summary in SAMPLES:
        context = {
            "alert": Alert(
                id=f"test-{attack_type.lower()}",
                timestamp="2017-07-07T10:00:00",
                srcIP="172.16.0.1",
                srcPort=51234,
                dstIP="192.168.10.50",
                dstPort=dst_port,
                protocol=6,
            ),
            "engineResult": EngineResult(
                iocs=[],
                features={"Destination Port": dst_port},
                score=92.0,
                falsePositive=False,
                attackType=attack_type,
                probabilities={"BENIGN": 0.08, attack_type: 0.92},
            ),
            "investigation": {"summary": summary},
        }

        result = agent.run(context)
        print(f"\n=== {attack_type} (port {dst_port}) ===")
        print(
            json.dumps(
                {
                    "matchedPlaybook": result["matchedPlaybook"],
                    "distance": result["distance"],
                },
                ensure_ascii=False,
            )
        )
        if result["content"]:
            print(result["content"])
