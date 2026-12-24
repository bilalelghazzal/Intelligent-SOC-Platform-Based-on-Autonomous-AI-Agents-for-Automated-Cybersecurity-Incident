from app.agents.investigation_agent import InvestigationAgent


context = {
    "alert": {
        "id": "192.168.10.50-172.16.0.1-80-51234-6",
        "timestamp": "2017-07-05T10:42:11",
        "srcIP": "172.16.0.1",
        "srcPort": 51234,
        "dstIP": "192.168.10.50",
        "dstPort": 80,
        "protocol": 6,
    },

    "engineResult": {
        "score": 97.4,
        "attackType": "DoS",

        "probabilities": {
            "BENIGN": 0.026,
            "DoS": 0.93,
            "DDoS": 0.03,
            "PortScan": 0.01,
            "Bot": 0.0,
        },

        "features": {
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
    },
}


if __name__ == "__main__":

    agent = InvestigationAgent()

    result = agent.run(context)

    print("\n========== INVESTIGATION RESULT ==========\n")
    print(result["investigation"])