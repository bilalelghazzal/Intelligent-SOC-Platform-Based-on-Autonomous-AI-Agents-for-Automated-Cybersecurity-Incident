import numpy as np


FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "ACK Flag Count",
    "Flow IAT Mean", "Flow IAT Std",
    "Packet Length Mean", "Packet Length Std",
    "Protocol", "Destination Port",
]

def extract_features(flow:dict)-> dict :
    output={}
    for name in FEATURES:
        value=float(flow[name])
        if np.isfinite(value)and value>=0:
            output[name]=value
        else:
            output[name]=0.0
    return output
    



