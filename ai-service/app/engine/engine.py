from app.schemas.alert import Alert


from .false_positive import is_false_positive
from .feature_extractor import extract_features
from .ioc_extractor import extract_ioc
from .scorer import calculate_score 

class Engine:
    def analyze(self, alert:Alert, flow:dict)->dict: 
        flow = {**flow, "Destination Port": alert.dstPort}
        features=extract_features(flow)
        result=calculate_score(features)
        false_positive=is_false_positive(result["score"],threshold=30)

        return {
            "iocs": extract_ioc(alert),
            "features": features,
            **result,                                                            # score, attackType, probabilities
            "attackType": "BENIGN" if false_positive else result["attackType"],
            "falsePositive": false_positive,
        }




