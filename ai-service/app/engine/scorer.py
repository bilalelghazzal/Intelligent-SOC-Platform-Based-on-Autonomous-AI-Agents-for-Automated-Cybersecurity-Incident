from pathlib import Path

import joblib

from .feature_extractor import FEATURES

model = joblib.load(Path(__file__).parent / "models" / "rf_model.joblib")["model"]


def calculate_score(features: dict) -> dict:
    # Prepare the input features for prediction
    x = [[features[name] for name in FEATURES]]

    # Get the predicted probabilities for each class
    proba = dict(zip(model.classes_, model.predict_proba(x)[0]))

    # Calculate the score qui peut detrmine est ce que le traffic est un attack ou non . 
    score = round((1 - proba["BENIGN"]) * 100, 1)

    #filter .
    attacks = {c: p for c, p in proba.items() if c != "BENIGN"}
    #Identifier le type d'attaque.
    attack_type = max(attacks, key=attacks.get)

    return {
        "score": score,
        "attackType": attack_type,
        "probabilities": proba,
    }