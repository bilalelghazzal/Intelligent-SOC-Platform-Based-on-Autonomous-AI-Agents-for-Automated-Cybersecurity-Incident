"""
ai-service/ml/experiments.py

Compare plusieurs jeux de features et deux types de modèles, avec EXACTEMENT le même
découpage train/test que train_model.py (mêmes graines, mêmes plafonds), pour que les
résultats soient comparables entre eux.

Expériences :
  1. RF   8 features (tes features initiales)
  2. RF  16 features (référence = train_model.py)
  3. RF  14 features (sans RST et FIN, jugées inutiles)
  4. RF  16 features + Destination Port
  5. RF  14 features + Destination Port
  6. HGB 16 features   (HistGradientBoosting)
  7. HGB 16 features + Destination Port

Sortie : tableau comparatif affiché et sauvegardé dans ml/reports/experiments.csv et .txt

Usage   : python experiments.py [--trees 100] [--cap 60000] [--cap-benign 600000]
                                [--threshold 30] [--skip-hgb]
Test rapide : python experiments.py --trees 30 --cap-benign 100000
Remarque : le script doit rester dans le même dossier que train_model.py (il en importe des éléments).
"""
import argparse
import time

import numpy as np
import pandas as pd
from sklearn.ensemble import HistGradientBoostingClassifier, RandomForestClassifier
from sklearn.metrics import accuracy_score, f1_score
from sklearn.model_selection import train_test_split

from train_model import DATA_FILE, FEATURES, MIN_ROWS, REPORT_DIR, SEED, TARGET, cap_classes

DST_PORT = "Destination Port"
FEATURES_8 = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "Protocol",
]
# Les 16 features de départ (train_model.py utilise désormais la sélection finale à 15)
FEATURES_16 = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "FIN Flag Count", "RST Flag Count", "ACK Flag Count",
    "Flow IAT Mean", "Flow IAT Std",
    "Packet Length Mean", "Packet Length Std",
    "Protocol",
]
FEATURES_14 = [f for f in FEATURES_16 if f not in ("RST Flag Count", "FIN Flag Count")]

# (nom, features, type de modèle)
EXPERIMENTS = [
    ("RF   8 features (initiales)", FEATURES_8, "rf"),
    ("RF  16 features (référence)", FEATURES_16, "rf"),
    ("RF  14 features (sans RST/FIN)", FEATURES_14, "rf"),
    ("RF  16 + Destination Port", FEATURES_16 + [DST_PORT], "rf"),
    ("RF  14 + Destination Port", FEATURES_14 + [DST_PORT], "rf"),
    ("HGB 16 features", FEATURES_16, "hgb"),
    ("HGB 16 + Destination Port", FEATURES_16 + [DST_PORT], "hgb"),
]
MIN_SUPPORT = 100  # familles du test avec moins d'exemples : exclues du F1 macro (trop bruité)


def make_model(kind: str, trees: int):
    if kind == "rf":
        return RandomForestClassifier(
            n_estimators=trees, max_depth=20, min_samples_leaf=2, n_jobs=-1, random_state=SEED
        )
    return HistGradientBoostingClassifier(max_iter=trees * 2, learning_rate=0.1, random_state=SEED)


def evaluate(model, X_test, y_test, threshold: float, big_families: list[str]) -> dict:
    classes = list(model.classes_)
    pred = model.predict(X_test)
    proba = model.predict_proba(X_test)
    score = (1 - proba[:, classes.index("BENIGN")]) * 100

    is_attack = (y_test != "BENIGN").to_numpy()
    alert = score >= threshold
    tp = int((alert & is_attack).sum())
    fp = int((alert & ~is_attack).sum())
    fn = int((~alert & is_attack).sum())

    f1_by_family = dict(zip(classes, f1_score(y_test, pred, labels=classes, average=None, zero_division=0)))
    return {
        "exactitude": accuracy_score(y_test, pred),
        "F1_macro": float(np.mean([f1_by_family[c] for c in big_families if c in f1_by_family])),
        "F1_DoS": f1_by_family.get("DoS", np.nan),
        "F1_BruteForce": f1_by_family.get("BruteForce", np.nan),
        "F1_WebAttack": f1_by_family.get("WebAttack", np.nan),
        "F1_Bot": f1_by_family.get("Bot", np.nan),
        "precision_attaque": tp / (tp + fp) if tp + fp else 0.0,
        "rappel_attaque": tp / (tp + fn) if tp + fn else 0.0,
        "fausses_alertes": fp,
        "attaques_manquees": fn,
    }


def main() -> None:
    parser = argparse.ArgumentParser(description="Comparaison de features et de modèles")
    parser.add_argument("--trees", type=int, default=100, help="arbres RF (HGB : 2x ce nombre d'itérations)")
    parser.add_argument("--cap", type=int, default=60_000, help="max de lignes par famille d'attaque")
    parser.add_argument("--cap-benign", type=int, default=600_000, help="max de lignes BENIGN")
    parser.add_argument("--threshold", type=float, default=30.0, help="seuil de score pour les métriques binaires")
    parser.add_argument("--skip-hgb", action="store_true", help="ignore les expériences HistGradientBoosting")
    args = parser.parse_args()

    print(f"Lecture de {DATA_FILE}")
    columns = sorted(set(FEATURES_16 + [DST_PORT, TARGET]))
    df = pd.read_parquet(DATA_FILE, columns=columns)

    counts = df[TARGET].value_counts()
    rare = counts[counts < MIN_ROWS].index.tolist()
    if rare:
        print(f"Familles exclues (moins de {MIN_ROWS} lignes) : {rare}")
        df = df[~df[TARGET].isin(rare)]

    # Même découpage que train_model.py
    train, test = train_test_split(df, test_size=0.2, stratify=df[TARGET], random_state=SEED)
    train = cap_classes(train, args.cap, args.cap_benign)
    y_train, y_test = train[TARGET], test[TARGET]

    support = y_test.value_counts()
    big_families = support[support >= MIN_SUPPORT].index.tolist()
    print(f"Entraînement : {len(train):,} lignes | Test : {len(test):,} lignes")
    print(f"F1 macro calculé sur : {sorted(big_families)} (familles avec au moins {MIN_SUPPORT} exemples de test)\n")

    experiments = [e for e in EXPERIMENTS if not (args.skip_hgb and e[2] == "hgb")]
    rows = []
    for i, (name, feats, kind) in enumerate(experiments, start=1):
        print(f"[{i}/{len(experiments)}] {name} ...", flush=True)
        start = time.time()
        model = make_model(kind, args.trees)
        model.fit(train[feats], y_train)
        metrics = evaluate(model, test[feats], y_test, args.threshold, big_families)
        elapsed = time.time() - start
        rows.append({"experience": name, "nb_features": len(feats), **metrics, "temps_s": round(elapsed)})
        print(f"      exactitude {metrics['exactitude']:.3f} | F1 macro {metrics['F1_macro']:.3f} | {elapsed:.0f}s")

    result = pd.DataFrame(rows)
    table = result.round(3).to_string(index=False)
    best = result.loc[result["F1_macro"].idxmax(), "experience"]
    text = (
        f"=== Comparaison (seuil binaire = {args.threshold}) ===\n{table}\n\n"
        f"Meilleur F1 macro : {best}\n"
        f"(F1 macro calculé sans les familles de moins de {MIN_SUPPORT} exemples de test)\n"
    )
    print("\n" + text)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    result.to_csv(REPORT_DIR / "experiments.csv", index=False)
    (REPORT_DIR / "experiments.txt").write_text(text, encoding="utf-8")
    print(f"Rapports : {REPORT_DIR}")


if __name__ == "__main__":
    main()
