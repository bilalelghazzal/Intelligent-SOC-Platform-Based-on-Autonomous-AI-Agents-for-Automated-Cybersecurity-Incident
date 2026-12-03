"""
ai-service/ml/train_model.py   (version 2)

Entraîne le modèle d'Engine (Random Forest multi-classes sur label_family, 15 features).
  - Prédit la famille de trafic : BENIGN, DoS, DDoS, PortScan, BruteForce, WebAttack, ...
  - Le score d'attaque d'Engine = (1 - P(BENIGN)) * 100
  - falsePositive = score < seuil

Changements par rapport à la version 1 :
  - plafond séparé pour BENIGN (--cap-benign) : le modèle voit une proportion de trafic
    normal proche de la réalité, ce qui réduit les fausses alertes
  - class_weight désactivé par défaut (le plafonnement rééquilibre déjà les classes)
  - tableau du compromis précision/rappel pour plusieurs seuils, afin de choisir --threshold
  - option --perm : importance par permutation (plus fiable que l'importance native)

Entrée  : data/processed/cicids2017_clean.parquet  (produit par load_dataset.py)
Sorties : app/engine/models/rf_model.joblib        (modèle + features + classes + seuil)
          ml/reports/metrics.txt, confusion_matrix.csv, feature_importance.csv

Usage   : python train_model.py [--cap 60000] [--cap-benign 600000] [--trees 100]
                                [--threshold 30] [--class-weight none|balanced_subsample] [--perm]
"""
import argparse
from pathlib import Path

import joblib
import pandas as pd
from sklearn.ensemble import RandomForestClassifier
from sklearn.inspection import permutation_importance
from sklearn.metrics import classification_report, confusion_matrix
from sklearn.model_selection import train_test_split

AI_DIR = Path(__file__).resolve().parents[1]
ROOT = Path(__file__).resolve().parents[2]
DATA_FILE = ROOT / "data" / "processed" / "cicids2017_clean.parquet"
MODEL_DIR = AI_DIR / "app" / "engine" / "models"
REPORT_DIR = AI_DIR / "ml" / "reports"

# Les 15 features finales (choisies grâce à experiments.py) :
# 14 features de flux (sans FIN/RST, inutiles) + Destination Port.
# La liste est sauvegardée dans le .joblib pour que scorer.py la relise.
FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "ACK Flag Count",
    "Flow IAT Mean", "Flow IAT Std",
    "Packet Length Mean", "Packet Length Std",
    "Protocol", "Destination Port",
]
TARGET = "label_family"
MIN_ROWS = 10  # familles plus rares que ça : exclues (impossible de les évaluer)
SEED = 42
SWEEP_THRESHOLDS = (10, 20, 30, 40, 50, 60, 70, 80, 90)


def cap_classes(df: pd.DataFrame, cap: int, cap_benign: int) -> pd.DataFrame:
    """Plafonne chaque famille (BENIGN a son propre plafond, plus élevé)."""
    parts = []
    for family, g in df.groupby(TARGET):
        limit = cap_benign if family == "BENIGN" else cap
        parts.append(g.sample(min(len(g), limit), random_state=SEED))
    return pd.concat(parts).sample(frac=1, random_state=SEED)
    
def threshold_sweep(score, is_attack_true) -> pd.DataFrame:
    """Précision / rappel de la détection attaque-ou-non pour plusieurs seuils."""
    rows = []
    for t in SWEEP_THRESHOLDS:
        pred = score >= t
        tp = int((pred & is_attack_true).sum())
        fp = int((pred & ~is_attack_true).sum())
        fn = int((~pred & is_attack_true).sum())
        rows.append({
            "seuil": t,
            "precision": tp / (tp + fp) if tp + fp else 0.0,
            "rappel": tp / (tp + fn) if tp + fn else 0.0,
            "fausses_alertes": fp,
            "attaques_manquees": fn,
        })
    return pd.DataFrame(rows)


def main() -> None:
    #arguments de CLI 
    parser = argparse.ArgumentParser(description="Entraînement du modèle d'Engine")
    parser.add_argument("--cap", type=int, default=60_000, help="max de lignes par famille d'attaque")
    parser.add_argument("--cap-benign", type=int, default=600_000, help="max de lignes BENIGN")
    parser.add_argument("--trees", type=int, default=100, help="nombre d'arbres")
    parser.add_argument("--threshold", type=float, default=30.0, help="seuil de score (sous ce seuil = faux positif)")
    parser.add_argument("--class-weight", choices=["none", "balanced_subsample"], default="none")
    parser.add_argument("--perm", action="store_true", help="calcule l'importance par permutation")
    args = parser.parse_args()

    #lire fichier packets
    print(f"Lecture de {DATA_FILE}")
    df = pd.read_parquet(DATA_FILE, columns=FEATURES + [TARGET])

    #compter les lignes par famille et exclure les familles trop rares.
    counts = df[TARGET].value_counts()
    print("\nRépartition par famille :")
    print(counts.to_string())

    rare = counts[counts < MIN_ROWS].index.tolist()
    if rare:
        print(f"\nAttention : familles exclues (moins de {MIN_ROWS} lignes) : {rare}")
        df = df[~df[TARGET].isin(rare)]

    # Test séparé et NON plafonné : il reflète la vraie distribution du trafic
    train, test = train_test_split(df, test_size=0.2, stratify=df[TARGET], random_state=SEED)
    train = cap_classes(train, args.cap, args.cap_benign)
    benign_share = (train[TARGET] == "BENIGN").mean()
    print(f"\nEntraînement : {len(train):,} lignes (BENIGN : {benign_share:.0%}) | Test : {len(test):,} lignes")

    model = RandomForestClassifier(
        n_estimators=args.trees,
        max_depth=20,                      # limite la taille du fichier .joblib
        min_samples_leaf=2,
        class_weight=None if args.class_weight == "none" else args.class_weight,
        n_jobs=-1,
        random_state=SEED,
    )
    print("Entraînement en cours...")
    model.fit(train[FEATURES], train[TARGET])

    # --- Évaluation multi-classes ---
    y_true = test[TARGET]
    y_pred = model.predict(test[FEATURES])
    report = classification_report(y_true, y_pred, digits=3, zero_division=0)
    cm = pd.DataFrame(
        confusion_matrix(y_true, y_pred, labels=model.classes_),
        index=model.classes_, columns=model.classes_,
    )

    # --- Évaluation du score d'attaque (ce que verra OrchestratorAgent) ---
    benign_idx = list(model.classes_).index("BENIGN")
    score = (1 - model.predict_proba(test[FEATURES])[:, benign_idx]) * 100
    is_attack_true = (y_true != "BENIGN").to_numpy()
    bin_report = classification_report(
        is_attack_true, score >= args.threshold,
        target_names=["BENIGN", "ATTACK"], digits=3, zero_division=0,
    )
    sweep = threshold_sweep(score, is_attack_true)

    importance = (
        pd.Series(model.feature_importances_, index=FEATURES)
        .sort_values(ascending=False)
        .rename("importance")
    )

    text = (
        "=== Multi-classes (famille d'attaque) ===\n" + report +
        f"\n=== Binaire via le score (seuil {args.threshold}) ===\n" + bin_report +
        "\n=== Compromis selon le seuil (attaque ou non) ===\n" + sweep.round(3).to_string(index=False) +
        "\n\n=== Importance native des features ===\n" + importance.round(4).to_string() + "\n"
    )

    if args.perm:
        print("Calcul de l'importance par permutation...")
        sub = test.sample(min(30_000, len(test)), random_state=SEED)
        pi = permutation_importance(
            model, sub[FEATURES], sub[TARGET],
            n_repeats=3, random_state=SEED, n_jobs=-1, scoring="balanced_accuracy",
        )
        perm = pd.Series(pi.importances_mean, index=FEATURES).sort_values(ascending=False)
        REPORT_DIR.mkdir(parents=True, exist_ok=True)
        perm.rename("permutation_importance").to_csv(REPORT_DIR / "permutation_importance.csv")
        text += "\n=== Importance par permutation (baisse de balanced accuracy) ===\n" + perm.round(4).to_string() + "\n"

    print("\n" + text)

    REPORT_DIR.mkdir(parents=True, exist_ok=True)
    (REPORT_DIR / "metrics.txt").write_text(text, encoding="utf-8")
    cm.to_csv(REPORT_DIR / "confusion_matrix.csv")
    importance.to_csv(REPORT_DIR / "feature_importance.csv")

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    out = MODEL_DIR / "rf_model.joblib"
    joblib.dump(
        {
            "model": model,
            "features": FEATURES,
            "classes": list(model.classes_),
            "fp_threshold": args.threshold,
        },
        out,
        compress=3,
    )
    print(f"Modèle sauvegardé : {out} ({out.stat().st_size / 1e6:.1f} Mo)")
    print(f"Rapports : {REPORT_DIR}")


if __name__ == "__main__":
    main()