"""
ai-service/ml/load_dataset.py

Charge les CSV CICIDS2017 (variante GeneratedLabelledFlows), les nettoie et produit :
  - data/processed/cicids2017_clean.parquet : jeu complet pour l'entraînement
  - data/samples/sample_alerts.csv          : petit échantillon équilibré pour tests/démo

Dépendances : pip install pandas numpy pyarrow
Usage       : python ml/load_dataset.py [--input CSV_OU_DOSSIER]   (depuis ai-service/)
"""
import argparse
from pathlib import Path

import numpy as np
import pandas as pd

# ai-service/ml/load_dataset.py -> racine du projet = parents[2]
ROOT = Path(__file__).resolve().parents[2]
DEFAULT_INPUT = Path(r"C:\Users\exe\Desktop\PFE\TrafficLabelling")  # CSV hors du projet (projet léger)
OUT_DIR = ROOT / "data" / "processed"
SAMPLE_DIR = ROOT / "data" / "samples"

# Champs de la classe Alert
ALERT_COLS = [
    "Flow ID", "Source IP", "Source Port",
    "Destination IP", "Destination Port", "Protocol", "Timestamp",
]

# Les 16 features de Engine.features (doit rester identique à feature_extractor.py)
FEATURES = [
    "Flow Duration", "Total Fwd Packets", "Total Backward Packets",
    "Total Length of Fwd Packets", "Total Length of Bwd Packets",
    "Flow Bytes/s", "Flow Packets/s",
    "SYN Flag Count", "FIN Flag Count", "RST Flag Count", "ACK Flag Count",
    "Flow IAT Mean", "Flow IAT Std",
    "Packet Length Mean", "Packet Length Std",
    "Protocol",
]

# "Protocol" est à la fois dans Alert et dans les features : on le garde une seule fois
KEEP = list(dict.fromkeys(ALERT_COLS + FEATURES + ["Label"]))
TEXT_COLS = {"Flow ID", "Source IP", "Destination IP", "Timestamp", "Label"}
NUMERIC_COLS = [c for c in KEEP if c not in TEXT_COLS]


def label_family(label: str) -> str:
    """Regroupe les étiquettes détaillées en familles d'attaques."""
    l = label.lower()
    if l == "benign":
        return "BENIGN"
    if l.startswith("ddos"):
        return "DDoS"
    if l.startswith("dos"):
        return "DoS"
    if l == "portscan":
        return "PortScan"
    if "patator" in l:
        return "BruteForce"
    if l.startswith("web attack"):
        return "WebAttack"
    if l == "bot":
        return "Bot"
    if l == "infiltration":
        return "Infiltration"
    if l == "heartbleed":
        return "Heartbleed"
    return "Other"


def read_one(path: Path) -> pd.DataFrame:
    """Lit un CSV en ne gardant que les colonnes utiles (économise la mémoire)."""
    wanted = set(KEEP)
    for encoding in ("utf-8", "cp1252"):  # certains fichiers ne sont pas en UTF-8
        try:
            df = pd.read_csv(
                path,
                encoding=encoding,
                usecols=lambda c: c.strip() in wanted,  # les noms ont parfois des espaces
                low_memory=False,
            )
            df.columns = df.columns.str.strip() 
            return df
        except UnicodeDecodeError:
            continue
    raise RuntimeError(f"Impossible de lire {path.name} (encodage)")


def load_and_clean(input_path: Path) -> pd.DataFrame:
    if input_path.is_dir():
        files = sorted(input_path.glob("*.csv"))
    else:
        files = [input_path]
    if not files or not all(f.exists() for f in files):
        raise FileNotFoundError(f"CSV introuvable : {input_path}")
        
    # Lecture et concatenate.    
    frames = []
    for f in files:
        part = read_one(f)
        print(f"  {f.name}: {len(part):,} lignes")
        frames.append(part)
    df = pd.concat(frames, ignore_index=True)

    #verifier les colonnes 
    missing = [c for c in KEEP if c not in df.columns]
    if missing:
        raise KeyError(f"Colonnes absentes du CSV : {missing}")
    n0 = len(df)
    print(f"Total brut : {n0:,} lignes")

    # Valeurs infinies -> NaN (surtout Flow Bytes/s et Flow Packets/s)
    df = df.replace([np.inf, -np.inf], np.nan)

    # Types
    for col in NUMERIC_COLS:
        df[col] = pd.to_numeric(df[col], errors="coerce")
    # Format jour/mois/année dans CICIDS2017 : à vérifier sur ton fichier
    df["Timestamp"] = pd.to_datetime(df["Timestamp"], dayfirst=True, errors="coerce")

    # Lignes incomplètes, doublons, valeurs négatives impossibles
    df = df.dropna()
    n1 = len(df)
    df = df.drop_duplicates()
    n2 = len(df)
    df = df[(df[FEATURES] >= 0).all(axis=1)]
    n3 = len(df)
    print(f"Supprimées : {n0 - n1:,} incomplètes, {n1 - n2:,} doublons, {n2 - n3:,} négatives")

    # Étiquettes : nettoyage de l'encodage + famille + indicateur binaire
    df["Label"] = (
        df["Label"].astype(str).str.strip().str.replace(r"[\u2013\ufffd\x96]", "-", regex=True)
    )
    df["label_family"] = df["Label"].map(label_family)
    df["is_attack"] = (df["Label"].str.lower() != "benign").astype("int8")

    # Types compacts
    for col in ("Source Port", "Destination Port", "Protocol"):
        df[col] = df[col].astype("int32")
    float_cols = [c for c in FEATURES if c != "Protocol"]
    df[float_cols] = df[float_cols].astype("float32")

    return df.reset_index(drop=True)


def make_sample(df: pd.DataFrame, per_family: int = 40) -> pd.DataFrame:
    """Échantillon équilibré : jusqu'à `per_family` lignes par famille."""
    parts = [g.sample(min(len(g), per_family), random_state=42) for _, g in df.groupby("label_family")]
    return pd.concat(parts).sample(frac=1, random_state=42).reset_index(drop=True)


def main() -> None:
    parser = argparse.ArgumentParser(description="Nettoyage de CICIDS2017")
    parser.add_argument(
        "--input", type=Path, default=DEFAULT_INPUT,
        help="CSV unique ou dossier de CSV (défaut : %(default)s)",
    )
    args = parser.parse_args()
    print(f"Lecture de {args.input}")
    df = load_and_clean(args.input)

    OUT_DIR.mkdir(parents=True, exist_ok=True)
    SAMPLE_DIR.mkdir(parents=True, exist_ok=True)

    out_file = OUT_DIR / "cicids2017_clean.parquet"
    df.to_parquet(out_file, index=False)
    sample = make_sample(df)
    sample.to_csv(SAMPLE_DIR / "sample_alerts.csv", index=False)

    print(f"\nJeu nettoyé : {len(df):,} lignes -> {out_file}")
    print(f"Échantillon : {len(sample):,} lignes -> {SAMPLE_DIR / 'sample_alerts.csv'}")
    print("\nRépartition par famille :")
    print(df["label_family"].value_counts().to_string())


if __name__ == "__main__":
    main()