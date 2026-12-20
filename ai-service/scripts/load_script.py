from pathlib import Path

import pandas as pd
import requests
import numpy as np


CSV_PATH = (
    Path(__file__).resolve().parents[2]
    / "data"
    / "samples"
    / "sample_alerts.csv"
)

API_URL = "http://localhost:5000/alerts"
TIMEOUT = 10


# FEATURES EXPECTED BY THE ML MODEL


FEATURES = [
    "Flow Duration",
    "Total Fwd Packets",
    "Total Backward Packets",
    "Total Length of Fwd Packets",
    "Total Length of Bwd Packets",
    "Flow Bytes/s",
    "Flow Packets/s",
    "SYN Flag Count",
    "ACK Flag Count",
    "Flow IAT Mean",
    "Flow IAT Std",
    "Packet Length Mean",
    "Packet Length Std",
    "Protocol",
    "Destination Port",
]


# LOAD DATASET


def load_dataset() -> pd.DataFrame:

    if not CSV_PATH.exists():
        raise FileNotFoundError(f"CSV not found: {CSV_PATH}")

    df = pd.read_csv(CSV_PATH)

    print(f"[INFO] Dataset loaded: {len(df)} rows")

    return df


# ==================================================
# CHECK REQUIRED COLUMNS
# ==================================================

def validate_columns(df: pd.DataFrame):

    alert_columns = [
        "Flow ID",
        "Source IP",
        "Source Port",
        "Destination IP",
        "Destination Port",
        "Protocol",
        "Timestamp",
    ]

    required_columns = alert_columns + FEATURES

    missing = [
        column for column in required_columns
        if column not in df.columns
    ]

    if missing:
        raise ValueError(f"Missing columns: {missing}")

    print("All required columns are present")


# ==================================================
# CHECK DUPLICATE IDS
# ==================================================

def check_duplicates(df: pd.DataFrame):

    duplicates = df["Flow ID"].duplicated()

    count = int(duplicates.sum())

    if count > 0:
        print(
            f"[WARNING] Found {count} duplicate Flow IDs."
        )
        print("[INFO] Original Flow IDs will be preserved.")
    else:
        print("[INFO] No duplicate Flow IDs found")


# ==================================================
# BUILD ALERT PAYLOAD
# ==================================================

def build_alert(row: pd.Series) -> dict:

    return {
        "id": str(row["Flow ID"]),
        "srcIP": str(row["Source IP"]),
        "srcPort": int(row["Source Port"]),
        "dstIP": str(row["Destination IP"]),
        "dstPort": int(row["Destination Port"]),
        "protocol": int(row["Protocol"]),
        "timestamp": pd.to_datetime(
            row["Timestamp"]
        ).isoformat(),
    }


# ==================================================
# BUILD FLOW PAYLOAD
# ==================================================

def build_flow(row: pd.Series) -> dict:

    flow = {}

    for feature in FEATURES:

        try:
            value = float(row[feature])

            if not np.isfinite(value) or value < 0:
                value = 0.0

        except (TypeError, ValueError):
            value = 0.0

        # Convert NumPy values to native Python floats
        flow[feature] = float(value)

    return flow


# ==================================================
# SEND ALERT TO BACKEND
# ==================================================

def send_alert(payload: dict) -> bool:

    try:
        response = requests.post(
            API_URL,
            json=payload,
            timeout=TIMEOUT,
        )

        response.raise_for_status()

        return True

    except requests.RequestException as error:

        print(f"[ERROR] {payload['alert']['id']}: {error}")

        return False


# ==================================================
# MAIN
# ==================================================

def main():

    df = load_dataset()

    validate_columns(df)

    check_duplicates(df)

    success = 0
    errors = 0

    print("\n[INFO] Starting alert loading...\n")

    for _, row in df.iterrows():

        payload = {
            "alert": build_alert(row),
            "flow": build_flow(row),
        }

        if send_alert(payload):
            success += 1
        else:
            errors += 1

    print("\n========== LOADING SUMMARY ==========")
    print(f"Total rows : {len(df)}")
    print(f"Success    : {success}")
    print(f"Errors     : {errors}")
    print("=====================================")


if __name__ == "__main__":
    main()
