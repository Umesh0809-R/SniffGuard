"""Train an Isolation Forest anomaly detection model on Wireshark CSV traffic."""

from pathlib import Path
import joblib
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.preprocessing import OneHotEncoder

BASE_DIR = Path(__file__).resolve().parent
DATA_PATH = BASE_DIR / "data" / "sample_traffic.csv"
MODEL_PATH = BASE_DIR / "models" / "nids_model.pkl"
NUMERIC_FEATURES = ["Length", "Time_Diff"]


def prepare_features(
    df: pd.DataFrame,
    encoder: OneHotEncoder | None = None,
    fit_encoder: bool = False,
) -> tuple[pd.DataFrame, pd.DataFrame, OneHotEncoder]:
    """Validate required Wireshark columns, compute Time_Diff, and encode Protocol."""
    required = {"Time", "Protocol", "Length"}
    missing = required - set(df.columns)
    if missing:
        raise ValueError(f"Missing required column(s): {', '.join(sorted(missing))}")

    cleaned = df.copy()
    cleaned["Time"] = pd.to_numeric(cleaned["Time"], errors="coerce")
    cleaned["Length"] = pd.to_numeric(cleaned["Length"], errors="coerce")
    cleaned["Protocol"] = cleaned["Protocol"].fillna("UNKNOWN").astype(str).str.strip()
    cleaned = cleaned.dropna(subset=["Time", "Length"]).reset_index(drop=True)

    if cleaned.empty:
        raise ValueError("No valid rows remain after parsing numeric Time and Length columns.")

    cleaned["Time_Diff"] = cleaned["Time"].diff().fillna(0.0).clip(lower=0.0)

    if encoder is None:
        encoder = OneHotEncoder(handle_unknown="ignore", sparse_output=False)

    protocol_values = cleaned[["Protocol"]]
    if fit_encoder:
        encoded_protocols = encoder.fit_transform(protocol_values)
    else:
        encoded_protocols = encoder.transform(protocol_values)

    protocol_cols = list(encoder.get_feature_names_out(["Protocol"]))
    encoded_df = pd.DataFrame(encoded_protocols, columns=protocol_cols, index=cleaned.index)
    features = pd.concat([cleaned[NUMERIC_FEATURES], encoded_df], axis=1)

    return cleaned, features, encoder


def train_and_save_model(
    data_path: Path = DATA_PATH,
    model_path: Path = MODEL_PATH,
    contamination: float = 0.05,
) -> None:
    """Load traffic CSV, train IsolationForest, and persist model + encoder."""
    if not data_path.exists():
        raise FileNotFoundError(
            f"Training data not found at {data_path}. Run generate_sample_data.py first."
        )

    raw_df = pd.read_csv(data_path)
    processed_df, features, encoder = prepare_features(raw_df, fit_encoder=True)

    model = IsolationForest(
        n_estimators=100,
        contamination=contamination,
        random_state=42,
    )
    predictions = model.fit_predict(features)

    model_path.parent.mkdir(parents=True, exist_ok=True)
    artifact = {
        "model": model,
        "encoder": encoder,
        "feature_columns": list(features.columns),
    }
    joblib.dump(artifact, model_path)

    suspicious_count = int((predictions == -1).sum())
    normal_count = int((predictions == 1).sum())
    print(f"Model saved to {model_path}")
    print(
        f"Training summary: {len(processed_df)} packets | "
        f"Normal: {normal_count} | Suspicious: {suspicious_count} "
        f"({suspicious_count / len(processed_df):.1%})"
    )


if __name__ == "__main__":
    train_and_save_model()
