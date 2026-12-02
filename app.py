"""Streamlit web application for Network Intrusion Detection (NIDS)."""

from pathlib import Path
import joblib
import pandas as pd
import streamlit as st
from train_model import prepare_features

BASE_DIR = Path(__file__).resolve().parent
SAMPLE_DATA_PATH = BASE_DIR / "data" / "sample_traffic.csv"
MODEL_PATH = BASE_DIR / "models" / "nids_model.pkl"

st.set_page_config(page_title="Network Intrusion Detection System", page_icon="🛡️", layout="wide")


@st.cache_resource
def load_nids_artifact(path: Path) -> dict:
    """Load the saved Isolation Forest model and protocol encoder."""
    return joblib.load(path)


def analyze_traffic(raw_df: pd.DataFrame, artifact: dict) -> pd.DataFrame:
    """Run feature preparation and anomaly detection on traffic data."""
    processed_df, features, _ = prepare_features(
        raw_df,
        encoder=artifact["encoder"],
        fit_encoder=False,
    )
    preds = artifact["model"].predict(features)
    scores = artifact["model"].decision_function(features)

    processed_df["Status"] = ["Suspicious" if p == -1 else "Normal" for p in preds]
    processed_df["Anomaly_Score"] = scores.round(4)
    return processed_df


def main() -> None:
    """Render the Streamlit NIDS dashboard."""
    st.title("Network Intrusion Detection System (NIDS)")
    st.caption("Analyze Wireshark CSV captures using Scikit-learn Isolation Forest.")

    if not MODEL_PATH.exists():
        st.error(
            f"Trained model not found at `{MODEL_PATH}`. "
            "Run `python generate_sample_data.py` and `python train_model.py` first."
        )
        return

    artifact = load_nids_artifact(MODEL_PATH)

    # Sidebar data source selection
    with st.sidebar:
        st.header("Traffic Data Source")
        if st.button("Load Sample Traffic", type="primary", use_container_width=True):
            if SAMPLE_DATA_PATH.exists():
                st.session_state["traffic_df"] = pd.read_csv(SAMPLE_DATA_PATH)
                st.session_state["data_label"] = "Built-in sample_traffic.csv"
            else:
                st.error(f"Sample file not found at `{SAMPLE_DATA_PATH}`.")

        uploaded_file = st.file_uploader("Or upload a Wireshark CSV", type=["csv"])
        if uploaded_file is not None:
            st.session_state["traffic_df"] = pd.read_csv(uploaded_file)
            st.session_state["data_label"] = uploaded_file.name

    raw_df = st.session_state.get("traffic_df")
    if raw_df is None:
        st.info(
            "Click **Load Sample Traffic** in the sidebar to test immediately, "
            "or upload a Wireshark-exported CSV file (`No.`, `Time`, `Source`, `Destination`, `Protocol`, `Length`, `Info`)."
        )
        return

    st.caption(f"Active dataset: **{st.session_state.get('data_label', 'Loaded CSV')}**")

    try:
        results_df = analyze_traffic(raw_df, artifact)
    except ValueError as exc:
        st.error(f"Could not analyze CSV: {exc}")
        return

    # Top-level metrics
    total_packets = len(results_df)
    suspicious_df = results_df[results_df["Status"] == "Suspicious"].copy()
    suspicious_count = len(suspicious_df)
    normal_count = total_packets - suspicious_count

    col1, col2, col3 = st.columns(3)
    col1.metric("Total Packets Analyzed", f"{total_packets:,}")
    col2.metric("Normal Packets", f"{normal_count:,}")
    col3.metric("Suspicious Packets Flagged", f"{suspicious_count:,}")

    # Traffic by protocol chart
    st.subheader("Traffic by Protocol")
    protocol_summary = pd.crosstab(results_df["Protocol"], results_df["Status"])
    st.bar_chart(protocol_summary)

    # Filterable table of flagged suspicious packets
    st.subheader("Flagged Suspicious Packets")
    if suspicious_df.empty:
        st.success("No suspicious packets were flagged in this capture.")
        return

    filter_col1, filter_col2, filter_col3 = st.columns(3)
    available_protocols = sorted(suspicious_df["Protocol"].unique().tolist())
    selected_protocols = filter_col1.multiselect(
        "Filter by Protocol",
        options=available_protocols,
        default=available_protocols,
    )

    source_query = filter_col2.text_input("Filter by Source IP", placeholder="e.g. 185.220")
    min_length = filter_col3.number_input(
        "Minimum Packet Length (bytes)",
        min_value=0,
        value=0,
        step=100,
    )

    filtered_suspicious = suspicious_df[suspicious_df["Protocol"].isin(selected_protocols)]
    if source_query.strip() and "Source" in filtered_suspicious.columns:
        filtered_suspicious = filtered_suspicious[
            filtered_suspicious["Source"].astype(str).str.contains(source_query.strip(), case=False, na=False)
        ]
    if min_length > 0:
        filtered_suspicious = filtered_suspicious[filtered_suspicious["Length"] >= min_length]

    display_cols = [
        c
        for c in ["No.", "Time", "Time_Diff", "Source", "Destination", "Protocol", "Length", "Status", "Anomaly_Score", "Info"]
        if c in filtered_suspicious.columns
    ]
    st.dataframe(filtered_suspicious[display_cols], use_container_width=True, hide_index=True)

    # Download CSV report button
    csv_report = filtered_suspicious[display_cols].to_csv(index=False).encode("utf-8")
    st.download_button(
        label="Download Suspicious Packets Report (CSV)",
        data=csv_report,
        file_name="suspicious_packets_report.csv",
        mime="text/csv",
    )


if __name__ == "__main__":
    main()
