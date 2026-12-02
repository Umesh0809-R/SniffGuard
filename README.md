# Network Intrusion Detection System (NIDS)

A lightweight, easy-to-follow Network Intrusion Detection System web application built with **Python**, **Scikit-learn** (`IsolationForest`), **Pandas**, and **Streamlit**. It analyzes Wireshark-exported CSV network traffic captures to detect anomalous and potentially malicious packets.

## Features

- **Synthetic Wireshark Traffic Generator (`generate_sample_data.py`)**: Produces a realistic CSV capture (`data/sample_traffic.csv`) containing normal `HTTP`, `DNS`, `TCP`, and `TLS` packets alongside ~5% simulated suspicious activity (oversized payloads, rapid port-scan bursts, and unusual protocols).
- **Anomaly Detection Pipeline (`train_model.py`)**: Encodes packet protocols (`OneHotEncoder`), computes inter-packet arrival deltas (`Time_Diff`), trains an `IsolationForest` model, and saves the artifact to `models/nids_model.pkl`.
- **Interactive Streamlit Dashboard (`app.py`)**:
  - One-click loading of built-in `sample_traffic.csv` or custom Wireshark CSV upload.
  - Top-level metrics for total, normal, and flagged suspicious packets.
  - Protocol distribution chart broken down by classification status.
  - Filterable suspicious packets table (by protocol, source IP, and minimum packet length).
  - One-click CSV report download of flagged packets.

## Project Structure

```text
nids-app/
├── app.py                   # Streamlit web UI
├── generate_sample_data.py  # Wireshark-style sample CSV generator
├── train_model.py           # Feature engineering & Isolation Forest training
├── requirements.txt         # Python dependencies
├── .gitignore
├── README.md
├── data/
│   └── sample_traffic.csv   # Generated sample traffic dataset
└── models/
    └── nids_model.pkl       # Trained model & protocol encoder
```

## Setup & Installation

1. **Clone the repository and enter the project folder:**
   ```bash
   cd nids-app
   ```

2. **Create and activate a virtual environment (recommended):**
   ```bash
   python -m venv .venv
   # Windows (PowerShell)
   .venv\Scripts\Activate.ps1
   # macOS / Linux
   source .venv/bin/activate
   ```

3. **Install dependencies:**
   ```bash
   pip install -r requirements.txt
   ```

## Usage

1. **Generate sample Wireshark traffic:**
   ```bash
   python generate_sample_data.py
   ```

2. **Train the Isolation Forest model:**
   ```bash
   python train_model.py
   ```

3. **Launch the Streamlit web app:**
   ```bash
   streamlit run app.py
   ```

4. Open the local URL shown in your terminal (typically `http://localhost:8501`), click **Load Sample Traffic** in the sidebar, or upload your own Wireshark CSV (`File -> Export Packet Dissections -> As CSV...`).
