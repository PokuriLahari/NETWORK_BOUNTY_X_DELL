# 🛡️ Network Bouncer X
### Context-Aware Behavioral Threat Detection for East-West Data Center Traffic

[![Python Version](https://img.shields.io/badge/python-3.8%2B-blue.svg)](https://www.python.org/)
[![License](https://img.shields.io/badge/license-MIT-green.svg)](LICENSE)
[![Framework](https://img.shields.io/badge/UI-Streamlit-FF4B4B.svg)](https://streamlit.io/)

**Network Bouncer X** is an advanced, poison-resistant intrusion detection system (IDS) engineered specifically for East-West network traffic inside enterprise data centers. Built to ingest and analyze netflow datasets (such as UNSW-NB15), the system combines robust multi-layered baseline statistical models, adaptive machine learning, scan fingerprinting (Scan DNA), and communication graph analytics to isolate internal threat actors and prevent lateral movement.

---

## 🌟 Key Capabilities

- **Poison-Resistant Multi-Layer Baselines**: Establishes host-level normal profiles using Median Absolute Deviation (MAD) over sliding windows, remaining highly resilient even when up to 50% of the training dataset contains active attack traffic.
- **Dataset-Learned Weights & Thresholds**: Eliminates hardcoded heuristics. The system self-tunes feature weights using point-biserial correlation and automatically learns classification thresholds based on normal traffic percentiles.
- **Scan DNA Fingerprinting**: Classifies scanning behavior dynamically into *Horizontal* (sweeping one service across hosts), *Vertical* (enumerating one host's ports), or *Hybrid* (full-range reconnaissance).
- **Behavioral Drift Tracking**: Employs least-squares linear regression to detect slow, low-intensity behavioral changes over time that avoid triggering single-window threshold alerts.
- **Propagation & Lateral Movement Graphs**: Automatically builds directed graphs mapping communication between suspicious hosts to identify active threat propagation chains (e.g., $A \rightarrow B \rightarrow C$).
- **Multi-Model Ensemble Engine**: Aggregates predictions from 5 independent statistical detectors with a configurable voting consensus and an optional Isolation Forest ML confidence layer.
- **SOC Triage & Alert Suppression**: Reduces analyst alert fatigue by utilizing a functional peer-group comparison filter (normalizing hosts against similar servers) and a persistence gate (suppressing transient spikes).

---

## 🏗️ Architecture & Pipeline Flow

The following diagram illustrates the end-to-end processing pipeline:

```
                  ┌──────────────────────────────┐
                  │      Load & Validate CSV     │
                  └──────────────┬───────────────┘
                                 │
                  ┌──────────────▼───────────────┐
                  │ Per-Host Poison-Resistant Split
                  └──────────────┬───────────────┘
                                 │
         ┌───────────────────────┼──────────────────────┐
         │                       │                      │
 ┌───────▼───────┐       ┌───────▼───────┐      ┌───────▼───────┐
 │ Host Baseline │       │ Peer Baseline │      │ Global Base   │
 └───────┬───────┘       └───────┬───────┘      └───────┬───────┘
         │                       │                      │
         └───────────────────────┼──────────────────────┘
                                 │
                  ┌──────────────▼───────────────┐
                  │   Self-Tuning Engine:        │
                  │   Learn Weights & Thresholds │
                  └──────────────┬───────────────┘
                                 │
                  ┌──────────────▼───────────────┐
                  │ Sliding Window Deviation &   │
                  │ Scan DNA Classification      │
                  └──────────────┬───────────────┘
                                 │
                  ┌──────────────▼───────────────┐
                  │ Ensemble Rule Engine         │
                  │ (5 Independent Detectors)    │
                  └──────────────┬───────────────┘
                                 │
                  ┌──────────────▼───────────────┐
                  │ Threat Stage Evolution Gate  │
                  └──────────────┬───────────────┘
                                 │
                  ┌──────────────▼───────────────┐
                  │ Explainability & SOC Triage  │
                  │ (Queue Generation & Graphs)  │
                  └──────────────────────────────┘
```

---

## 📂 Codebase Structure

```
network_bouncer_x/
│
├── core/
│   ├── __init__.py
│   ├── loader.py            # Data ingestion, cleaning, and schema validation
│   ├── baseline.py          # MAD calculations, peer-group clustering, and self-tuning weights
│   ├── time_window.py       # Sliding window aggregation and multi-baseline deviation ratios
│   ├── scan_dna.py          # Horizontal, Vertical, and Hybrid scan DNA classification
│   ├── threat_evolution.py  # Rule-based 4-stage threat progression (Exploration -> Scanning -> Compromise)
│   ├── score_engine.py      # ScanScore calculation (0-100), stability, and false-positive gate
│   ├── ensemble.py          # Orchestrates the 5 sub-detectors and voting engine
│   ├── attack_graph.py      # Directed communication graphs and lateral propagation chains
│   ├── drift.py             # Behavioral drift detection (least-squares linear trend)
│   ├── explainability.py    # Generates human-readable evidence, profiles, and recommendations
│   ├── soc_triage.py        # Triage queues, auto-suppression logic, and analyst metadata
│   ├── ml_extension.py      # Isolation Forest secondary confidence scoring
│   └── story.py             # Generates time-indexed threat narratives
│
├── dashboard/
│   ├── app.py               # Streamlit SOC Dashboard UI
│   ├── landing.html         # Rich HTML landing page for Streamlit
│   └── upload_state.py      # Streamlit upload state helper
│
├── dummy_test.csv           # Small 25-row dummy CSV with valid schema for testing
├── pipeline.py              # End-to-end orchestration pipeline
├── requirements.txt         # Project package dependencies
└── README.md                # Project documentation
```

---

## 🧮 Theoretical Framework & Algorithms

### 1. Robust Outlier Detection (MAD)
Traditional standard-deviation limits fail when training data is contaminated. Network Bouncer X uses the Median Absolute Deviation (MAD), which is robust up to a breakdown point of 50% contamination:
$$\text{MAD} = \text{median}(|x_i - \text{median}(X)|)$$
A host's deviation score is computed as:
$$\text{Deviation} = \frac{|x_i - \text{median}(X)|}{\text{MAD} + \epsilon}$$

### 2. Point-Biserial Correlation Weighting
Instead of manual tuning, feature weights are learned directly from the dataset. The system calculates the point-biserial correlation between each window feature and the historical ground-truth `label` column to assign weights dynamically based on predictive capability.

### 3. Peer-Group Clustering
To filter out legitimate spikes (e.g., a load balancer communicating with many hosts), servers are clustered into peer groups based on protocol signatures (`proto`) and port profiles (`dsport`). Hosts are evaluated not only against their own history but also against their functional peers.

### 4. Linear Regression Drift
Behavioral drift is computed using linear regression over the sliding window metrics series:
$$y = \beta_0 + \beta_1 x$$
Drift is signaled if the slope $\beta_1 > 0.05$ and $R^2 > 0.6$ over consecutive windows, ensuring slowly climbing threats are highlighted.

---

## 🚀 Getting Started

### Prerequisites

- **Python 3.8+**
- **pip** package installer

### Installation

Clone the repository and install the dependencies:

```bash
# Clone the repository
git clone https://github.com/PokuriLahari/NETWORK_BOUNTY_X_DELL.git
cd NETWORK_BOUNTY_X_DELL

# Install required packages
pip install -r requirements.txt
```

### Running the SOC Dashboard

Launch the Streamlit dashboard:

```bash
streamlit run dashboard/app.py
```

Open `http://localhost:8501` in your browser. Upload your network traffic CSV (conforming to the UNSW-NB15 schema or `dummy_test.csv` schema) to start analyzing.

### Running a Quick Verification

You can verify the entire pipeline using the included dummy test data:

```bash
python -c "
from pipeline import run_pipeline
res = run_pipeline('dummy_test.csv', window_size=10, baseline_ratio=0.4, enable_ml=True)
print('Execution Successful! Flagged Alerts:', res['summary']['total_alerts'])
"
```

---

## 📊 Streamlit SOC Dashboard Layout

The interactive UI is organized into **7 dedicated tabs** for security analysts:
1. **SOC Triage Queue**: High-priority alerts ranked by ScanScore, complete with automated triage status (Critical, Investigate, Watch, Suppressed).
2. **Threat Evolution Timeline**: Chronological narrative of attacks (Attack Stories) indicating progression through reconnaissance phases.
3. **Lateral Movement Graph**: Interactive NetworkX-based topological representation of communication links showing lateral traversal paths.
4. **Behavioral Drift**: Tracks long-term behavioral changes with regression plots.
5. **Explainability Engine**: Detailed breakdown of reasons behind alerts, including counterfactual suggestions.
6. **Ensemble Details**: Real-time breakdown of votes from the 5 independent detectors.
7. **System Configuration**: Displays learned thresholds, weights, and model parameters.

---

## 🛡️ False Positive Mitigation

To avoid alert fatigue, the following gates are applied before raising an alert:
- **Persistence Check**: Anomalous activity must persist for at least two consecutive windows, or cross a critical upper limit.
- **Peer-Group Baseline Filter**: If a host's deviation is typical for its peer group, the alert is suppressed.
- **False Positive Guard**: Low-severity scores that do not exceed the dynamically computed false-positive threshold are filtered out.
