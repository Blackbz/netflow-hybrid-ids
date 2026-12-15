# NetFlow Hybrid IDS — Network Intrusion Detection System (ML & Signatures)

A **Django-based Network Intrusion Detection System (IDS)** combining **real-time packet capture (Scapy)**, **Machine Learning classification (Random Forest)**, and **deterministic signature rules** to detect and visualize malicious network flows (`Botnet`, `DDoS`, `Infiltration`, `Malware`, `PortScan`, and `Normal`).

## Context

Built as an end-to-end defensive security project bridging network traffic analysis and machine learning: rather than stopping at an offline Jupyter notebook, this web application captures live packets from a selected network interface, extracts 13 NetFlow statistical features in real time, classifies the dominant flow, and logs alerts in an interactive SOC-style dashboard.

## Key Features

* **Live Packet Sniffing & Dominant-Flow Feature Engineering**: Captures 3-second traffic windows on a chosen network interface using **Scapy** and computes 13 NetFlow features (`Source_Port`, `Destination_Port`, `Protocol`, `Duration`, `Bytes_Sent`, `Bytes_Received`, `Packets_Sent`, `Packets_Received`, `Flow_Direction`, `TCP_Flags`, `Average_Packet_Size`, `Packet_Rate`, `Byte_Rate`).
* **Hybrid Detection Engine**:
  * **Baseline Threshold**: Filters low-rate normal background traffic (`Packet_Rate < 80 pkt/s`).
  * **ML Classifier**: Multi-class **Random Forest** classifier (`users/netflow.pkl`) with automatic fallback re-training if `scikit-learn` versions differ across environments.
  * **Signature Layer**: Deterministic validation rules for high-rate anomalies on targeted service/probe ports.
* **SOC Dashboards & Audit History**:
  * Threat category breakdown and protocol distribution (`ICMP`, `TCP`, `UDP`).
  * Time-series charts tracking `Packet_Rate`, `Byte_Rate`, and `Inbound` vs. `Outbound` traffic.
  * Persistent capture history stored locally in SQLite.
* **Safe Local NIC Test Helper**: `scripts/test_ids_local.py` auto-detects your active local network interface and RFC 1918 LAN gateway to generate controlled UDP test bursts (`DDoS`, `Botnet`, `Infiltration` profiles) without touching external public IPs.

## Screenshots

### 1. Real-Time Scapy Packet Capture & NetFlow Extraction
![Live NetFlow Capture](docs/screenshots/01_live_capture.png)

### 2. Hybrid IDS Threat Detection Alert
![DDoS Detection Alert](docs/screenshots/02_ddos_alert.png)

### 3. SOC Security Audit Log
![Security Audit Log](docs/screenshots/03_audit_log.png)

## Project Structure

```text
netflow-hybrid-ids/
├── docs/
│   └── screenshots/              # Dashboard and alert detection screenshots
├── media/
│   └── default.jpg               # Default user profile avatar
├── notebooks/                    # ML experimentation notebooks (Random Forest, GaussianNB, BernoulliNB)
├── scripts/
│   └── test_ids_local.py         # Controlled local NIC traffic test helper
├── user_management/              # Django project settings and root URL routing
├── users/                        # IDS app (Scapy capture, ML inference, templates, static, models)
│   ├── migrations/
│   ├── static/
│   ├── templates/
│   └── netflow.pkl               # Serialized Random Forest model
├── .env.example                  # Environment variable template
├── .gitignore                    # Excludes db.sqlite3, .env, venv/, __pycache__/
├── LICENSE                       # MIT License
├── manage.py                     # Django CLI entry point
├── netflow_prediction_data.CSV   # NetFlow training dataset
├── requirements.txt              # Cross-platform Python dependencies
├── train_model.py                # Leak-free Random Forest training pipeline
└── README.md
```

## Installation & Quick Start

```bash
# 1. Clone the repository
git clone https://github.com/Blackbz/netflow-hybrid-ids.git
cd netflow-hybrid-ids

# 2. Create and activate a virtual environment
python -m venv venv
# Windows:
venv\Scripts\activate
# Linux / macOS:
source venv/bin/activate

# 3. Install dependencies
pip install -r requirements.txt

# 4. Configure environment variables
# Windows:
copy .env.example .env
# Linux / macOS:
cp .env.example .env

# 5. Apply database migrations and start the server
python manage.py migrate
python manage.py runserver
```

Open **`http://127.0.0.1:8000/`**, register an account, and navigate to **`/Deploy_8/`** to start live packet capture.

> **Packet Capture Prerequisites**: Live sniffing with Scapy requires **Npcap** installed on Windows, or administrator privileges (`sudo`) on Linux/macOS.

## Usage & Terminal Examples

### 1. Testing Live Detection with the Local NIC Helper

Keep the Django server running in **Terminal 1**, then run the local test helper in **Terminal 2**:

```bash
python scripts/test_ids_local.py
```

Example terminal output:
```text
============================================================
        NETFLOW HYBRID IDS - LOCAL NIC TEST HELPER          
============================================================
Active NIC to select in browser : Wi-Fi
Your PC local IP address        : 192.168.1.38
Real router gateway target      : 192.168.1.254
------------------------------------------------------------
1 - DDoS test profile (UDP port 8080)
2 - Botnet test profile (UDP port 5353)
3 - Infiltration test profile (UDP port 8443)
============================================================
Select test profile (1-3): 1

Press [ENTER] to start the 12-second test on 'Wi-Fi'...
[+] Binding to local IP 192.168.1.38 -> sending UDP packets to 192.168.1.254:8080 for 12s...
[!] IMPORTANT: In the web dashboard, select 'Wi-Fi' and click 'Load Data' NOW!
```

Select the detected interface in the web UI, click **Load Data** while packets are being sent, and click **Predict** to classify the captured flow.

### 2. Re-training the Random Forest Model (Leak-Free Pipeline)

```bash
python train_model.py --data netflow_prediction_data.CSV --output users/netflow.pkl
```

Example terminal output:
```text
Loaded 6000 rows -> 2000 unique clean rows.

Test Accuracy: 84.50%
Hamming Loss : 15.50%

Model saved to: users/netflow.pkl
```

## Limitations & Future Improvements

* **Full 5-Tuple Flow Aggregation**: Currently extracts transport port/flag features from the dominant flow inside a 3-second capture window; grouping packets into full bidirectional 5-tuple sessions will improve multi-service accuracy.
* **Larger Benchmark Datasets**: Training on larger labeled datasets (such as CIC-IDS2017 or UNSW-NB15) will reduce reliance on heuristic packet-rate thresholds.
* **SIEM Integration & Containerization**: Add Syslog/CEF or JSON alert export for Splunk/Elastic ingestion and a Dockerfile for one-command deployment.

## Disclaimer

This project and `scripts/test_ids_local.py` are intended strictly for educational use and authorized testing on local, isolated networks.
