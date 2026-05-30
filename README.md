# 🛡️ Cloud Insider Threat Digital Twin

> A cloud security analytics portfolio project that builds behavioral profiles of cloud users, creates digital twin models of their normal activity, and detects insider threats using risk scoring.

[![Python](https://img.shields.io/badge/Python-3.11+-blue?style=flat-square&logo=python)](https://python.org)
[![AWS](https://img.shields.io/badge/AWS-Free%20Tier-orange?style=flat-square&logo=amazonaws)](https://aws.amazon.com/free/)
[![Streamlit](https://img.shields.io/badge/Dashboard-Streamlit-red?style=flat-square&logo=streamlit)](https://streamlit.io)
[![Educational](https://img.shields.io/badge/Purpose-Educational-green?style=flat-square)]()

---

## 📖 Project Overview

Modern cloud environments are vulnerable to **insider threats** — malicious or negligent actions by authorized users. This project simulates how security teams monitor cloud user behavior by:

1. Collecting AWS CloudTrail activity logs
2. Building a **behavioral baseline profile** for each user
3. Creating a **Digital Twin** — a model of expected normal behavior
4. Continuously comparing observed vs. expected behavior
5. **Scoring risk** and generating alerts when deviations are detected
6. Displaying everything in a real-time **security dashboard**

This project is designed for educational demonstration and portfolio use. It operates entirely on **AWS Free Tier** services or **mock datasets** and performs no offensive actions.

---

## 🏗️ Architecture

```
CloudTrail Logs (real or mock)
        ↓
  Activity Collector
  (collector/cloudtrail_collector.py)
        ↓
  Behavior Profile Builder
  (profile_builder/baseline_engine.py)
  → Stores profiles in SQLite
        ↓
  Digital Twin Engine
  (twin_engine/digital_twin.py)
  → Compares each event vs. expected baseline
        ↓
  Risk Scoring Engine
  (detection_engine/risk_scoring.py)
  → Generates LOW / MEDIUM / HIGH / CRITICAL ratings
        ↓
  ┌─────────────┬──────────────┬──────────────┐
  │  Dashboard  │   Reports    │    Alerts    │
  │ (Streamlit) │ (JSON/HTML)  │ (Console/SNS)│
  └─────────────┴──────────────┴──────────────┘
```

---

## ✨ Features

| Feature | Description |
|---|---|
| 🔍 Log Collection | Supports real AWS CloudTrail or mock JSON datasets |
| 👤 Profile Builder | Derives normal login hours, services, actions, IPs per user |
| 🤖 Digital Twins | Per-user behavioral model updated on each pipeline run |
| 📊 Risk Scoring | Configurable weighted scoring system (0–100) |
| 🚨 Alert Engine | Console, JSON, and optional SNS alerts for HIGH/CRITICAL users |
| 🌐 Dashboard | Streamlit UI with live risk scores, anomaly timeline, alert viewer |
| 📄 Reports | HTML and JSON investigation reports with remediation guidance |

---

## 🧠 Risk Scoring Logic

| Detection Rule | Risk Points |
|---|---|
| Unusual login hour (outside 08:00–18:00) | +20 |
| Access to new/unexpected AWS service | +25 |
| IAM policy modification | +40 |
| Privilege escalation attempt | +50 |
| Multiple failed logins | +15 |
| Activity from unusual region | +30 |
| CloudTrail log deletion | +45 |
| Billing console access | +35 |
| New access key creation | +25 |
| Backdoor IAM user creation | +60 |

**Threat Levels:**
- 🟢 **LOW** — Score < 20 (normal activity)
- 🟡 **MEDIUM** — Score 20–40 (worth monitoring)
- 🔴 **HIGH** — Score 40–65 (investigation recommended)
- ⛔ **CRITICAL** — Score > 65 (immediate response required)

---

## 📁 Project Structure

```
cloud-insider-threat-digital-twin/
│
├── data/
│   ├── sample_logs/
│   │   └── cloudtrail_logs.json     # Mock CloudTrail dataset
│   └── profiles/
│       └── profiles.json            # Generated user profiles
│
├── collector/
│   └── cloudtrail_collector.py      # Mode A (AWS) + Mode B (Mock) log ingestion
│
├── profile_builder/
│   └── baseline_engine.py           # Behavioral baseline + SQLite storage
│
├── twin_engine/
│   └── digital_twin.py              # Digital twin creation + comparison engine
│
├── detection_engine/
│   ├── anomaly_detector.py          # Full pipeline orchestrator
│   └── risk_scoring.py              # Risk aggregation + alert generation
│
├── dashboard/
│   └── app.py                       # Streamlit dashboard
│
├── reports/
│   ├── report_generator.py          # HTML + JSON report generation
│   └── output/                      # Generated reports (gitignored)
│
├── config/
│   └── settings.json                # All configuration (thresholds, paths, AWS settings)
│
├── requirements.txt
└── README.md
```

---

## 🚀 Setup & Running Locally

### 1. Clone the repository

```bash
git clone https://github.com/yourusername/cloud-insider-threat-digital-twin.git
cd cloud-insider-threat-digital-twin
```

### 2. Install dependencies

```bash
pip install -r requirements.txt
```

### 3. Run detection pipeline (mock mode — no AWS needed)

```bash
python detection_engine/anomaly_detector.py
```

**Expected output:**
```
✅ Collected 23 events (mode=mock)
✅ Built profiles for 3 users
✅ Digital twin comparison — 11 anomalous events
⛔ CRITICAL ALERT — Ahmed_Developer (score: 91/100)
⛔ CRITICAL ALERT — Dev_Carlos (score: 90/100)
```

### 4. Launch the dashboard

```bash
streamlit run dashboard/app.py
```

Then open `http://localhost:8501` in your browser.

### 5. Generate reports

```bash
python reports/report_generator.py
```

Reports are saved to `reports/output/` as `report_YYYYMMDD_HHMMSS.html` and `.json`.

---

## ☁️ AWS Configuration (Optional — Mode A)

To use real CloudTrail logs:

1. Enable CloudTrail in your AWS account (Free Tier supports one trail)
2. Configure AWS credentials:
   ```bash
   aws configure
   ```
3. Update `config/settings.json`:
   ```json
   {
     "mode": "aws",
     "aws": {
       "region": "ap-southeast-1",
       "profile_name": "default"
     }
   }
   ```
4. Run the pipeline — it will pull your last 90 days of CloudTrail events

**AWS Free Tier services used:**
- CloudTrail (1 trail, 90-day event history — free)
- S3 (log storage — 5GB free)
- CloudWatch (metrics — 10 custom metrics free)
- Optional: SNS alerts (1M requests/month free)

---

## 📊 Example Alert Output

```
════════════════════════════════════════
⛔  CRITICAL ALERT  ⛔
════════════════════════════════════════
  User       : Ahmed_Developer
  Risk Score : 91/100
  Anomalies  : 6

  Reasons:
    • Unusual Login Hour (02:17 AM)
    • IAM Policy Creation (AdminFullAccess)
    • Privilege Escalation (AttachUserPolicy)
    • Billing Console Access
    • New Access Key Created
    • CloudTrail Log Deletion

  Recommended Actions:
    → Immediately review and revoke elevated IAM permissions
    → Audit all policy changes via IAM Access Analyzer
    → Restore CloudTrail + enable log integrity validation
    → Disable newly created access keys pending investigation
════════════════════════════════════════
```

---

## 🔧 Configuration Reference

Edit `config/settings.json` to customize:

```json
{
  "mode": "mock",           // "mock" or "aws"
  "risk_scoring": {
    "thresholds": {
      "MEDIUM": 20,         // Score to reach MEDIUM
      "HIGH": 40,           // Score to reach HIGH
      "CRITICAL": 65        // Score to reach CRITICAL
    },
    "weights": {
      "unusual_login_hour": 20,
      "privilege_escalation": 50
      // ... adjust any weight
    }
  }
}
```

---

## 🛠️ Technology Stack

| Layer | Technology |
|---|---|
| Language | Python 3.11+ |
| Cloud SDK | boto3 (AWS) |
| Data Processing | pandas |
| Storage | SQLite (built-in) |
| Dashboard | Streamlit |
| Log Format | CloudTrail JSON |
| CI/CD | GitHub Actions (optional) |
| Infrastructure | Terraform (optional) |

---

## 📚 Learning Objectives

This project demonstrates:

- **Cloud security monitoring** concepts (behavioral analytics, UEBA)
- **AWS CloudTrail** log analysis
- **Python architecture** — modular, production-style code
- **Risk scoring systems** — weighted anomaly detection
- **Digital twin concepts** applied to cybersecurity
- **Dashboard development** with Streamlit
- **Report generation** (HTML, JSON)

---

## ⚠️ Educational Disclaimer

This project is built **for educational and portfolio purposes only**.

- It does **not** perform any offensive actions
- It does **not** attack, scan, or exploit any real systems
- Mock data is synthetic and contains no real personal information
- AWS Free Tier usage is designed to remain within free limits
- Suitable for academic coursework, portfolio demonstration, and learning

Always obtain proper authorization before monitoring any real cloud environment.

---

## 👤 Author

Built as a Cloud Engineering portfolio project demonstrating cloud security analytics, behavioral profiling, and threat detection.

---

*Part of the Cloud Security Engineering Portfolio Series*
