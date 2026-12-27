# Python Security Log Analyzer

A Python-based cybersecurity project that analyzes login logs, detects suspicious login activity, and generates security reports. It demonstrates basic security monitoring techniques using fictional sample log data.

## Features

- Tracks successful and failed login attempts.
- Detects suspicious users based on repeated failed logins.
- Identifies suspicious IP addresses.
- Generates security alerts.
- Creates CSV security reports.
- Generates a visual security dashboard.
- Monitors newly added log entries in real time.

## Technologies Used

- Python
- Collections (`Counter`)
- CSV
- Matplotlib
- File Handling

## Project Files

| File | Description |
|---|---|
| `main.py` | Analyzes login logs |
| `sample_logs.txt` | Contains fictional sample logs |
| `dashboard.py` | Generates the security dashboard |
| `monitor.py` | Monitors new log entries |
| `security_report.csv` | Generated security report |
| `security_dashboard.png` | Dashboard image |
| `security_alerts.txt` | Generated security alerts |
| `requirements.txt` | Project dependencies |

## How to Run

Install the required dependencies:

```bash
pip install -r requirements.txt
```

Run the log analyzer:

```bash
python main.py
```

Generate the dashboard:

```bash
python dashboard.py
```

Start real-time log monitoring:

```bash
python monitor.py
```

## Security Dashboard

![Security Dashboard](security_dashboard.png)

## Security Report

[View Security Report (CSV)](security_report.csv)

## Project Purpose

This project demonstrates Python programming, cybersecurity log analysis, suspicious login detection, and basic security monitoring. It is developed as a learning project using fictional sample data.
