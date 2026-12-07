# Automated Threat Detection and API Anomaly Logging Engine

**Student:** Ishimwe Kevin (`20251SEN190`) | **Group:** Group B  
**Institution:** Adventist University of Central Africa (AUCA) — Database Development with PL/SQL Capstone  
**Oracle Environment:** Oracle Database 23c Free (`oracle23c`) | **PDB:** `B_20251SEN190_KEVIN_API_DB` | **Schema:** `KEVIN_ADMIN`

---

## 1. Executive Summary & Live Verified Metrics

This capstone implements an end-to-end **Oracle 23c PL/SQL Threat Detection, Automated IP Quarantine, and Temporal DML Governance Engine** integrated with a **live Grafana OSS Security Operations Center (SOC) dashboard**.

| Metric | Live Count | Backing Oracle Object |
| :--- | :---: | :--- |
| **Total API Requests Logged** | `146` | `KEVIN_ADMIN.REQUEST_LOGS` |
| **Detected Security Threats** | `144` | `KEVIN_ADMIN.SECURITY_THREATS` |
| **Active IP Quarantines** | `114` | `KEVIN_ADMIN.IP_QUARANTINE_LIST` |
| **Denied DML Governance Attempts** | `11` | `KEVIN_ADMIN.DML_AUDIT_LOG` (`ORA-20050` / SQLi Guard) |

---

## 2. End-to-End 8-Stage Data Pipeline

![8-Stage Data Pipeline Architecture](docs/pipeline/data_pipeline.png)

1. **API Traffic Ingestion:** Raw HTTP telemetry loads into staging and `REQUEST_LOGS` (`146` records).
2. **3NF Schema & Integrity:** Five normalized tables (`API_ENDPOINTS`, `REQUEST_LOGS`, `SECURITY_THREATS`, `IP_QUARANTINE_LIST`, `PUBLIC_HOLIDAYS`) plus `DML_AUDIT_LOG` enforce `PK`, `FK`, `UNIQUE`, and `CHECK` constraints.
3. **Window Analytics:** `DENSE_RANK() OVER` queries rank high-risk endpoints and attack categories (`108` SQL Injection, `34` Anomalous Payload, `2` XSS Probe).
4. **PL/SQL Threat Engine (`PKG_THREAT_ENGINE`):** Uses explicit cursors, associative arrays, and `%ROWTYPE` records to score payloads (`0–100`).
5. **Automated Threat & IP Quarantine:** High-risk traffic logs to `SECURITY_THREATS` and bans offending IPs in `IP_QUARANTINE_LIST`.
6. **SQL Injection Sanitization (`SP_SEARCH_THREATS_SAFE`):** Rejects injection payloads (`' OR '1'='1`) using pattern validation and bind variables.
7. **Temporal DML Governance (`TRG_GUARD_*`):** Compound and row triggers block DML on weekdays (Mon–Fri) and `PUBLIC_HOLIDAYS` (`ORA-20050`), persisting `DENIED` rows via `PRAGMA AUTONOMOUS_TRANSACTION`.
8. **Live Grafana OSS Monitoring (`innovation/`):** Python bridge (`grafana_bridge.py`, port `8090`) feeds Grafana OSS (`grafana_soc`, port `3000`).
---

## 3. Repository Structure

```text
kevin_20251SEN190_apiThreatLog/
├── README.md                          # Master capstone guide (Phases I–VII)
├── database/                          # Phase IV: DDL, DML ETL, and constraint tests
├── plsql/                             # Phase V–VI: Packages, procedures, and triggers
├── queries/                           # Phase IV & VI: Analytical & audit forensics SQL
├── innovation/
│   ├── grafana_bridge.py              # Live Oracle PDB -> JSON bridge (port 8090)
│   ├── app.py                         # Interactive Streamlit SOC console (port 8501)
│   ├── grafana/                       # Provisioned Grafana datasource & dashboard JSON
│   └── screenshots/                   # Live Grafana SOC & denied DML screenshots
├── docs/
│   ├── design/                        # Phase III: Logical & Physical ERDs
│   ├── pipeline/data_pipeline.png     # Phase VII: 8-stage architecture diagram
│   ├── presentation/                  # Phase VII: 10-slide capstone presentation
│   └── phase6_report.md               # Phase VI: Trigger & audit verification report
├── screenshots/                       # Phase IV–VI SQL*Plus verification captures
└── tests/                             # Automated test outputs & verification logs
