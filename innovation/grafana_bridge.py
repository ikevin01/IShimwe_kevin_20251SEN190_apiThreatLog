# ============================================================================
# Student Name : Ishimwe Kevin
# Student ID   : 20251SEN190
# Group        : Group B
# Project Name : Automated Threat Detection and API Anomaly Logging Engine
# File         : innovation/grafana_bridge.py
# Purpose      : Lightweight Live HTTP JSON Bridge exposing Oracle 23c PDB
#                (B_20251SEN190_KEVIN_API_DB) security, audit, and DB health
#                metrics directly to Grafana OSS (Infinity Datasource).
# ============================================================================

import csv
import io
import json
import os
import subprocess
from http.server import BaseHTTPRequestHandler, HTTPServer

DB_DSN = os.getenv("ORACLE_DSN", "localhost:1521/B_20251SEN190_KEVIN_API_DB")
DB_USER = os.getenv("ORACLE_USER", "KEVIN_ADMIN")
DB_PASSWORD = os.getenv("ORACLE_PASSWORD", "")
CONTAINER_NAME = os.getenv("ORACLE_CONTAINER", "oracle23c")
BRIDGE_PORT = int(os.getenv("GRAFANA_BRIDGE_PORT", "8090"))


def query_oracle(sql: str) -> list:
    if not DB_PASSWORD:
        raise RuntimeError("ORACLE_PASSWORD environment variable is not set.")
    script = f"""
SET MARKUP CSV ON QUOTE ON
SET FEEDBACK OFF PAGESIZE 50000 LINESIZE 32767 TRIMSPOOL ON
{sql.rstrip(';')};
EXIT;
"""
    conn_str = f'{DB_USER}/"{DB_PASSWORD}"@{DB_DSN}'
    cmd = ["docker", "exec", "-i", CONTAINER_NAME, "sqlplus", "-S", conn_str]
    proc = subprocess.run(cmd, input=script, text=True, capture_output=True)
    raw = (proc.stdout or "").strip()
    if proc.returncode != 0 or any(
        ln.startswith(("ORA-", "ERROR", "SP2-")) for ln in raw.splitlines()
    ):
        raise RuntimeError(raw or proc.stderr)
    if not raw:
        return []
    rows = []
    for row in csv.DictReader(io.StringIO(raw)):
        parsed = {}
        for k, v in row.items():
            if v is not None and v.isdigit():
                parsed[k] = int(v)
            else:
                try:
                    parsed[k] = float(v) if v is not None and "." in v else v
                except ValueError:
                    parsed[k] = v
        rows.append(parsed)
    return rows


ENDPOINTS = {
    "/api/kpis": """
        SELECT
            SYS_CONTEXT('USERENV', 'CON_NAME') AS pdb_name,
            (SELECT COUNT(*) FROM request_logs) AS total_requests,
            (SELECT COUNT(*) FROM security_threats) AS total_threats,
            (SELECT COUNT(*) FROM ip_quarantine_list WHERE is_active = 'Y') AS active_quarantines,
            (SELECT COUNT(*) FROM dml_audit_log WHERE action_status = 'DENIED') AS denied_dml,
            (SELECT COUNT(*) FROM dml_audit_log WHERE action_status = 'ALLOWED') AS allowed_dml
        FROM dual
    """,
    "/api/denied_by_user": """
        SELECT db_user,
               TO_CHAR(TRUNC(action_timestamp), 'YYYY-MM-DD') AS audit_day,
               target_table,
               operation_type,
               COUNT(*) AS denied_attempts
          FROM dml_audit_log
         WHERE action_status = 'DENIED'
         GROUP BY db_user, TRUNC(action_timestamp), target_table, operation_type
         ORDER BY audit_day DESC, denied_attempts DESC
    """,
    "/api/audit_log": """
        SELECT audit_id,
               db_user,
               TO_CHAR(action_timestamp, 'YYYY-MM-DD HH24:MI:SS') AS action_time,
               target_table,
               operation_type,
               action_status,
               rows_affected,
               details
          FROM dml_audit_log
         ORDER BY audit_id DESC
         FETCH FIRST 30 ROWS ONLY
    """,
    "/api/threats_by_type": """
        SELECT threat_type,
               COUNT(*) AS threat_count,
               ROUND(AVG(risk_score), 1) AS avg_risk_score
          FROM security_threats
         GROUP BY threat_type
         ORDER BY threat_count DESC
    """,
    "/api/db_health": """
        SELECT SYS_CONTEXT('USERENV', 'CON_NAME') AS pdb_name,
               SYS_CONTEXT('USERENV', 'SESSION_USER') AS active_schema,
               (SELECT COUNT(*) FROM user_triggers WHERE status = 'ENABLED') AS enabled_triggers,
               (SELECT COUNT(*) FROM public_holidays) AS configured_holidays,
               TO_CHAR(SYSDATE, 'YYYY-MM-DD HH24:MI:SS') AS db_clock
          FROM dual
    """,
}


class Handler(BaseHTTPRequestHandler):
    def do_GET(self):
        path = self.path.split("?")[0]
        if path == "/health":
            self._send_json(200, {"status": "ok", "pdb": "B_20251SEN190_KEVIN_API_DB"})
            return
        if path not in ENDPOINTS:
            self._send_json(404, {"error": f"Unknown endpoint {path}", "available": list(ENDPOINTS.keys())})
            return
        try:
            data = query_oracle(ENDPOINTS[path])
            self._send_json(200, data)
        except Exception as exc:
            self._send_json(500, {"error": str(exc)})

    def _send_json(self, code: int, payload):
        body = json.dumps(payload).encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, fmt, *args):
        pass


if __name__ == "__main__":
    print(f"Starting Oracle PDB Grafana Bridge on http://0.0.0.0:{BRIDGE_PORT} -> {DB_DSN}")
    HTTPServer(("0.0.0.0", BRIDGE_PORT), Handler).serve_forever()
