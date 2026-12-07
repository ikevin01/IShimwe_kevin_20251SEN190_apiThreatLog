# ============================================================================
# Student Name : Ishimwe Kevin
# Student ID   : 20251SEN190
# Group        : Group B
# Project Name : Automated Threat Detection and API Anomaly Logging Engine
# File         : innovation/app.py
# Purpose      : Live Streamlit SOC Dashboard & Interactive API Ingestion App
#                connected directly to Oracle PDB B_20251SEN190_KEVIN_API_DB.
# ============================================================================

import csv
import io
import os
import subprocess
import streamlit as st

st.set_page_config(
    page_title="API Threat Detection & Anomaly SOC",
    page_icon="🛡️",
    layout="wide",
)

DB_DSN = os.getenv("ORACLE_DSN", "localhost:1521/B_20251SEN190_KEVIN_API_DB")
DB_USER = os.getenv("ORACLE_USER", "KEVIN_ADMIN")
DB_PASSWORD = os.getenv("ORACLE_PASSWORD", "")
CONTAINER_NAME = os.getenv("ORACLE_CONTAINER", "oracle23c")


def run_sqlplus(sql_body: str) -> str:
    if not DB_PASSWORD:
        raise RuntimeError(
            "ORACLE_PASSWORD environment variable is not set. "
            "Export ORACLE_PASSWORD before launching Streamlit."
        )
    conn_str = f'{DB_USER}/"{DB_PASSWORD}"@{DB_DSN}'
    cmd = ["docker", "exec", "-i", CONTAINER_NAME, "sqlplus", "-S", conn_str]
    proc = subprocess.run(cmd, input=sql_body, text=True, capture_output=True)
    output = (proc.stdout or "") + (proc.stderr or "")
    for line in output.splitlines():
        if line.startswith("ORA-") or line.startswith("ERROR") or line.startswith("SP2-"):
            raise RuntimeError(output.strip())
    return output


def fetch_rows(query: str) -> list:
    script = f"""
SET MARKUP CSV ON QUOTE ON
SET FEEDBACK OFF PAGESIZE 50000 LINESIZE 32767 TRIMSPOOL ON
{query.rstrip(';')};
EXIT;
"""
    raw = run_sqlplus(script).strip()
    if not raw:
        return []
    reader = csv.DictReader(io.StringIO(raw))
    return [dict(row) for row in reader]


def render_table(rows: list):
    if not rows:
        st.info("No records found.")
        return
    headers = list(rows[0].keys())
    header_line = "| " + " | ".join(headers) + " |"
    sep_line = "| " + " | ".join(["---"] * len(headers)) + " |"
    body_lines = []
    for r in rows:
        vals = [str(r.get(h, "") or "").replace("|", "\\|").replace("\n", " ") for h in headers]
        body_lines.append("| " + " | ".join(vals) + " |")
    st.markdown("\n".join([header_line, sep_line] + body_lines))


st.title("🛡️ Automated Threat Detection & API Anomaly Logging Engine")
st.caption("Live Interactive SOC Console | Oracle 23c PDB: `B_20251SEN190_KEVIN_API_DB` | Schema: `KEVIN_ADMIN`")

try:
    pdb_info = fetch_rows(
        "SELECT SYS_CONTEXT('USERENV', 'CON_NAME') AS PDB_NAME, "
        "SYS_CONTEXT('USERENV', 'SESSION_USER') AS DB_USER, "
        "TO_CHAR(SYSDATE, 'YYYY-MM-DD (DY)') AS SERVER_DATE FROM DUAL"
    )[0]
    c1, c2, c3 = st.columns(3)
    c1.success(f"Connected PDB: **{pdb_info['PDB_NAME']}**")
    c2.info(f"Session User: **{pdb_info['DB_USER']}**")
    c3.warning(f"Database Date: **{pdb_info['SERVER_DATE']}**")
except Exception as exc:
    st.error(f"Database connection error: {exc}")
    st.stop()

kpis = fetch_rows("""
    SELECT
        (SELECT COUNT(*) FROM request_logs) AS TOTAL_REQUESTS,
        (SELECT COUNT(*) FROM security_threats) AS TOTAL_THREATS,
        (SELECT COUNT(*) FROM ip_quarantine_list WHERE is_active = 'Y') AS ACTIVE_BANS,
        (SELECT COUNT(*) FROM dml_audit_log WHERE action_status = 'DENIED') AS DENIED_DML
    FROM dual
""")[0]

k1, k2, k3, k4 = st.columns(4)
k1.metric("Total API Requests", int(kpis["TOTAL_REQUESTS"]))
k2.metric("Detected Threats", int(kpis["TOTAL_THREATS"]))
k3.metric("Active IP Quarantines", int(kpis["ACTIVE_BANS"]))
k4.metric("Denied DML Attempts", int(kpis["DENIED_DML"]))

tab1, tab2, tab3, tab4 = st.tabs([
    "📊 Threat Analytics",
    "⚡ Live Request Ingestion (PL/SQL)",
    "🔍 Safe Threat Search (SQLi Guard)",
    "📜 DML Audit Log & Quarantines",
])

with tab1:
    col_a, col_b = st.columns(2)
    with col_a:
        st.subheader("Threats by Attack Category")
        rows_cat = fetch_rows("""
            SELECT threat_type, COUNT(*) AS threat_count, ROUND(AVG(risk_score), 1) AS avg_risk
              FROM security_threats
             GROUP BY threat_type
             ORDER BY threat_count DESC
        """)
        max_cnt = max((int(r["THREAT_COUNT"]) for r in rows_cat), default=1)
        for r in rows_cat:
            cnt = int(r["THREAT_COUNT"])
            st.write(f"**{r['THREAT_TYPE']}** — `{cnt}` threats (Avg Risk: `{r['AVG_RISK']}`)")
            st.progress(cnt / max_cnt)
        render_table(rows_cat)

    with col_b:
        st.subheader("Endpoint Threat Severity Ranking (Window DENSE_RANK)")
        rows_ep = fetch_rows("""
            SELECT ae.endpoint_id, ae.http_method, ae.endpoint_path,
                   COUNT(st.threat_id) AS threats,
                   ROUND(AVG(st.risk_score), 2) AS avg_risk,
                   DENSE_RANK() OVER (ORDER BY COUNT(st.threat_id) DESC, AVG(st.risk_score) DESC) AS severity_rank
              FROM api_endpoints ae
              JOIN request_logs rl ON ae.endpoint_id = rl.endpoint_id
              JOIN security_threats st ON rl.log_id = st.log_id
             GROUP BY ae.endpoint_id, ae.http_method, ae.endpoint_path
             ORDER BY severity_rank
        """)
        render_table(rows_ep)

with tab2:
    st.subheader("Submit Live API Traffic via `PKG_THREAT_ENGINE.SP_INGEST_AND_EVALUATE`")
    st.markdown(
        "All business rules and temporal governance triggers execute inside Oracle PL/SQL. "
        "Submitting on a **weekday (Mon–Fri)** or **upcoming-month holiday** is automatically blocked "
        "by `TRG_GUARD_REQUEST_LOGS` and recorded as `DENIED` in `DML_AUDIT_LOG`."
    )

    ep_rows = fetch_rows("SELECT endpoint_id, http_method || ' ' || endpoint_path AS LABEL FROM api_endpoints ORDER BY endpoint_id")
    ep_map = {r["LABEL"]: int(r["ENDPOINT_ID"]) for r in ep_rows}

    with st.form("ingest_form"):
        selected_ep = st.selectbox("Target API Endpoint", list(ep_map.keys()))
        f1, f2, f3 = st.columns(3)
        source_ip = f1.text_input("Source IP", value="203.0.113.42")
        body_len = f2.number_input("Body Length (bytes)", min_value=0, max_value=10485760, value=512)
        http_status = f3.number_input("HTTP Status", min_value=100, max_value=599, value=403)

        l1, l2, l3, l4, l5 = st.columns(5)
        url_spec = l1.number_input("URL Special Chars", min_value=0, value=6)
        url_bad = l2.number_input("URL Badwords", min_value=0, value=2)
        body_spec = l3.number_input("Body Special Chars", min_value=0, value=5)
        body_bad = l4.number_input("Body Badwords", min_value=0, value=1)
        ml_pred = l5.selectbox("ML Model Flag", [1, 0])

        submitted = st.form_submit_button("Ingest & Evaluate Request in Oracle")

    if submitted:
        safe_ip = source_ip.replace("'", "''")
        plsql_call = f"""
SET SERVEROUTPUT ON FEEDBACK OFF
DECLARE
    v_log_id     NUMBER;
    v_threat_id  NUMBER;
    v_risk_score NUMBER;
    v_escalated  NUMBER := 0;
BEGIN
    pkg_threat_engine.sp_ingest_and_evaluate(
        p_endpoint_id        => {ep_map[selected_ep]},
        p_source_ip          => '{safe_ip}',
        p_body_length        => {int(body_len)},
        p_http_status        => {int(http_status)},
        p_url_special_chars  => {int(url_spec)},
        p_url_badwords       => {int(url_bad)},
        p_body_special_chars => {int(body_spec)},
        p_body_badwords      => {int(body_bad)},
        p_actual_class       => {int(ml_pred)},
        p_model_prediction   => {int(ml_pred)},
        p_out_log_id         => v_log_id,
        p_out_threat_id      => v_threat_id,
        p_out_risk_score     => v_risk_score,
        p_out_escalated      => v_escalated
    );
    COMMIT;
    DBMS_OUTPUT.PUT_LINE('ALLOWED & Committed: log_id=' || v_log_id ||
                         ', threat_id=' || v_threat_id || ', risk_score=' || v_risk_score);
END;
/
EXIT;
"""
        try:
            res = run_sqlplus(plsql_call).strip()
            st.success(res)
        except Exception as db_err:
            st.error(f"Blocked by Oracle PL/SQL Trigger / Rule:\n{db_err}")

with tab3:
    st.subheader("SQL Injection Protected Search (`SP_SEARCH_THREATS_SAFE`)")
    search_val = st.text_input("Enter Threat Category (try `' OR '1'='1` to test SQLi defense)", value="URL_SQLI_XSS")
    if st.button("Run Safe Parameterized Search"):
        escaped_val = search_val.replace("'", "''")
        plsql_search = f"""
SET SERVEROUTPUT ON FEEDBACK OFF
DECLARE
    v_cnt NUMBER := 0;
BEGIN
    sp_search_threats_safe('{escaped_val}', v_cnt);
    DBMS_OUTPUT.PUT_LINE('Safe Query Result: ' || v_cnt || ' matching threat record(s) found.');
END;
/
EXIT;
"""
        try:
            res = run_sqlplus(plsql_search).strip()
            st.success(res)
        except Exception as db_err:
            st.error(f"Security Guard Rejected Input:\n{db_err}")

with tab4:
    st.subheader("Recent DML Audit Log (`ALLOWED` & `DENIED` Attempts)")
    rows_audit = fetch_rows("""
        SELECT audit_id, db_user, TO_CHAR(action_timestamp, 'YYYY-MM-DD HH24:MI:SS') AS action_time,
               target_table, operation_type, action_status, rows_affected, details
          FROM dml_audit_log
         ORDER BY audit_id DESC
         FETCH FIRST 25 ROWS ONLY
    """)
    render_table(rows_audit)

    st.subheader("Active IP Quarantine List")
    rows_q = fetch_rows("""
        SELECT quarantine_id, threat_id, blocked_ip, block_reason, is_active,
               TO_CHAR(quarantined_at, 'YYYY-MM-DD HH24:MI:SS') AS quarantined_at,
               TO_CHAR(expires_at, 'YYYY-MM-DD HH24:MI:SS') AS expires_at
          FROM ip_quarantine_list
         ORDER BY quarantine_id DESC
    """)
    render_table(rows_q)
