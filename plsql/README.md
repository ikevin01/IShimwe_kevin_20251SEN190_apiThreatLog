# Phase V: PL/SQL Business Logic & Analytical Architecture
**Student:** Ishimwe Kevin | **Student ID:** 20251SEN190 | **Group:** Group B  
**Project:** Automated Threat Detection and API Anomaly Logging Engine  
**Database / Schema:** `B_20251SEN190_KEVIN_API_DB` (`KEVIN_ADMIN`)

---

## Design Questions & Architectural Decisions

### 1. Which business problem does each of your procedures and functions solve, and why should that logic live in the database rather than in the application?

Each subprogram enforces core security, ingestion, and mitigation rules directly beside the data:

* **Functions (`plsql/functions/`):**
  * `FN_CALC_RISK_SCORE`: Computes a normalized threat risk score (`0–100`) from lexical anomaly indicators (`path_badwords`, `query_badwords`, `body_badwords`, special-character density) in `REQUEST_LEXICAL_METRICS` combined with `model_prediction`.
  * `FN_IS_IP_QUARANTINED`: Validates whether an incoming `source_ip` currently holds an `ACTIVE`, non-expired entry in `IP_QUARANTINE_LIST`.
  * `FN_VALIDATE_HTTP_REQUEST`: Validates HTTP method allowlists, payload byte bounds, and HTTP status codes (`100–599`) before traffic is persisted.
  * `FN_GET_ENDPOINT_THREAT_RATE`: Looks up the historical percentage of flagged requests for a specific `endpoint_id` across `REQUEST_LOGS` and `SECURITY_THREATS`.
* **Procedures (`plsql/procedures/`):**
  * `SP_INGEST_API_REQUEST`: Atomically validates and inserts an incoming API call into `REQUEST_LOGS` and its lexical profile into `REQUEST_LEXICAL_METRICS`, returning `p_log_id` (`OUT`).
  * `SP_EVALUATE_AND_QUARANTINE`: Scores a logged request, records confirmed or predicted anomalies into `SECURITY_THREATS`, and automatically inserts high-risk source IPs into `IP_QUARANTINE_LIST` while incrementing a caller-tracked escalation counter (`IN OUT`).
  * `SP_BATCH_SCAN_UNSCORED_LOGS`: Uses an explicit cursor with `BULK COLLECT ... LIMIT 50` and `FORALL` to evaluate unscored requests in bulk and populate `SECURITY_THREATS` without row-by-row context switching.
  * `SP_RELEASE_EXPIRED_QUARANTINES`: Transitions `ACTIVE` bans in `IP_QUARANTINE_LIST` whose `expires_at` timestamp has passed to `EXPIRED`, returning the released count (`OUT`).
* **Package (`plsql/packages/PKG_THREAT_ENGINE`):** Groups the ingestion, evaluation, quarantine management, and batch-scanning routines under a single cohesive API while encapsulating internal attack-vector classification (`PR_CLASSIFY_ATTACK_VECTOR`) and severity-tier mapping (`FN_MAP_SEVERITY_TIER`) as private subprograms.

**Why this logic belongs in the database:**
1. **Zero-bypass security:** Multiple ingestion channels (REST gateway, ETL batch loaders, manual admin replays) write to `REQUEST_LOGS`. Placing validation, scoring, and IP quarantine inside PL/SQL guarantees no client application can insert raw traffic while bypassing threat scoring or quarantine checks.
2. **Elimination of network round-trips:** `SP_BATCH_SCAN_UNSCORED_LOGS` evaluates hundreds of rows across `REQUEST_LOGS`, `REQUEST_LEXICAL_METRICS`, and `SECURITY_THREATS` inside the Oracle engine using `BULK COLLECT`/`FORALL`, avoiding thousands of client-to-DB round-trips.
3. **Transactional atomicity:** Parent-child inserts (`REQUEST_LOGS` $\rightarrow$ `REQUEST_LEXICAL_METRICS` and `SECURITY_THREATS` $\rightarrow$ `IP_QUARANTINE_LIST`) execute within a single database ACID unit.

---

### 2. How will your code keep working if the data type or size of a column changes later?

Every variable, parameter, and record structure in our PL/SQL subprograms uses **anchored declarations (`%TYPE` and `%ROWTYPE`)** rather than hardcoded scalar widths:

* **Column-level anchoring (`%TYPE`):** Parameters and local variables mirror exact table columns—for example:
  * `p_source_ip IN request_logs.source_ip%TYPE`
  * `p_endpoint_path IN api_endpoints.endpoint_path%TYPE`
  * `v_risk_score security_threats.risk_score%TYPE`
  * `v_threat_type security_threats.threat_type%TYPE`
* **Row-level anchoring (`%ROWTYPE`):** Explicit cursors and bulk-fetch collections anchor directly to cursor or table structures (e.g., `TYPE t_unscored_tab IS TABLE OF cur_unscored_requests%ROWTYPE`), ensuring schema alterations such as widening `source_ip` from `VARCHAR2(45)` to `VARCHAR2(64)` or `request_body` from `VARCHAR2(4000)` to `CLOB` require only a package/subprogram recompile with zero code edits.

---

### 3. Which values in your code might change in the future, and how will you avoid writing them directly into the code?

Security thresholds, scoring weights, quarantine durations, and batch sizes evolve as attack patterns shift. To avoid magic numbers scattered across SQL and PL/SQL blocks, all tunable policy values are centralized as **`CONSTANT` declarations in the `PKG_THREAT_ENGINE` package specification**:

| Constant Name | Initial Value | Purpose |
| :--- | :--- | :--- |
| `c_risk_flag_threshold` | `50` | Minimum risk score required to record an entry in `SECURITY_THREATS` |
| `c_quarantine_threshold` | `80` | Minimum risk score triggering automatic IP quarantine in `IP_QUARANTINE_LIST` |
| `c_default_quarantine_hrs` | `24` | Default ban duration (in hours) before automatic expiration |
| `c_weight_badword` | `15` | Risk points added per SQLi/XSS keyword match (`path/query/body_badwords`) |
| `c_weight_special_char` | `2` | Risk points added per anomalous special character |
| `c_weight_ml_prediction` | `35` | Baseline score boost when `model_prediction = 1` |
| `c_bulk_batch_limit` | `50` | `LIMIT` clause size for `BULK COLLECT` cursor fetching |

Updating a security threshold requires editing a single constant in `PKG_THREAT_ENGINE` rather than hunting through individual functions and procedures.

---

### 4. Which Oracle errors can each subprogram raise, and how will you turn them into messages a user can understand?

Every subprogram handles both **predefined Oracle exceptions** and **user-defined business exceptions** (`PRAGMA EXCEPTION_INIT` and `RAISE_APPLICATION_ERROR` in the `-20001` to `-20099` range), translating low-level `ORA-` codes into clear, actionable messages without exposing internal stack traces:

* **`NO_DATA_FOUND` (`ORA-01403`):** Raised when an `endpoint_id` or `log_id` lookup finds no matching parent record $\rightarrow$ translated to `RAISE_APPLICATION_ERROR(-20001, 'Referenced API endpoint or request log ID does not exist.')`.
* **`TOO_MANY_ROWS` (`ORA-01422`):** Raised if a lookup query unexpectedly matches multiple records $\rightarrow$ translated to `RAISE_APPLICATION_ERROR(-20002, 'Ambiguous lookup: multiple active records matched the criteria.')`.
* **`DUP_VAL_ON_INDEX` (`ORA-00001`):** Raised on duplicate `raw_record_hash`, duplicate `(http_method, endpoint_path)`, or duplicate active IP in `IP_QUARANTINE_LIST` $\rightarrow$ caught gracefully (e.g., updating existing quarantine expiry or raising `-20003: 'Duplicate API request hash or already-quarantined IP address.'`).
* **`VALUE_ERROR` / `INVALID_NUMBER` (`ORA-06502` / `ORA-01722`):** Caught when malformed lexical inputs are supplied $\rightarrow$ translated to `-20004: 'Invalid numeric or string format supplied to threat evaluation routine.'`.
* **Constraint violations (`ORA-02290` CHECK / `ORA-02291` FK parent missing):** Mapped via `PRAGMA EXCEPTION_INIT` to domain messages (`-20005: 'Request payload or HTTP status violates schema validation rules.'`).
* **User-defined business rules:** `e_ip_already_quarantined` (`-20010`), `e_invalid_http_method` (`-20011`), `e_negative_metric_input` (`-20012`), and `e_empty_batch_selection` (`-20013`).

---

### 5. Where should each `COMMIT` happen: inside the procedure or in the program that calls it? Why?

**Transaction control (`COMMIT` and full `ROLLBACK`) belongs in the calling program / orchestrator**, while individual procedures use **named `SAVEPOINT`s and partial `ROLLBACK TO SAVEPOINT`** for local atomicity:

1. **Multi-step composability:** A caller frequently invokes `SP_INGEST_API_REQUEST` followed immediately by `SP_EVALUATE_AND_QUARANTINE` as one logical ingestion workflow. If `SP_INGEST_API_REQUEST` executed an internal `COMMIT`, a subsequent failure in `SP_EVALUATE_AND_QUARANTINE` could not roll back the newly inserted `REQUEST_LOGS` row, leaving unscored traffic in the database.
2. **Testability and safe rollback:** Keeping `COMMIT` in the caller allows our test suite (`tests/12_plsql_test_suite.sql`) to execute full end-to-end tests and roll back test fixtures cleanly without polluting the 146 production ETL records.
3. **Partial failure protection:** Inside multi-table procedures like `SP_INGEST_API_REQUEST`, we establish `SAVEPOINT sp_before_ingest;` at entry and execute `ROLLBACK TO sp_before_ingest;` inside the `EXCEPTION` block before re-raising, guaranteeing that a failure inserting into `REQUEST_LEXICAL_METRICS` leaves zero orphaned rows in `REQUEST_LOGS`. *(The sole exception is an `AUTONOMOUS_TRANSACTION` audit logger if needed, which commits its own audit entry independently without committing the caller's business transaction.)*

---

### 6. What does each window-function result tell you about your business, and what decision could someone make from it?

Our analytical suite (`plsql/analytics/11_window_function_analytics.sql`) implements four window-function analyses:

1. **Endpoint Threat Severity Ranking (`DENSE_RANK() OVER (ORDER BY threat_count DESC, avg_risk_score DESC)`):**
   * **Business insight:** Identifies which specific API routes (`endpoint_path` + `http_method`) attract the highest volume and highest average risk score of malicious payloads.
   * **Actionable decision:** Security engineers can prioritize WAF rule tightening, stricter rate limiting, or authentication hardening on the top-3 ranked endpoints first.
2. **Per-IP Attack Escalation Velocity (`LAG(request_timestamp)` & `LAG(risk_score) OVER (PARTITION BY source_ip ORDER BY request_timestamp)`):**
   * **Business insight:** Measures the inter-arrival time (in seconds) and risk-score delta between consecutive requests from the same `source_ip`, distinguishing slow background probes from rapid automated SQLi/fuzzing bursts.
   * **Actionable decision:** SOC analysts can lower the automated quarantine threshold for IPs exhibiting rapid positive risk-score acceleration (`risk_score - prev_risk_score >= 30` within `< 10` seconds).
3. **Cumulative Threat Exposure Trend (`SUM(is_threat) OVER (ORDER BY request_timestamp ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW)`):**
   * **Business insight:** Tracks the running total of detected threats and cumulative malicious payload bytes across the traffic timeline to spot sudden attack waves.
   * **Actionable decision:** Infrastructure leads can trigger auto-scaling or temporary traffic throttling when the cumulative threat slope spikes above baseline hourly capacity.
4. **Top Offending IP Within Each Threat Category (`ROW_NUMBER() OVER (PARTITION BY threat_type ORDER BY risk_score DESC, detected_at ASC)`):**
   * **Business insight:** Isolates the single highest-risk source IP per attack vector (`SQL_INJECTION`, `XSS`, `PATH_TRAVERSAL`, `ANOMALY`).
   * **Actionable decision:** Incident responders can immediately export the #1 offender per category to upstream firewall blocklists and forensic incident reports.

---

### 7. How will you prove that every object you created compiled without errors?

After compiling every function, procedure, and package spec/body in `B_20251SEN190_KEVIN_API_DB` under `KEVIN_ADMIN`, we verify compilation health through two Oracle data dictionary checks (captured in `screenshots/`):

1. **`SHOW ERRORS` in SQL\*Plus** immediately after each `CREATE OR REPLACE` script, confirming `No errors.` on every object.
2. **Data Dictionary Status Query (`USER_OBJECTS` / `DBA_OBJECTS` and `DBA_ERRORS`):**
   ```sql
   SELECT object_name, object_type, status, last_ddl_time
   FROM dba_objects
   WHERE owner = 'KEVIN_ADMIN'
     AND object_type IN ('FUNCTION', 'PROCEDURE', 'PACKAGE', 'PACKAGE BODY')
   ORDER BY object_type, object_name;

   SELECT name, type, line, position, text
   FROM dba_errors
   WHERE owner = 'KEVIN_ADMIN';
   ```

   Every Phase V object must appear with `STATUS = 'VALID'` and `DBA_ERRORS` must return `0 rows selected`.

---

### 8. What naming convention will you use for procedures, functions, packages, cursors, exceptions, parameters and variables, and why does a convention matter?

All Phase V code follows a strict prefix-based `SNAKE_CASE` convention:

| Identifier Type | Prefix | Example |
| :--- | :--- | :--- |
| **Package (Spec & Body)** | `PKG_` | `PKG_THREAT_ENGINE` |
| **Standalone / Public Procedure** | `SP_` | `SP_INGEST_API_REQUEST`, `SP_EVALUATE_AND_QUARANTINE` |
| **Private Package Procedure** | `PR_` | `PR_CLASSIFY_ATTACK_VECTOR` |
| **Function (Public / Private)** | `FN_` | `FN_CALC_RISK_SCORE`, `FN_IS_IP_QUARANTINED` |
| **Explicit Cursor** | `CUR_` | `CUR_UNSCORED_REQUESTS` |
| **Collection / Record Type** | `T_` / `R_` | `T_UNSCORED_TAB`, `R_REQUEST_REC` |
| **Exception** | `E_` | `E_IP_ALREADY_QUARANTINED`, `E_INVALID_HTTP_METHOD` |
| **Subprogram Parameter** | `P_` | `p_log_id`, `p_source_ip`, `p_escalated_count` |
| **Local Variable** | `V_` | `v_risk_score`, `v_threat_type`, `v_rows_updated` |
| **Constant** | `C_` | `c_quarantine_threshold`, `c_bulk_batch_limit` |

**Why this convention matters:**
* **Prevents SQL/PL/SQL name collisions:** Prefixing parameters (`p_source_ip`) and variables (`v_source_ip`) eliminates the classic Oracle scoping bug where an unprefixed column name in a `WHERE source_ip = source_ip` clause resolves to the table column instead of the PL/SQL variable (which would match every row in the table).
* **Immediate readability & scope clarity:** Any reviewer reading a 100-line package body can instantly distinguish a constant (`c_`), parameter (`p_`), local variable (`v_`), cursor (`cur_`), or custom exception (`e_`) without scrolling back to the `DECLARE` section.