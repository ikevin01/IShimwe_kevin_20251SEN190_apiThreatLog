# Phase VI Report: Advanced Programming, Auditing, Security & Performance Tracing
**Student:** Ishimwe Kevin | **Student ID:** 20251SEN190 | **Group:** Group B  
**Project:** Automated Threat Detection and API Anomaly Logging Engine  
**Database / Schema:** `B_20251SEN190_KEVIN_API_DB` (`KEVIN_ADMIN`)

---

## 1. Holidays: Determining "Upcoming Month" & Month/Year Rollover Behavior
`FN_CHECK_DML_RESTRICTION` (`plsql/triggers/02_fn_check_dml_restriction.sql`) determines the upcoming month dynamically from the active date (`v_eval_date`) using Oracle's calendar-aware `ADD_MONTHS`, `TRUNC(..., 'MM')`, and `LAST_DAY` functions:
* `v_next_month_start := TRUNC(ADD_MONTHS(v_eval_date, 1), 'MM');`
* `v_next_month_end   := LAST_DAY(ADD_MONTHS(v_eval_date, 1));`

**End-of-month and end-of-year rollover behavior:**
* **Year rollover:** When `v_eval_date` is **December 15, 2026**, `ADD_MONTHS(DATE '2026-12-15', 1)` automatically advances the calendar year to **January 2027**, producing `2027-01-01` through `2027-01-31` and matching New Year's Day (`2027-01-01`) and Day After New Year's Day (`2027-01-02`) stored in `HOLIDAYS`.
* **Month-end clamping:** When `v_eval_date` is **January 31, 2027**, `ADD_MONTHS(DATE '2027-01-31', 1)` cleanly snaps to **February 28, 2027** without raising `ORA-01839: date not valid for month specified`.

---

## 2. Triggers: Why a Compound Trigger Was Necessary vs. Simple Triggers
Simple statement-level triggers (`TRG_GUARD_API_ENDPOINTS`, `TRG_GUARD_REQUEST_LOGS`, and `TRG_GUARD_IP_QUARANTINE` in `plsql/triggers/04_trg_simple_guard_tables.sql`) are ideal when blocking or permitting an entire DML statement before touching any rows. However, `SECURITY_THREATS` required **both** statement-level date governance (checking the weekday/holiday rule once per statement rather than redundantly per row) **and** row-level validation/counting (`:NEW.risk_score` range validation plus recording the exact number of affected `threat_id` rows in `DML_AUDIT_LOG`).

If separate simple row-level triggers were used to inspect or count affected rows in `SECURITY_THREATS` during multi-row operations, Oracle would raise **`ORA-04091: table KEVIN_ADMIN.SECURITY_THREATS is mutating, trigger/function may not see it`**. The compound trigger (`TRG_COMPOUND_SECURITY_THREATS` in `plsql/triggers/05_trg_compound_security_threats.sql`) eliminates this problem by sharing an in-memory PL/SQL collection (`g_affected_ids`) across `BEFORE STATEMENT`, `BEFORE EACH ROW`, `AFTER EACH ROW`, and `AFTER STATEMENT`, writing a single consolidated audit entry with the exact `rows_affected` count at `AFTER STATEMENT`.

---

## 3. Auditing: Preserving Denied Attempts Despite Statement Rollback
When a trigger rejects a forbidden DML statement with `RAISE_APPLICATION_ERROR(-20050, ...)`, Oracle rolls back the triggering DML statement and any uncommitted work inside the same transaction. If the trigger inserted directly into `DML_AUDIT_LOG`, the audit row would be rolled back along with the denied operation.

To guarantee every `DENIED` attempt is permanently recorded, `PR_LOG_DML_AUDIT` (`plsql/triggers/03_pr_log_dml_audit.sql`) is declared with **`PRAGMA AUTONOMOUS_TRANSACTION`** and executes its own `COMMIT`. Oracle suspends the caller's main transaction, commits the audit entry in an independent child transaction, and then resumes the main transaction where `RAISE_APPLICATION_ERROR` cancels the unauthorized table change while leaving the audit trail intact (verified in `DML_AUDIT_LOG` IDs `1`, `2`, `3`, `9`, and `10`).

---

## 4. Performance: TKPROF Comparison of Traced Transactions
Two 100-row risk-scoring workloads were traced under `SQL_TRACE = TRUE` and formatted with `tkprof` (`trace/tx1_row_by_row_tkprof.txt` and `trace/tx2_set_based_tkprof.txt`):

| TKPROF Metric (`OVERALL TOTALS FOR ALL NON-RECURSIVE STATEMENTS`) | Transaction 1: Row-by-Row PL/SQL Loop (`TX1_ROW_BY_ROW`) | Transaction 2: Set-Based Join (`TX2_SET_BASED`) | Improvement |
| :--- | :---: | :---: | :---: |
| **Parse Count** | `7` (`0.09s` CPU / `0.09s` elapsed) | `6` (`0.03s` CPU / `0.03s` elapsed) | **67% faster parse** |
| **Execute Count** | `106` (`0.01s` CPU / `0.01s` elapsed) | `6` (`0.00s` CPU / `0.00s` elapsed) | **94% fewer executions** |
| **Fetch Count** | `106` (`0.00s` CPU / `0.00s` elapsed) | `6` (`0.00s` CPU / `0.00s` elapsed) | **94% fewer fetches** |
| **Total Calls (`Parse + Execute + Fetch`)** | `219` (`0.11s` CPU / `0.10s` elapsed) | `18` (`0.04s` CPU / `0.03s` elapsed) | **91.8% fewer calls** |
| **Buffer Gets (`query`)** | `212` | `34` | **84.0% fewer logical reads** |
| **Rows Processed** | `204` | `6` | Single set aggregation |

**Optimization Conclusion:** Row-by-row PL/SQL cursor loops generate 100 separate `Execute` and `Fetch` context switches between the PL/SQL and SQL engines plus `212` logical buffer gets (`query`) on `REQUEST_LEXICAL_METRICS`. Replacing row-by-row lookups with set-based SQL joins or `BULK COLLECT` + `FORALL` (used in `PKG_THREAT_ENGINE.SP_BATCH_SCAN_UNSCORED_LOGS`) reduces total database calls by **91.8%** and logical I/O by **84.0%**, ensuring low-latency scoring as API traffic scales.

---

## 5. Access Control: Database Privilege Architecture
Least-privilege Role-Based Access Control (RBAC) was enforced in `plsql/triggers/06_security_and_sqli_demo.sql`:
1. **`KEVIN_ADMIN` (Schema Owner):** Owns all base tables (`API_ENDPOINTS`, `REQUEST_LOGS`, `REQUEST_LEXICAL_METRICS`, `SECURITY_THREATS`, `IP_QUARANTINE_LIST`, `HOLIDAYS`, `DML_AUDIT_LOG`), triggers, functions, procedures, and `PKG_THREAT_ENGINE`.
2. **`API_ANALYST_ROLE` / `KEVIN_ANALYST` (SOC Analyst Role & User):** Granted only `CREATE SESSION`, `SELECT` on `KEVIN_ADMIN.SECURITY_THREATS` and `KEVIN_ADMIN.DML_AUDIT_LOG`, and `EXECUTE` on `KEVIN_ADMIN.PKG_THREAT_ENGINE`, with **zero** direct `INSERT`, `UPDATE`, or `DELETE` privileges on any base table. When `KEVIN_ANALYST` attempted `DELETE FROM kevin_admin.security_threats`, Oracle immediately blocked it with **`ORA-41900: missing DELETE privilege on "KEVIN_ADMIN"."SECURITY_THREATS"`**, and `INSERT INTO kevin_admin.api_endpoints` failed with **`ORA-00942: table or view does not exist`**.

---

## 6. SQL Injection: Vulnerability Vector, Testing & Prevention
* **Where SQL injection could occur:** Dynamic SQL string concatenation in threat lookup queries (for example, `'SELECT COUNT(*) FROM security_threats WHERE threat_type = ''' || p_input || ''''`), where passing `' OR '1'='1` alters the `WHERE` predicate to always evaluate to true.
* **How we tested it:** Executed `SP_SEARCH_THREATS_SAFE(''' OR ''1''=''1', v_match_count)` in `tests/13_phase6_trace_and_tests.sql`.
* **How we prevented it:**
  1. **Parameterized static SQL (`WHERE threat_type = UPPER(v_clean_input)`):** PL/SQL binds `v_clean_input` as a literal value rather than executable SQL syntax.
  2. **Input allowlisting & metacharacter filtering:** Rejects null/oversized inputs (`> 50` chars) or SQL injection patterns (`'`, `"`, `;`, `--`, `/*`, `OR 1=1`) with **`ORA-20061: Security alert: Potential SQL injection payload rejected`**, while logging the blocked attempt (`SELECT_SEARCH` / `DENIED`) into `DML_AUDIT_LOG`.

---

## 7. Testing Date-Dependent Rules on a Normal Weekday
Because `SYSDATE` during testing fell on a normal weekday (Tuesday, December 1, 2026), testing weekend and upcoming-month holiday enforcement without altering the Docker host clock required a session-scoped simulation context (`PKG_AUDIT_CONTEXT` in `plsql/triggers/02_fn_check_dml_restriction.sql`):
* `SET_SIMULATED_DATE(DATE '2026-12-02')` (Wednesday) proved weekday `INSERT`, `UPDATE`, and `DELETE` attempts are denied with `ORA-20050`.
* `SET_SIMULATED_DATE(DATE '2026-12-05')` (non-holiday Saturday) proved weekend `INSERT` operations succeed across both simple and compound triggers.
* `SET_SIMULATED_DATE(DATE '2027-01-02')` (public holiday in the upcoming month) proved holiday `INSERT` attempts are denied with `ORA-20050`, followed by `CLEAR_SIMULATED_DATE` so production triggers always evaluate `SYSDATE`.

---

## 8. Feedback on Phase VI
* **What worked well:** Combining `PRAGMA AUTONOMOUS_TRANSACTION` with a compound trigger provided complete audit visibility for both denied weekday attempts and permitted multi-row weekend DML without mutating-table errors.
* **What was difficult:** Designing deterministic tests for weekend and holiday date boundaries on a weekday and extracting raw `.trc` files from Oracle's diagnostic trace directory inside Docker for `tkprof` formatting.
* **What I would improve with more time:** Add a `DBMS_SCHEDULER` archival job to move `DML_AUDIT_LOG` records older than 90 days into a historical archive table and integrate automated alerts when repeated `DENIED` attempts originate from the same database or OS user.

---

## 9. Verification Screenshots
* `screenshots/09_phase6_triggers_and_tests.png` — Trigger compilation (`No errors.`), SQL Trace execution, weekday/holiday denials, weekend allow, and SQL injection block in `B_20251SEN190_KEVIN_API_DB`.
* `screenshots/10_phase6_audit_log_results.png` — `DML_AUDIT_LOG` entries showing `ALLOWED` and `DENIED` attempts with `DB_USER`, timestamps, and row counts.
* `screenshots/11_phase6_rbac_privilege_block.png` — `KEVIN_ANALYST` connected to `B_20251SEN190_KEVIN_API_DB`, allowed `SELECT` (`144` rows), and blocked `DELETE` (`ORA-41900`).
* `screenshots/12_phase6_tkprof_comparison.png` — `tkprof` summary comparison between `TX1_ROW_BY_ROW` (`219` calls, `212` buffer gets) and `TX2_SET_BASED` (`18` calls, `34` buffer gets).