# Phase V PL/SQL Test Results & Verification Log
**Student:** Ishimwe Kevin (`20251SEN190`) | **Group:** Group B  
**Database / Schema:** `B_20251SEN190_KEVIN_API_DB` (`KEVIN_ADMIN`)

| Test ID | Category | Subprogram Tested | Input Summary | Expected Result | Actual Result | Status |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **TC-01** | Normal | `SP_INGEST_API_REQUEST` & `FN_CALC_RISK_SCORE` | Benign `POST` (`body_length=256`, `special_chars=3`, `badwords=0`, `ml=0`) | Inserts parent & lexical rows; returns `risk_score = 6` | Inserted cleanly; returned `risk_score = 6` | **PASS** |
| **TC-02** | Edge Case | `SP_EVALUATE_AND_QUARANTINE` & `FN_IS_IP_QUARANTINED` | Boundary `risk_score = 50` (`1` URL badword + `ml=1`) and `0`-byte body | Creates `SECURITY_THREATS` row; does **not** quarantine IP (`'N'`) | Threat logged; `FN_IS_IP_QUARANTINED = 'N'`; `escalated_count = 0` | **PASS** |
| **TC-03** | Edge Case | `SP_EVALUATE_AND_QUARANTINE` | High-severity payload (`raw=100`, `risk_score = 100` cap) | Creates `SECURITY_THREATS` row; auto-quarantines IP (`'Y'`); increments `IN OUT` counter to `1` | `score = 100`, `quarantined = 'Y'`, `escalated_count = 1` | **PASS** |
| **TC-04** | Normal | `FN_GET_ENDPOINT_THREAT_RATE` & `FN_VALIDATE_HTTP_REQUEST` | Valid `endpoint_id`, `POST`, `512` bytes, `201` status | Returns numeric threat percentage (`0–100`) and `'VALID'` | Returned exact percentage and `'VALID'` | **PASS** |
| **TC-05** | Package / Bulk | `PKG_THREAT_ENGINE.SP_INGEST_AND_EVALUATE` & `SP_BATCH_SCAN_UNSCORED_LOGS` | Package end-to-end call + `BULK COLLECT LIMIT 50` / `FORALL` cursor scan | Atomically ingests/quarantines via private helpers; scans unscored logs in batches of 50 | Incremented `escalated_count` to `2` and scanned all unscored rows | **PASS** |
| **TC-06** | Normal | `PKG_THREAT_ENGINE.SP_RELEASE_EXPIRED_QUARANTINES` | Quarantine row with `expires_at` in the past | Updates `IS_ACTIVE = 'N'`; `FN_IS_IP_QUARANTINED` returns `'N'` | `released_count >= 1`; `FN_IS_IP_QUARANTINED = 'N'` | **PASS** |
| **TC-07a** | Invalid Input | `FN_VALIDATE_HTTP_REQUEST` | Disallowed HTTP method `'TRACE'` | Raises `ORA-20011: Unsupported HTTP method: TRACE.` | Caught `ORA-20011` cleanly | **PASS** |
| **TC-07b** | Invalid Input | `FN_CALC_RISK_SCORE` | Non-existent `log_id = 9999999` | Raises `ORA-20001: No lexical metrics found...` | Caught `ORA-20001` cleanly | **PASS** |
| **TC-07c** | Invalid Input | `FN_CALC_RISK_SCORE` | Invalid `model_prediction = 5` | Raises `ORA-20014: Model prediction flag must be 0 or 1.` | Caught `ORA-20014` cleanly | **PASS** |
| **TC-08** | Atomicity / Rollback | `SP_INGEST_API_REQUEST` | Negative `url_badwords = -2` after validation | Rolls back to `sp_before_ingest`; `REQUEST_LOGS` row count unchanged | Caught `ORA-20012`; `REQUEST_LOGS` count identical before & after | **PASS** |