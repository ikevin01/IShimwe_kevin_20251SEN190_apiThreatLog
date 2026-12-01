-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/triggers/04_trg_simple_guard_tables.sql
-- Purpose      : Simple BEFORE statement triggers enforcing weekday/holiday
--                restrictions on API_ENDPOINTS, REQUEST_LOGS, and
--                IP_QUARANTINE_LIST while auditing every attempt.
-- ============================================================================

CREATE OR REPLACE TRIGGER trg_guard_api_endpoints
BEFORE INSERT OR UPDATE OR DELETE ON api_endpoints
DECLARE
    v_op     VARCHAR2(10);
    v_reason VARCHAR2(400);
BEGIN
    v_op := CASE
                WHEN INSERTING THEN 'INSERT'
                WHEN UPDATING  THEN 'UPDATE'
                WHEN DELETING  THEN 'DELETE'
            END;

    v_reason := fn_check_dml_restriction;

    IF v_reason IS NOT NULL THEN
        pr_log_dml_audit('API_ENDPOINTS', v_op, 'DENIED', 0, v_reason);
        RAISE_APPLICATION_ERROR(-20050, v_reason);
    ELSE
        pr_log_dml_audit('API_ENDPOINTS', v_op, 'ALLOWED', 0, 'Permitted on non-holiday weekend.');
    END IF;
END trg_guard_api_endpoints;
/
SHOW ERRORS TRIGGER trg_guard_api_endpoints;

CREATE OR REPLACE TRIGGER trg_guard_request_logs
BEFORE INSERT OR UPDATE OR DELETE ON request_logs
DECLARE
    v_op     VARCHAR2(10);
    v_reason VARCHAR2(400);
BEGIN
    v_op := CASE
                WHEN INSERTING THEN 'INSERT'
                WHEN UPDATING  THEN 'UPDATE'
                WHEN DELETING  THEN 'DELETE'
            END;

    v_reason := fn_check_dml_restriction;

    IF v_reason IS NOT NULL THEN
        pr_log_dml_audit('REQUEST_LOGS', v_op, 'DENIED', 0, v_reason);
        RAISE_APPLICATION_ERROR(-20050, v_reason);
    ELSE
        pr_log_dml_audit('REQUEST_LOGS', v_op, 'ALLOWED', 0, 'Permitted on non-holiday weekend.');
    END IF;
END trg_guard_request_logs;
/
SHOW ERRORS TRIGGER trg_guard_request_logs;

CREATE OR REPLACE TRIGGER trg_guard_ip_quarantine
BEFORE INSERT OR UPDATE OR DELETE ON ip_quarantine_list
DECLARE
    v_op     VARCHAR2(10);
    v_reason VARCHAR2(400);
BEGIN
    v_op := CASE
                WHEN INSERTING THEN 'INSERT'
                WHEN UPDATING  THEN 'UPDATE'
                WHEN DELETING  THEN 'DELETE'
            END;

    v_reason := fn_check_dml_restriction;

    IF v_reason IS NOT NULL THEN
        pr_log_dml_audit('IP_QUARANTINE_LIST', v_op, 'DENIED', 0, v_reason);
        RAISE_APPLICATION_ERROR(-20050, v_reason);
    ELSE
        pr_log_dml_audit('IP_QUARANTINE_LIST', v_op, 'ALLOWED', 0, 'Permitted on non-holiday weekend.');
    END IF;
END trg_guard_ip_quarantine;
/
SHOW ERRORS TRIGGER trg_guard_ip_quarantine;