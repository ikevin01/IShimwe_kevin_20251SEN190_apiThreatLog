-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/triggers/03_pr_log_dml_audit.sql
-- Purpose      : Autonomous transaction procedure that persists every ALLOWED
--                and DENIED DML attempt into DML_AUDIT_LOG even if the main
--                transaction rolls back due to RAISE_APPLICATION_ERROR.
-- ============================================================================

CREATE OR REPLACE PROCEDURE pr_log_dml_audit (
    p_target_table   IN dml_audit_log.target_table%TYPE,
    p_operation_type IN dml_audit_log.operation_type%TYPE,
    p_action_status  IN dml_audit_log.action_status%TYPE,
    p_rows_affected  IN dml_audit_log.rows_affected%TYPE DEFAULT 0,
    p_details        IN dml_audit_log.details%TYPE DEFAULT NULL
)
IS
    PRAGMA AUTONOMOUS_TRANSACTION;
BEGIN
    INSERT INTO dml_audit_log (
        db_user,
        os_user,
        action_timestamp,
        target_table,
        operation_type,
        action_status,
        rows_affected,
        details
    ) VALUES (
        SYS_CONTEXT('USERENV', 'SESSION_USER'),
        SYS_CONTEXT('USERENV', 'OS_USER'),
        SYSTIMESTAMP,
        UPPER(TRIM(p_target_table)),
        UPPER(TRIM(p_operation_type)),
        UPPER(TRIM(p_action_status)),
        NVL(p_rows_affected, 0),
        SUBSTR(p_details, 1, 400)
    );

    COMMIT;
EXCEPTION
    WHEN OTHERS THEN
        ROLLBACK;
        RAISE;
END pr_log_dml_audit;
/
SHOW ERRORS PROCEDURE pr_log_dml_audit;