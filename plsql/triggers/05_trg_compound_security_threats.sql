-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/triggers/05_trg_compound_security_threats.sql
-- Purpose      : Compound trigger on SECURITY_THREATS enforcing weekday/holiday
--                rules, tracking affected rows without mutating-table errors,
--                and logging exact row counts in DML_AUDIT_LOG.
-- ============================================================================

CREATE OR REPLACE TRIGGER trg_compound_security_threats
FOR INSERT OR UPDATE OR DELETE ON security_threats
COMPOUND TRIGGER

    TYPE t_threat_id_list IS TABLE OF security_threats.threat_id%TYPE INDEX BY PLS_INTEGER;
    g_affected_ids t_threat_id_list;
    g_operation    VARCHAR2(10);
    g_denial_msg   VARCHAR2(400);

    BEFORE STATEMENT IS
    BEGIN
        g_affected_ids.DELETE;
        g_operation := CASE
                           WHEN INSERTING THEN 'INSERT'
                           WHEN UPDATING  THEN 'UPDATE'
                           WHEN DELETING  THEN 'DELETE'
                       END;

        g_denial_msg := fn_check_dml_restriction;

        IF g_denial_msg IS NOT NULL THEN
            pr_log_dml_audit('SECURITY_THREATS', g_operation, 'DENIED', 0, g_denial_msg);
            RAISE_APPLICATION_ERROR(-20050, g_denial_msg);
        END IF;
    END BEFORE STATEMENT;

    BEFORE EACH ROW IS
    BEGIN
        IF INSERTING OR UPDATING THEN
            IF :NEW.risk_score < 0 OR :NEW.risk_score > 100 THEN
                pr_log_dml_audit('SECURITY_THREATS', g_operation, 'DENIED', 0,
                                 'Invalid risk_score outside 0-100 range.');
                RAISE_APPLICATION_ERROR(-20051, 'Risk score must remain between 0 and 100.');
            END IF;
        END IF;
    END BEFORE EACH ROW;

    AFTER EACH ROW IS
        v_id security_threats.threat_id%TYPE;
    BEGIN
        v_id := COALESCE(:NEW.threat_id, :OLD.threat_id);
        g_affected_ids(g_affected_ids.COUNT + 1) := v_id;
    END AFTER EACH ROW;

    AFTER STATEMENT IS
    BEGIN
        pr_log_dml_audit(
            p_target_table   => 'SECURITY_THREATS',
            p_operation_type => g_operation,
            p_action_status  => 'ALLOWED',
            p_rows_affected  => g_affected_ids.COUNT,
            p_details        => 'Compound trigger committed ' || g_affected_ids.COUNT || ' row(s) on permitted day.'
        );
        g_affected_ids.DELETE;
    END AFTER STATEMENT;

END trg_compound_security_threats;
/
SHOW ERRORS TRIGGER trg_compound_security_threats;