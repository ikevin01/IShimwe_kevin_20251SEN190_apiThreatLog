-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : queries/phase6_audit_queries.sql
-- Purpose      : Audit log inspection queries summarizing ALLOWED vs DENIED
--                DML attempts by user, table, operation, and timestamp.
-- ============================================================================

SET PAGESIZE 100 LINESIZE 150
COLUMN db_user FORMAT A16
COLUMN target_table FORMAT A22
COLUMN operation_type FORMAT A15
COLUMN action_status FORMAT A10
COLUMN details FORMAT A55

-- 1. Full chronological audit trail
SELECT audit_id,
       db_user,
       TO_CHAR(action_timestamp, 'YYYY-MM-DD HH24:MI:SS') AS action_time,
       target_table,
       operation_type,
       action_status,
       rows_affected,
       details
  FROM dml_audit_log
 ORDER BY audit_id DESC;

-- 2. Summary breakdown by table, operation, and ALLOWED vs DENIED status
SELECT target_table,
       operation_type,
       action_status,
       COUNT(*) AS attempt_count,
       SUM(rows_affected) AS total_rows_affected
  FROM dml_audit_log
 GROUP BY target_table, operation_type, action_status
 ORDER BY target_table, operation_type, action_status;