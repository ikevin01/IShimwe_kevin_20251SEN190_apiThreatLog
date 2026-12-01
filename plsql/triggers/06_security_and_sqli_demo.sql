-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/triggers/06_security_and_sqli_demo.sql
-- Purpose      : Implements least-privilege RBAC (API_ANALYST_ROLE and user
--                KEVIN_ANALYST) and parameterized SQL injection defense.
-- ============================================================================

-- 1. Create least-privilege role and restricted analyst user
BEGIN
    EXECUTE IMMEDIATE 'DROP USER kevin_analyst CASCADE';
EXCEPTION WHEN OTHERS THEN NULL;
END;
/

BEGIN
    EXECUTE IMMEDIATE 'DROP ROLE api_analyst_role';
EXCEPTION WHEN OTHERS THEN NULL;
END;
/

CREATE ROLE api_analyst_role;
GRANT CREATE SESSION TO api_analyst_role;
GRANT SELECT ON kevin_admin.security_threats TO api_analyst_role;
GRANT SELECT ON kevin_admin.dml_audit_log TO api_analyst_role;
GRANT EXECUTE ON kevin_admin.pkg_threat_engine TO api_analyst_role;

CREATE USER kevin_analyst IDENTIFIED BY "Analyst#2026";
GRANT api_analyst_role TO kevin_analyst;

-- 2. Parameterized SQL Injection-Safe Search Procedure
CREATE OR REPLACE PROCEDURE sp_search_threats_safe (
    p_threat_type_input IN  VARCHAR2,
    p_match_count       OUT NUMBER
)
IS
    v_clean_input VARCHAR2(100);
BEGIN
    -- Input length & character sanitization + strict bind variable usage
    v_clean_input := TRIM(p_threat_type_input);

    IF v_clean_input IS NULL OR LENGTH(v_clean_input) > 50 THEN
        RAISE_APPLICATION_ERROR(-20060, 'Invalid threat type search parameter.');
    END IF;

    -- Reject common SQL injection metacharacters before query execution
    IF REGEXP_LIKE(v_clean_input, '[''";]|(--)|(/\*)|(\bOR\b\s+''?1''?\s*=\s*''?1''?)', 'i') THEN
        pr_log_dml_audit('SECURITY_THREATS', 'SELECT_SEARCH', 'DENIED', 0,
                         'Blocked suspected SQL injection payload: ' || SUBSTR(v_clean_input, 1, 100));
        RAISE_APPLICATION_ERROR(-20061, 'Security alert: Potential SQL injection payload rejected.');
    END IF;

    -- Safe parameterized static SQL query (never concatenates user string)
    SELECT COUNT(*)
      INTO p_match_count
      FROM security_threats
     WHERE threat_type = UPPER(v_clean_input);

    pr_log_dml_audit('SECURITY_THREATS', 'SELECT_SEARCH', 'ALLOWED', p_match_count,
                     'Safe parameterized lookup for threat_type=' || UPPER(v_clean_input));
END sp_search_threats_safe;
/
SHOW ERRORS PROCEDURE sp_search_threats_safe;