-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : tests/13_phase6_trace_and_tests.sql
-- Purpose      : Executes two SQL-traced transactions for TKPROF comparison
--                and verifies all 8 Phase VI governance, auditing, and
--                security test cases.
-- ============================================================================

SET SERVEROUTPUT ON SIZE UNLIMITED
SET PAGESIZE 100 LINESIZE 150

SELECT SYS_CONTEXT('USERENV', 'CON_NAME') AS pdb_name,
       SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS active_schema
  FROM dual;

-- ============================================================================
-- PART A: SQL TRACE OF TWO CONTRASTING TRANSACTIONS FOR TKPROF
-- ============================================================================
PROMPT === PART A1: TRACING TRANSACTION 1 (ROW-BY-ROW PL/SQL LOOP LOOKUPS) ===
ALTER SESSION SET TRACEFILE_IDENTIFIER = 'TX1_ROW_BY_ROW';
ALTER SESSION SET SQL_TRACE = TRUE;

DECLARE
    v_score   NUMBER;
    v_total   NUMBER := 0;
    v_cnt     NUMBER := 0;
BEGIN
    FOR rec IN (SELECT log_id FROM request_logs FETCH FIRST 100 ROWS ONLY) LOOP
        SELECT (NVL(url_badwords, 0) + NVL(body_badwords, 0)) * 15
               + (NVL(url_special_chars, 0) + NVL(body_special_chars, 0)) * 2
          INTO v_score
          FROM request_lexical_metrics
         WHERE log_id = rec.log_id;

        v_total := v_total + v_score;
        v_cnt   := v_cnt + 1;
    END LOOP;
    DBMS_OUTPUT.PUT_LINE('TX1 Row-by-Row processed ' || v_cnt || ' rows; total_raw_score=' || v_total);
END;
/

ALTER SESSION SET SQL_TRACE = FALSE;

PROMPT === PART A2: TRACING TRANSACTION 2 (SET-BASED AGGREGATION / BULK FETCH) ===
ALTER SESSION SET TRACEFILE_IDENTIFIER = 'TX2_SET_BASED';
ALTER SESSION SET SQL_TRACE = TRUE;

DECLARE
    v_total NUMBER := 0;
    v_cnt   NUMBER := 0;
BEGIN
    SELECT COUNT(*),
           SUM((NVL(rlm.url_badwords, 0) + NVL(rlm.body_badwords, 0)) * 15
             + (NVL(rlm.url_special_chars, 0) + NVL(rlm.body_special_chars, 0)) * 2)
      INTO v_cnt, v_total
      FROM (SELECT log_id FROM request_logs FETCH FIRST 100 ROWS ONLY) rl
      JOIN request_lexical_metrics rlm
        ON rl.log_id = rlm.log_id;

    DBMS_OUTPUT.PUT_LINE('TX2 Set-Based processed ' || v_cnt || ' rows; total_raw_score=' || v_total);
END;
/

ALTER SESSION SET SQL_TRACE = FALSE;

-- ============================================================================
-- PART B: PHASE VI GOVERNANCE, AUDITING & SQL INJECTION TESTS
-- ============================================================================
PROMPT === PART B: PHASE VI RULE, TRIGGER, AUDIT & SQLI TESTS ===
DECLARE
    v_endpoint_id api_endpoints.endpoint_id%TYPE;
    v_test_log_id request_logs.log_id%TYPE;
    v_match_count NUMBER := 0;
BEGIN
    SELECT MIN(endpoint_id) INTO v_endpoint_id FROM api_endpoints;

    -- ------------------------------------------------------------------------
    -- TEST 1, 2, 3: INSERT, UPDATE, DELETE ON A WEEKDAY -> MUST BE DENIED
    -- Simulate Wednesday 2026-12-02
    -- ------------------------------------------------------------------------
    pkg_audit_context.set_simulated_date(DATE '2026-12-02');

    BEGIN
        INSERT INTO request_logs (endpoint_id, source_ip, body_length, http_status)
        VALUES (v_endpoint_id, '192.0.2.10', 120, 200);
        DBMS_OUTPUT.PUT_LINE('[FAIL] Weekday INSERT should have been denied');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 1 (Weekday INSERT Denied): ' || SQLERRM);
    END;

    BEGIN
        UPDATE api_endpoints SET sensitivity_level = 'HIGH' WHERE endpoint_id = v_endpoint_id;
        DBMS_OUTPUT.PUT_LINE('[FAIL] Weekday UPDATE should have been denied');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 2 (Weekday UPDATE Denied): ' || SQLERRM);
    END;

    BEGIN
        DELETE FROM security_threats WHERE threat_id = -999;
        DBMS_OUTPUT.PUT_LINE('[FAIL] Weekday DELETE should have been denied');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 3 (Weekday DELETE Denied): ' || SQLERRM);
    END;

    -- ------------------------------------------------------------------------
    -- TEST 4: INSERT ON A NON-HOLIDAY WEEKEND -> MUST BE ALLOWED
    -- Simulate Saturday 2026-12-05 (not a holiday, upcoming month Jan 2027
    -- holidays are Jan 1 & Jan 2, so Dec 5 is allowed)
    -- ------------------------------------------------------------------------
    pkg_audit_context.set_simulated_date(DATE '2026-12-05');

    INSERT INTO request_logs (endpoint_id, source_ip, body_length, http_status)
    VALUES (v_endpoint_id, '192.0.2.55', 256, 200)
    RETURNING log_id INTO v_test_log_id;

    -- Also test compound trigger on SECURITY_THREATS during permitted weekend
    INSERT INTO security_threats (log_id, threat_type, actual_class, model_prediction, risk_score)
    VALUES (v_test_log_id, 'URL_SQLI_XSS', 1, 1, 88);

    DBMS_OUTPUT.PUT_LINE('[PASS] Test 4 (Weekend INSERT Allowed on REQUEST_LOGS & SECURITY_THREATS): log_id=' || v_test_log_id);

    -- Clean up synthetic test rows while still on permitted weekend date
    DELETE FROM security_threats WHERE log_id = v_test_log_id;
    DELETE FROM request_logs WHERE log_id = v_test_log_id;

    -- ------------------------------------------------------------------------
    -- TEST 5: INSERT ON A HOLIDAY (UPCOMING MONTH WINDOW) -> MUST BE DENIED
    -- Simulate Saturday 2026-12-01 / 2027-01-01 (New Year's Day holiday)
    -- ------------------------------------------------------------------------
    pkg_audit_context.set_simulated_date(DATE '2027-01-02'); -- Saturday Jan 2, 2027 (Holiday)

    BEGIN
        INSERT INTO request_logs (endpoint_id, source_ip, body_length, http_status)
        VALUES (v_endpoint_id, '192.0.2.99', 100, 200);
        DBMS_OUTPUT.PUT_LINE('[FAIL] Holiday INSERT should have been denied');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 5 (Holiday INSERT Denied): ' || SQLERRM);
    END;

    pkg_audit_context.clear_simulated_date;

    -- ------------------------------------------------------------------------
    -- TEST 6: SQL INJECTION ATTEMPT IN SP_SEARCH_THREATS_SAFE -> MUST FAIL
    -- ------------------------------------------------------------------------
    BEGIN
        sp_search_threats_safe(''' OR ''1''=''1', v_match_count);
        DBMS_OUTPUT.PUT_LINE('[FAIL] SQLi payload should have been rejected');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 6 (SQL Injection Blocked): ' || SQLERRM);
    END;

    sp_search_threats_safe('URL_SQLI_XSS', v_match_count);
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 6b (Valid Parameterized Search Allowed): matches=' || v_match_count);

    COMMIT;
END;
/

PROMPT === TEST 7: AUDIT LOG VERIFICATION (ALLOWED & DENIED WITH DB_USER) ===
@/tmp/phase6_queries/phase6_audit_queries.sql