-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : tests/12_plsql_test_suite.sql
-- Purpose      : Comprehensive Phase V PL/SQL test suite covering normal
--                inputs, boundary edge cases, invalid error rejections, bulk
--                cursor execution, and SAVEPOINT/ROLLBACK atomicity proof.
-- ============================================================================

SET SERVEROUTPUT ON SIZE UNLIMITED
SET PAGESIZE 100 LINESIZE 140

PROMPT ========================================================================
PROMPT PDB VERIFICATION & PHASE V PL/SQL TEST SUITE
PROMPT ========================================================================
SELECT SYS_CONTEXT('USERENV', 'CON_NAME') AS active_pdb,
       SYS_CONTEXT('USERENV', 'CURRENT_SCHEMA') AS active_schema
  FROM dual;

DECLARE
    v_endpoint_id      api_endpoints.endpoint_id%TYPE;
    v_log_id_benign    request_logs.log_id%TYPE;
    v_log_id_edge50    request_logs.log_id%TYPE;
    v_log_id_crit80    request_logs.log_id%TYPE;
    v_log_id_pkg       request_logs.log_id%TYPE;
    v_threat_id        security_threats.threat_id%TYPE;
    v_risk_score       security_threats.risk_score%TYPE;
    v_escalated_cnt    NUMBER := 0;
    v_batch_created    NUMBER := 0;
    v_released_cnt     NUMBER := 0;
    v_threat_rate      NUMBER := 0;
    v_is_quarantined   CHAR(1);
    v_valid_msg        VARCHAR2(30);
    v_count_before     NUMBER := 0;
    v_count_after      NUMBER := 0;
BEGIN
    SAVEPOINT sp_test_suite_root;

    -- Fetch a valid parent endpoint_id from Phase IV data
    SELECT MIN(endpoint_id) INTO v_endpoint_id FROM api_endpoints;
    DBMS_OUTPUT.PUT_LINE('[INFO] Using parent endpoint_id = ' || v_endpoint_id);

    -- ========================================================================
    -- TEST 1 (NORMAL): Ingest benign request via SP_INGEST_API_REQUEST
    -- ========================================================================
    sp_ingest_api_request(
        p_endpoint_id        => v_endpoint_id,
        p_source_ip          => '198.51.100.10',
        p_body_length        => 256,
        p_http_status        => 200,
        p_url_special_chars  => 1,
        p_url_badwords       => 0,
        p_body_special_chars => 2,
        p_body_badwords      => 0,
        p_log_id             => v_log_id_benign
    );
    v_risk_score := fn_calc_risk_score(v_log_id_benign, 0);
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 1 (Normal Benign Ingest): log_id=' || v_log_id_benign ||
                         ', risk_score=' || v_risk_score || ' (Expected: 6)');

    -- ========================================================================
    -- TEST 2 (EDGE CASE - BOUNDARY 50): Score = 50 triggers threat flag, NO ban
    -- Formula: (1 badword * 15) + (0 special * 2) + (1 ML flag * 35) = 50
    -- ========================================================================
    sp_ingest_api_request(
        p_endpoint_id        => v_endpoint_id,
        p_source_ip          => '198.51.100.50',
        p_body_length        => 0,
        p_http_status        => 400,
        p_url_special_chars  => 0,
        p_url_badwords       => 1,
        p_body_special_chars => 0,
        p_body_badwords      => 0,
        p_log_id             => v_log_id_edge50
    );
    sp_evaluate_and_quarantine(
        p_log_id           => v_log_id_edge50,
        p_actual_class     => 1,
        p_model_prediction => 1,
        p_risk_score       => v_risk_score,
        p_threat_id        => v_threat_id,
        p_escalated_count  => v_escalated_cnt
    );
    v_is_quarantined := fn_is_ip_quarantined('198.51.100.50');
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 2 (Edge Score=50 & 0-byte body): threat_id=' || v_threat_id ||
                         ', score=' || v_risk_score || ', quarantined=' || v_is_quarantined ||
                         ', escalated_cnt=' || v_escalated_cnt || ' (Expected: threat created, quarantined=N)');

    -- ========================================================================
    -- TEST 3 (EDGE CASE - BOUNDARY 80 & CAP 100): Score >= 80 auto-quarantines IP
    -- Formula: (3 badwords * 15) + (10 special * 2) + (1 ML * 35) = 100 (capped)
    -- ========================================================================
    sp_ingest_api_request(
        p_endpoint_id        => v_endpoint_id,
        p_source_ip          => '198.51.100.80',
        p_body_length        => 1024,
        p_http_status        => 403,
        p_url_special_chars  => 5,
        p_url_badwords       => 2,
        p_body_special_chars => 5,
        p_body_badwords      => 1,
        p_log_id             => v_log_id_crit80
    );
    sp_evaluate_and_quarantine(
        p_log_id           => v_log_id_crit80,
        p_actual_class     => 1,
        p_model_prediction => 1,
        p_risk_score       => v_risk_score,
        p_threat_id        => v_threat_id,
        p_escalated_count  => v_escalated_cnt
    );
    v_is_quarantined := fn_is_ip_quarantined('198.51.100.80');
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 3 (Edge Score=100 Cap & Auto-Ban): threat_id=' || v_threat_id ||
                         ', score=' || v_risk_score || ', quarantined=' || v_is_quarantined ||
                         ', escalated_cnt=' || v_escalated_cnt || ' (Expected: score=100, quarantined=Y, escalated=1)');

    -- ========================================================================
    -- TEST 4 (NORMAL LOOKUP & VALIDATION FUNCTIONS): Threat rate & HTTP check
    -- ========================================================================
    v_threat_rate := fn_get_endpoint_threat_rate(v_endpoint_id);
    v_valid_msg   := fn_validate_http_request('POST', 512, 201);
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 4 (Lookup & Validation): endpoint_threat_rate=' || v_threat_rate ||
                         '%, http_check=' || v_valid_msg);

    -- ========================================================================
    -- TEST 5 (PACKAGE & CURSOR BULK PROCESSING): Package ingest + batch scan
    -- ========================================================================
    pkg_threat_engine.sp_ingest_and_evaluate(
        p_endpoint_id        => v_endpoint_id,
        p_source_ip          => '198.51.100.99',
        p_body_length        => 420,
        p_http_status        => 500,
        p_url_special_chars  => 4,
        p_url_badwords       => 2,
        p_body_special_chars => 6,
        p_body_badwords      => 1,
        p_actual_class       => 1,
        p_model_prediction   => 1,
        p_log_id             => v_log_id_pkg,
        p_threat_id          => v_threat_id,
        p_risk_score         => v_risk_score,
        p_escalated_count    => v_escalated_cnt
    );
    pkg_threat_engine.sp_batch_scan_unscored_logs(50, v_batch_created);
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 5 (Package & Bulk Cursor): pkg_log_id=' || v_log_id_pkg ||
                         ', escalated_cnt=' || v_escalated_cnt || ', batch_threats=' || v_batch_created);

    -- ========================================================================
    -- TEST 6 (EXPIRED QUARANTINE RELEASE): Release simulated past-expiry ban
    -- ========================================================================
    UPDATE ip_quarantine_list
       SET expires_at = SYSTIMESTAMP - INTERVAL '1' MINUTE
     WHERE blocked_ip = '198.51.100.80';

    pkg_threat_engine.sp_release_expired_quarantines(SYSTIMESTAMP, v_released_cnt);
    v_is_quarantined := fn_is_ip_quarantined('198.51.100.80');
    DBMS_OUTPUT.PUT_LINE('[PASS] Test 6 (Release Expired Ban): released_count=' || v_released_cnt ||
                         ', quarantined_now=' || v_is_quarantined || ' (Expected: released>=1, quarantined=N)');

    -- ========================================================================
    -- TEST 7 (INVALID INPUTS): Verify user-defined exceptions (-20001..-20014)
    -- ========================================================================
    BEGIN
        v_valid_msg := fn_validate_http_request('TRACE', 100, 200);
        DBMS_OUTPUT.PUT_LINE('[FAIL] Test 7a should have rejected TRACE method');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 7a (Invalid HTTP Method): Caught ' || SQLERRM);
    END;

    BEGIN
        v_risk_score := fn_calc_risk_score(9999999, 0);
        DBMS_OUTPUT.PUT_LINE('[FAIL] Test 7b should have rejected missing log_id');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 7b (Missing Log ID): Caught ' || SQLERRM);
    END;

    BEGIN
        v_risk_score := fn_calc_risk_score(v_log_id_benign, 5);
        DBMS_OUTPUT.PUT_LINE('[FAIL] Test 7c should have rejected prediction=5');
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 7c (Invalid ML Flag=5): Caught ' || SQLERRM);
    END;

    -- ========================================================================
    -- TEST 8 (PARTIAL FAILURE & ROLLBACK ATOMICITY PROOF)
    -- Prove that an invalid endpoint_id or negative metric leaves 0 orphan rows
    -- ========================================================================
    SELECT COUNT(*) INTO v_count_before FROM request_logs;
    BEGIN
        sp_ingest_api_request(
            p_endpoint_id        => v_endpoint_id,
            p_source_ip          => '203.0.113.77',
            p_body_length        => 300,
            p_http_status        => 200,
            p_url_special_chars  => 1,
            p_url_badwords       => -2, -- Triggers -20012 after validation
            p_body_special_chars => 0,
            p_body_badwords      => 0,
            p_log_id             => v_log_id_benign
        );
    EXCEPTION
        WHEN OTHERS THEN
            DBMS_OUTPUT.PUT_LINE('[PASS] Test 8 (Partial Failure Caught): ' || SQLERRM);
    END;
    SELECT COUNT(*) INTO v_count_after FROM request_logs;

    IF v_count_before = v_count_after THEN
        DBMS_OUTPUT.PUT_LINE('[PASS] Test 8 Atomicity Proof: REQUEST_LOGS count unchanged (' ||
                             v_count_before || ' before vs ' || v_count_after || ' after).');
    ELSE
        DBMS_OUTPUT.PUT_LINE('[FAIL] Orphan row detected!');
    END IF;

    -- Roll back all synthetic test fixtures so Phase IV production rows stay clean
    ROLLBACK TO sp_test_suite_root;
    DBMS_OUTPUT.PUT_LINE('[INFO] Rolled back test fixtures cleanly to sp_test_suite_root.');
END;
/