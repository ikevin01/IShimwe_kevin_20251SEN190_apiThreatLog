-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/functions/04_fn_get_endpoint_threat_rate.sql
-- Purpose      : Looks up the historical threat rate (%) for a given API
--                endpoint across REQUEST_LOGS and SECURITY_THREATS.
-- ============================================================================

CREATE OR REPLACE FUNCTION fn_get_endpoint_threat_rate (
    p_endpoint_id IN api_endpoints.endpoint_id%TYPE
) RETURN NUMBER
IS
    v_exists        api_endpoints.endpoint_id%TYPE;
    v_total_logs    NUMBER := 0;
    v_threat_logs   NUMBER := 0;
BEGIN
    IF p_endpoint_id IS NULL OR p_endpoint_id <= 0 THEN
        RAISE_APPLICATION_ERROR(-20001, 'Invalid endpoint ID supplied to threat rate lookup.');
    END IF;

    -- Confirm endpoint exists (raises NO_DATA_FOUND if missing)
    SELECT endpoint_id
      INTO v_exists
      FROM api_endpoints
     WHERE endpoint_id = p_endpoint_id;

    SELECT COUNT(rl.log_id),
           COUNT(st.threat_id)
      INTO v_total_logs,
           v_threat_logs
      FROM request_logs rl
      LEFT JOIN security_threats st
        ON rl.log_id = st.log_id
     WHERE rl.endpoint_id = p_endpoint_id;

    IF v_total_logs = 0 THEN
        RETURN 0;
    END IF;

    RETURN ROUND((v_threat_logs / v_total_logs) * 100, 2);

EXCEPTION
    WHEN NO_DATA_FOUND THEN
        RAISE_APPLICATION_ERROR(-20001, 'API endpoint_id = ' || p_endpoint_id || ' does not exist.');
    WHEN TOO_MANY_ROWS THEN
        RAISE_APPLICATION_ERROR(-20002, 'Ambiguous endpoint lookup for endpoint_id = ' || p_endpoint_id || '.');
    WHEN ZERO_DIVIDE THEN
        RETURN 0;
    WHEN OTHERS THEN
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Unexpected error in FN_GET_ENDPOINT_THREAT_RATE: ' || SQLERRM);
END fn_get_endpoint_threat_rate;
/
SHOW ERRORS FUNCTION fn_get_endpoint_threat_rate;