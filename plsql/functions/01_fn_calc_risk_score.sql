-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/functions/01_fn_calc_risk_score.sql
-- Purpose      : Calculates normalized threat risk score (0-100) from lexical
--                anomaly indicators and ML model prediction.
-- ============================================================================

CREATE OR REPLACE FUNCTION fn_calc_risk_score (
    p_log_id           IN request_logs.log_id%TYPE,
    p_model_prediction IN security_threats.model_prediction%TYPE DEFAULT 0
) RETURN security_threats.risk_score%TYPE
IS
    v_url_badwords    request_lexical_metrics.url_badwords%TYPE;
    v_body_badwords   request_lexical_metrics.body_badwords%TYPE;
    v_special_total   NUMBER := 0;
    v_raw_score       NUMBER := 0;

    e_invalid_pred    EXCEPTION;
    PRAGMA EXCEPTION_INIT(e_invalid_pred, -20014);
BEGIN
    IF p_log_id IS NULL OR p_log_id <= 0 THEN
        RAISE_APPLICATION_ERROR(-20001, 'Invalid request log ID supplied to risk score calculation.');
    END IF;

    IF p_model_prediction NOT IN (0, 1) THEN
        RAISE_APPLICATION_ERROR(-20014, 'Model prediction flag must be 0 (benign) or 1 (malicious).');
    END IF;

    SELECT url_badwords,
           body_badwords,
           (NVL(url_special_chars, 0) + NVL(body_special_chars, 0))
      INTO v_url_badwords,
           v_body_badwords,
           v_special_total
      FROM request_lexical_metrics
     WHERE log_id = p_log_id;

    -- Weighted lexical + ML risk calculation (15 pts/badword, 2 pts/special char, 35 pts ML flag)
    v_raw_score := ((NVL(v_url_badwords, 0) + NVL(v_body_badwords, 0)) * 15)
                 + (v_special_total * 2)
                 + (p_model_prediction * 35);

    RETURN LEAST(100, GREATEST(0, ROUND(v_raw_score, 2)));

EXCEPTION
    WHEN NO_DATA_FOUND THEN
        RAISE_APPLICATION_ERROR(-20001, 'No lexical metrics found for request log_id = ' || p_log_id || '.');
    WHEN TOO_MANY_ROWS THEN
        RAISE_APPLICATION_ERROR(-20002, 'Multiple lexical metric rows found for request log_id = ' || p_log_id || '.');
    WHEN VALUE_ERROR THEN
        RAISE_APPLICATION_ERROR(-20004, 'Numeric overflow or invalid value during risk score calculation.');
    WHEN OTHERS THEN
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Unexpected error in FN_CALC_RISK_SCORE: ' || SQLERRM);
END fn_calc_risk_score;
/
SHOW ERRORS FUNCTION fn_calc_risk_score;