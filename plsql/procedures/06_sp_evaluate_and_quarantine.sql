-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/procedures/06_sp_evaluate_and_quarantine.sql
-- Purpose      : Evaluates a logged request, records threats >= 50 in
--                SECURITY_THREATS, and quarantines IPs when risk_score >= 80.
--                Demonstrates IN, OUT, and IN OUT parameters.
-- ============================================================================

CREATE OR REPLACE PROCEDURE sp_evaluate_and_quarantine (
    p_log_id            IN     request_logs.log_id%TYPE,
    p_actual_class      IN     security_threats.actual_class%TYPE DEFAULT 0,
    p_model_prediction  IN     security_threats.model_prediction%TYPE DEFAULT 0,
    p_risk_score        OUT    security_threats.risk_score%TYPE,
    p_threat_id         OUT    security_threats.threat_id%TYPE,
    p_escalated_count   IN OUT NUMBER
)
IS
    v_source_ip      request_logs.source_ip%TYPE;
    v_url_badwords   request_lexical_metrics.url_badwords%TYPE;
    v_body_badwords  request_lexical_metrics.body_badwords%TYPE;
    v_threat_type    security_threats.threat_type%TYPE;
    v_existing_q_id  ip_quarantine_list.quarantine_id%TYPE;
BEGIN
    SAVEPOINT sp_before_eval;

    IF p_escalated_count IS NULL THEN
        p_escalated_count := 0;
    END IF;

    -- Fetch source IP and lexical profile
    SELECT rl.source_ip, rlm.url_badwords, rlm.body_badwords
      INTO v_source_ip, v_url_badwords, v_body_badwords
      FROM request_logs rl
      JOIN request_lexical_metrics rlm
        ON rl.log_id = rlm.log_id
     WHERE rl.log_id = p_log_id;

    -- Calculate normalized risk score (0-100)
    p_risk_score := fn_calc_risk_score(p_log_id, p_model_prediction);

    -- Classify threat vector
    IF NVL(v_url_badwords, 0) > 0 AND NVL(v_body_badwords, 0) > 0 THEN
        v_threat_type := 'HYBRID_INJECTION';
    ELSIF NVL(v_url_badwords, 0) > 0 THEN
        v_threat_type := 'URL_SQLI_XSS';
    ELSIF NVL(v_body_badwords, 0) > 0 THEN
        v_threat_type := 'PAYLOAD_INJECTION';
    ELSE
        v_threat_type := 'BEHAVIORAL_ANOMALY';
    END IF;

    -- Persist threat record if risk meets flag threshold (50) or model flagged malicious
    IF p_risk_score >= 50 OR p_model_prediction = 1 THEN
        INSERT INTO security_threats (
            log_id, threat_type, actual_class, model_prediction, risk_score, detected_at
        ) VALUES (
            p_log_id, v_threat_type, p_actual_class, p_model_prediction, p_risk_score, SYSTIMESTAMP
        )
        RETURNING threat_id INTO p_threat_id;

        -- Auto-quarantine source IP if critical risk threshold (>= 80) is reached
        IF p_risk_score >= 80 THEN
            BEGIN
                SELECT quarantine_id
                  INTO v_existing_q_id
                  FROM ip_quarantine_list
                 WHERE blocked_ip = v_source_ip
                   AND is_active = 'Y';

                -- Extend existing active quarantine window
                UPDATE ip_quarantine_list
                   SET threat_id      = p_threat_id,
                       block_reason   = 'Escalated threat (' || v_threat_type || ', score=' || p_risk_score || ')',
                       expires_at     = SYSTIMESTAMP + INTERVAL '24' HOUR
                 WHERE quarantine_id  = v_existing_q_id;
            EXCEPTION
                WHEN NO_DATA_FOUND THEN
                    INSERT INTO ip_quarantine_list (
                        threat_id, blocked_ip, block_reason, is_active, quarantined_at, expires_at
                    ) VALUES (
                        p_threat_id,
                        v_source_ip,
                        'Auto-quarantined: ' || v_threat_type || ' (risk_score=' || p_risk_score || ')',
                        'Y',
                        SYSTIMESTAMP,
                        SYSTIMESTAMP + INTERVAL '24' HOUR
                    );
            END;

            p_escalated_count := p_escalated_count + 1;
        END IF;
    ELSE
        p_threat_id := NULL;
    END IF;

EXCEPTION
    WHEN NO_DATA_FOUND THEN
        ROLLBACK TO sp_before_eval;
        RAISE_APPLICATION_ERROR(-20001, 'Request log_id = ' || p_log_id || ' or its lexical metrics do not exist.');
    WHEN DUP_VAL_ON_INDEX THEN
        ROLLBACK TO sp_before_eval;
        RAISE_APPLICATION_ERROR(-20003, 'Request log_id = ' || p_log_id || ' has already been evaluated in SECURITY_THREATS.');
    WHEN OTHERS THEN
        ROLLBACK TO sp_before_eval;
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Error evaluating request log_id = ' || p_log_id || ': ' || SQLERRM);
END sp_evaluate_and_quarantine;
/
SHOW ERRORS PROCEDURE sp_evaluate_and_quarantine;