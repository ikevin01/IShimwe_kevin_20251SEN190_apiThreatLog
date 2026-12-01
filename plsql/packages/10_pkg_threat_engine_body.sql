-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/packages/10_pkg_threat_engine_body.sql
-- Purpose      : Package body for PKG_THREAT_ENGINE implementing public APIs
--                and private attack-vector classification & quarantine helpers.
-- ============================================================================

CREATE OR REPLACE PACKAGE BODY pkg_threat_engine AS

    -- ========================================================================
    -- PRIVATE HELPER 1: Attack Vector Classification (Hidden from callers)
    -- ========================================================================
    FUNCTION fn_classify_attack_vector (
        p_url_badwords  IN request_lexical_metrics.url_badwords%TYPE,
        p_body_badwords IN request_lexical_metrics.body_badwords%TYPE
    ) RETURN security_threats.threat_type%TYPE
    IS
    BEGIN
        IF NVL(p_url_badwords, 0) > 0 AND NVL(p_body_badwords, 0) > 0 THEN
            RETURN 'HYBRID_INJECTION';
        ELSIF NVL(p_url_badwords, 0) > 0 THEN
            RETURN 'URL_SQLI_XSS';
        ELSIF NVL(p_body_badwords, 0) > 0 THEN
            RETURN 'PAYLOAD_INJECTION';
        ELSE
            RETURN 'BEHAVIORAL_ANOMALY';
        END IF;
    END fn_classify_attack_vector;

    -- ========================================================================
    -- PRIVATE HELPER 2: Upsert Active IP Quarantine (Hidden from callers)
    -- ========================================================================
    PROCEDURE pr_apply_ip_quarantine (
        p_threat_id   IN ip_quarantine_list.threat_id%TYPE,
        p_blocked_ip  IN ip_quarantine_list.blocked_ip%TYPE,
        p_threat_type IN security_threats.threat_type%TYPE,
        p_risk_score  IN security_threats.risk_score%TYPE
    )
    IS
        v_existing_q_id ip_quarantine_list.quarantine_id%TYPE;
    BEGIN
        SELECT quarantine_id
          INTO v_existing_q_id
          FROM ip_quarantine_list
         WHERE blocked_ip = TRIM(p_blocked_ip)
           AND is_active = 'Y';

        UPDATE ip_quarantine_list
           SET threat_id    = p_threat_id,
               block_reason = 'Escalated threat (' || p_threat_type || ', score=' || p_risk_score || ')',
               expires_at   = SYSTIMESTAMP + NUMTODSINTERVAL(c_default_quarantine_hrs, 'HOUR')
         WHERE quarantine_id = v_existing_q_id;
    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            INSERT INTO ip_quarantine_list (
                threat_id, blocked_ip, block_reason, is_active, quarantined_at, expires_at
            ) VALUES (
                p_threat_id,
                TRIM(p_blocked_ip),
                'Auto-quarantined: ' || p_threat_type || ' (risk_score=' || p_risk_score || ')',
                'Y',
                SYSTIMESTAMP,
                SYSTIMESTAMP + NUMTODSINTERVAL(c_default_quarantine_hrs, 'HOUR')
            );
    END pr_apply_ip_quarantine;

    -- ========================================================================
    -- PUBLIC FUNCTION 1: Calculate Risk Score
    -- ========================================================================
    FUNCTION fn_calc_risk_score (
        p_log_id           IN request_logs.log_id%TYPE,
        p_model_prediction IN security_threats.model_prediction%TYPE DEFAULT 0
    ) RETURN security_threats.risk_score%TYPE
    IS
        v_url_badwords  request_lexical_metrics.url_badwords%TYPE;
        v_body_badwords request_lexical_metrics.body_badwords%TYPE;
        v_special_total NUMBER := 0;
        v_raw_score     NUMBER := 0;
    BEGIN
        IF p_log_id IS NULL OR p_log_id <= 0 THEN
            RAISE_APPLICATION_ERROR(-20001, 'Invalid request log ID supplied to PKG_THREAT_ENGINE.FN_CALC_RISK_SCORE.');
        END IF;

        IF p_model_prediction NOT IN (0, 1) THEN
            RAISE_APPLICATION_ERROR(-20014, 'Model prediction flag must be 0 or 1.');
        END IF;

        SELECT url_badwords,
               body_badwords,
               (NVL(url_special_chars, 0) + NVL(body_special_chars, 0))
          INTO v_url_badwords,
               v_body_badwords,
               v_special_total
          FROM request_lexical_metrics
         WHERE log_id = p_log_id;

        v_raw_score := ((NVL(v_url_badwords, 0) + NVL(v_body_badwords, 0)) * c_weight_badword)
                     + (v_special_total * c_weight_special_char)
                     + (p_model_prediction * c_weight_ml_prediction);

        RETURN LEAST(100, GREATEST(0, ROUND(v_raw_score, 2)));
    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            RAISE_APPLICATION_ERROR(-20001, 'No lexical metrics found for log_id = ' || p_log_id || '.');
        WHEN OTHERS THEN
            IF SQLCODE BETWEEN -20099 AND -20000 THEN
                RAISE;
            END IF;
            RAISE_APPLICATION_ERROR(-20099, 'Error in PKG_THREAT_ENGINE.FN_CALC_RISK_SCORE: ' || SQLERRM);
    END fn_calc_risk_score;

    -- ========================================================================
    -- PUBLIC FUNCTION 2: Check IP Quarantine Status
    -- ========================================================================
    FUNCTION fn_is_ip_quarantined (
        p_blocked_ip IN ip_quarantine_list.blocked_ip%TYPE
    ) RETURN CHAR
    IS
        v_active_count NUMBER := 0;
    BEGIN
        IF p_blocked_ip IS NULL OR TRIM(p_blocked_ip) IS NULL THEN
            RAISE_APPLICATION_ERROR(-20004, 'IP address cannot be null or blank.');
        END IF;

        SELECT COUNT(*)
          INTO v_active_count
          FROM ip_quarantine_list
         WHERE blocked_ip = TRIM(p_blocked_ip)
           AND is_active = 'Y'
           AND (expires_at IS NULL OR expires_at > SYSTIMESTAMP);

        RETURN CASE WHEN v_active_count > 0 THEN 'Y' ELSE 'N' END;
    EXCEPTION
        WHEN OTHERS THEN
            IF SQLCODE BETWEEN -20099 AND -20000 THEN
                RAISE;
            END IF;
            RAISE_APPLICATION_ERROR(-20099, 'Error in PKG_THREAT_ENGINE.FN_IS_IP_QUARANTINED: ' || SQLERRM);
    END fn_is_ip_quarantined;

    -- ========================================================================
    -- PUBLIC FUNCTION 3: Lookup Endpoint Threat Rate (%)
    -- ========================================================================
    FUNCTION fn_get_endpoint_threat_rate (
        p_endpoint_id IN api_endpoints.endpoint_id%TYPE
    ) RETURN NUMBER
    IS
        v_exists      api_endpoints.endpoint_id%TYPE;
        v_total_logs  NUMBER := 0;
        v_threat_logs NUMBER := 0;
    BEGIN
        SELECT endpoint_id INTO v_exists FROM api_endpoints WHERE endpoint_id = p_endpoint_id;

        SELECT COUNT(rl.log_id), COUNT(st.threat_id)
          INTO v_total_logs, v_threat_logs
          FROM request_logs rl
          LEFT JOIN security_threats st ON rl.log_id = st.log_id
         WHERE rl.endpoint_id = p_endpoint_id;

        IF v_total_logs = 0 THEN
            RETURN 0;
        END IF;

        RETURN ROUND((v_threat_logs / v_total_logs) * 100, 2);
    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            RAISE_APPLICATION_ERROR(-20001, 'Endpoint ID ' || p_endpoint_id || ' does not exist.');
        WHEN OTHERS THEN
            IF SQLCODE BETWEEN -20099 AND -20000 THEN
                RAISE;
            END IF;
            RAISE_APPLICATION_ERROR(-20099, 'Error in PKG_THREAT_ENGINE.FN_GET_ENDPOINT_THREAT_RATE: ' || SQLERRM);
    END fn_get_endpoint_threat_rate;

    -- ========================================================================
    -- PUBLIC PROCEDURE 1: End-to-End Atomic Request Ingestion & Threat Eval
    -- ========================================================================
    PROCEDURE sp_ingest_and_evaluate (
        p_endpoint_id        IN     request_logs.endpoint_id%TYPE,
        p_source_ip          IN     request_logs.source_ip%TYPE,
        p_body_length        IN     request_logs.body_length%TYPE,
        p_http_status        IN     request_logs.http_status%TYPE,
        p_url_special_chars  IN     request_lexical_metrics.url_special_chars%TYPE DEFAULT 0,
        p_url_badwords       IN     request_lexical_metrics.url_badwords%TYPE DEFAULT 0,
        p_body_special_chars IN     request_lexical_metrics.body_special_chars%TYPE DEFAULT 0,
        p_body_badwords      IN     request_lexical_metrics.body_badwords%TYPE DEFAULT 0,
        p_actual_class       IN     security_threats.actual_class%TYPE DEFAULT 0,
        p_model_prediction   IN     security_threats.model_prediction%TYPE DEFAULT 0,
        p_log_id             OUT    request_logs.log_id%TYPE,
        p_threat_id          OUT    security_threats.threat_id%TYPE,
        p_risk_score         OUT    security_threats.risk_score%TYPE,
        p_escalated_count    IN OUT NUMBER
    )
    IS
        v_method      api_endpoints.http_method%TYPE;
        v_valid_check VARCHAR2(20);
        v_threat_type security_threats.threat_type%TYPE;
    BEGIN
        SAVEPOINT sp_pkg_ingest_eval;

        IF p_escalated_count IS NULL THEN
            p_escalated_count := 0;
        END IF;

        IF fn_is_ip_quarantined(p_source_ip) = 'Y' THEN
            RAISE_APPLICATION_ERROR(-20010, 'Ingress rejected: IP ' || TRIM(p_source_ip) || ' is currently quarantined.');
        END IF;

        SELECT http_method INTO v_method FROM api_endpoints WHERE endpoint_id = p_endpoint_id;
        v_valid_check := fn_validate_http_request(v_method, p_body_length, p_http_status);

        IF NVL(p_url_special_chars, 0) < 0 OR NVL(p_url_badwords, 0) < 0
           OR NVL(p_body_special_chars, 0) < 0 OR NVL(p_body_badwords, 0) < 0 THEN
            RAISE_APPLICATION_ERROR(-20012, 'Lexical anomaly counts cannot be negative.');
        END IF;

        INSERT INTO request_logs (endpoint_id, source_ip, body_length, http_status, logged_at)
        VALUES (p_endpoint_id, TRIM(p_source_ip), p_body_length, p_http_status, SYSTIMESTAMP)
        RETURNING log_id INTO p_log_id;

        INSERT INTO request_lexical_metrics (
            log_id,
            url_single_q, url_double_q, url_dashes, url_braces, url_spaces,
            url_percentages, url_semicolons, url_angle_brackets, url_special_chars, url_badwords,
            body_single_q, body_double_q, body_dashes, body_braces, body_spaces,
            body_percentages, body_semicolons, body_angle_brackets, body_special_chars, body_badwords
        ) VALUES (
            p_log_id,
            0, 0, 0, 0, 0, 0, 0, 0, NVL(p_url_special_chars, 0), NVL(p_url_badwords, 0),
            0, 0, 0, 0, 0, 0, 0, 0, NVL(p_body_special_chars, 0), NVL(p_body_badwords, 0)
        );

        p_risk_score := fn_calc_risk_score(p_log_id, p_model_prediction);

        IF p_risk_score >= c_risk_flag_threshold OR p_model_prediction = 1 THEN
            v_threat_type := fn_classify_attack_vector(p_url_badwords, p_body_badwords);

            INSERT INTO security_threats (
                log_id, threat_type, actual_class, model_prediction, risk_score, detected_at
            ) VALUES (
                p_log_id, v_threat_type, p_actual_class, p_model_prediction, p_risk_score, SYSTIMESTAMP
            )
            RETURNING threat_id INTO p_threat_id;

            IF p_risk_score >= c_quarantine_threshold THEN
                pr_apply_ip_quarantine(p_threat_id, p_source_ip, v_threat_type, p_risk_score);
                p_escalated_count := p_escalated_count + 1;
            END IF;
        ELSE
            p_threat_id := NULL;
        END IF;

    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            ROLLBACK TO sp_pkg_ingest_eval;
            RAISE_APPLICATION_ERROR(-20001, 'Referenced API endpoint_id = ' || p_endpoint_id || ' does not exist.');
        WHEN OTHERS THEN
            ROLLBACK TO sp_pkg_ingest_eval;
            IF SQLCODE BETWEEN -20099 AND -20000 THEN
                RAISE;
            END IF;
            RAISE_APPLICATION_ERROR(-20099, 'Package ingestion & evaluation failed: ' || SQLERRM);
    END sp_ingest_and_evaluate;

    -- ========================================================================
    -- PUBLIC PROCEDURE 2: Bulk Scan Unscored Logs (Explicit Cursor + FORALL)
    -- ========================================================================
    PROCEDURE sp_batch_scan_unscored_logs (
        p_min_risk_score  IN  security_threats.risk_score%TYPE DEFAULT c_risk_flag_threshold,
        p_threats_created OUT NUMBER
    )
    IS
        CURSOR cur_unscored IS
            SELECT rl.log_id,
                   rlm.url_badwords,
                   rlm.body_badwords,
                   fn_calc_risk_score(rl.log_id, 0) AS calc_score
              FROM request_logs rl
              JOIN request_lexical_metrics rlm ON rl.log_id = rlm.log_id
             WHERE NOT EXISTS (
                   SELECT 1 FROM security_threats st WHERE st.log_id = rl.log_id
             );

        TYPE t_unscored_tab IS TABLE OF cur_unscored%ROWTYPE;
        v_batch       t_unscored_tab;

        TYPE t_id_tab    IS TABLE OF security_threats.log_id%TYPE INDEX BY PLS_INTEGER;
        TYPE t_type_tab  IS TABLE OF security_threats.threat_type%TYPE INDEX BY PLS_INTEGER;
        TYPE t_score_tab IS TABLE OF security_threats.risk_score%TYPE INDEX BY PLS_INTEGER;

        v_ids         t_id_tab;
        v_types       t_type_tab;
        v_scores      t_score_tab;
        v_idx         PLS_INTEGER;
    BEGIN
        SAVEPOINT sp_pkg_batch_scan;
        p_threats_created := 0;

        OPEN cur_unscored;
        LOOP
            FETCH cur_unscored BULK COLLECT INTO v_batch LIMIT c_bulk_batch_limit;
            EXIT WHEN v_batch.COUNT = 0;

            v_ids.DELETE;
            v_types.DELETE;
            v_scores.DELETE;
            v_idx := 0;

            FOR i IN 1 .. v_batch.COUNT LOOP
                IF v_batch(i).calc_score >= p_min_risk_score THEN
                    v_idx := v_idx + 1;
                    v_ids(v_idx)    := v_batch(i).log_id;
                    v_scores(v_idx) := v_batch(i).calc_score;
                    v_types(v_idx)  := fn_classify_attack_vector(v_batch(i).url_badwords, v_batch(i).body_badwords);
                END IF;
            END LOOP;

            IF v_ids.COUNT > 0 THEN
                FORALL j IN 1 .. v_ids.COUNT
                    INSERT INTO security_threats (
                        log_id, threat_type, actual_class, model_prediction, risk_score, detected_at
                    ) VALUES (
                        v_ids(j), v_types(j), 0, 1, v_scores(j), SYSTIMESTAMP
                    );
                p_threats_created := p_threats_created + SQL%ROWCOUNT;
            END IF;
        END LOOP;
        CLOSE cur_unscored;
    EXCEPTION
        WHEN OTHERS THEN
            IF cur_unscored%ISOPEN THEN
                CLOSE cur_unscored;
            END IF;
            ROLLBACK TO sp_pkg_batch_scan;
            IF SQLCODE BETWEEN -20099 AND -20000 THEN
                RAISE;
            END IF;
            RAISE_APPLICATION_ERROR(-20099, 'Package batch scan failed: ' || SQLERRM);
    END sp_batch_scan_unscored_logs;

    -- ========================================================================
    -- PUBLIC PROCEDURE 3: Release Expired IP Quarantines
    -- ========================================================================
    PROCEDURE sp_release_expired_quarantines (
        p_cutoff_time    IN  ip_quarantine_list.expires_at%TYPE DEFAULT SYSTIMESTAMP,
        p_released_count OUT NUMBER
    )
    IS
    BEGIN
        SAVEPOINT sp_pkg_release;
        UPDATE ip_quarantine_list
           SET is_active = 'N'
         WHERE is_active = 'Y'
           AND expires_at IS NOT NULL
           AND expires_at <= p_cutoff_time;

        p_released_count := SQL%ROWCOUNT;
    EXCEPTION
        WHEN OTHERS THEN
            ROLLBACK TO sp_pkg_release;
            RAISE_APPLICATION_ERROR(-20099, 'Package quarantine release failed: ' || SQLERRM);
    END sp_release_expired_quarantines;

END pkg_threat_engine;
/
SHOW ERRORS PACKAGE BODY pkg_threat_engine;