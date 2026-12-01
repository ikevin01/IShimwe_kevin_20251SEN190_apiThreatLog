-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/procedures/07_sp_batch_scan_unscored_logs.sql
-- Purpose      : Uses an explicit cursor with BULK COLLECT (LIMIT 50) and
--                FORALL to batch-scan unscored requests and insert threats.
-- ============================================================================

CREATE OR REPLACE PROCEDURE sp_batch_scan_unscored_logs (
    p_min_risk_score  IN  security_threats.risk_score%TYPE DEFAULT 50,
    p_threats_created OUT NUMBER
)
IS
    CURSOR cur_unscored_requests IS
        SELECT rl.log_id,
               rlm.url_badwords,
               rlm.body_badwords,
               fn_calc_risk_score(rl.log_id, 0) AS calc_score
          FROM request_logs rl
          JOIN request_lexical_metrics rlm
            ON rl.log_id = rlm.log_id
         WHERE NOT EXISTS (
               SELECT 1
                 FROM security_threats st
                WHERE st.log_id = rl.log_id
         );

    TYPE t_unscored_tab IS TABLE OF cur_unscored_requests%ROWTYPE;
    v_batch          t_unscored_tab;

    TYPE t_log_id_tab IS TABLE OF security_threats.log_id%TYPE INDEX BY PLS_INTEGER;
    TYPE t_type_tab   IS TABLE OF security_threats.threat_type%TYPE INDEX BY PLS_INTEGER;
    TYPE t_score_tab  IS TABLE OF security_threats.risk_score%TYPE INDEX BY PLS_INTEGER;

    v_ins_log_ids    t_log_id_tab;
    v_ins_types      t_type_tab;
    v_ins_scores     t_score_tab;
    v_idx            PLS_INTEGER;
    c_batch_limit    CONSTANT PLS_INTEGER := 50;
BEGIN
    SAVEPOINT sp_before_batch_scan;
    p_threats_created := 0;

    IF p_min_risk_score < 0 OR p_min_risk_score > 100 THEN
        RAISE_APPLICATION_ERROR(-20005, 'Minimum risk threshold must be between 0 and 100.');
    END IF;

    OPEN cur_unscored_requests;
    LOOP
        FETCH cur_unscored_requests BULK COLLECT INTO v_batch LIMIT c_batch_limit;
        EXIT WHEN v_batch.COUNT = 0;

        v_ins_log_ids.DELETE;
        v_ins_types.DELETE;
        v_ins_scores.DELETE;
        v_idx := 0;

        FOR i IN 1 .. v_batch.COUNT LOOP
            IF v_batch(i).calc_score >= p_min_risk_score THEN
                v_idx := v_idx + 1;
                v_ins_log_ids(v_idx) := v_batch(i).log_id;
                v_ins_scores(v_idx)  := v_batch(i).calc_score;

                IF NVL(v_batch(i).url_badwords, 0) > 0 AND NVL(v_batch(i).body_badwords, 0) > 0 THEN
                    v_ins_types(v_idx) := 'HYBRID_INJECTION';
                ELSIF NVL(v_batch(i).url_badwords, 0) > 0 THEN
                    v_ins_types(v_idx) := 'URL_SQLI_XSS';
                ELSIF NVL(v_batch(i).body_badwords, 0) > 0 THEN
                    v_ins_types(v_idx) := 'PAYLOAD_INJECTION';
                ELSE
                    v_ins_types(v_idx) := 'BEHAVIORAL_ANOMALY';
                END IF;
            END IF;
        END LOOP;

        IF v_ins_log_ids.COUNT > 0 THEN
            FORALL j IN 1 .. v_ins_log_ids.COUNT
                INSERT INTO security_threats (
                    log_id, threat_type, actual_class, model_prediction, risk_score, detected_at
                ) VALUES (
                    v_ins_log_ids(j), v_ins_types(j), 0, 1, v_ins_scores(j), SYSTIMESTAMP
                );

            p_threats_created := p_threats_created + SQL%ROWCOUNT;
        END IF;
    END LOOP;
    CLOSE cur_unscored_requests;

EXCEPTION
    WHEN OTHERS THEN
        IF cur_unscored_requests%ISOPEN THEN
            CLOSE cur_unscored_requests;
        END IF;
        ROLLBACK TO sp_before_batch_scan;
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Batch threat scan failed: ' || SQLERRM);
END sp_batch_scan_unscored_logs;
/
SHOW ERRORS PROCEDURE sp_batch_scan_unscored_logs;