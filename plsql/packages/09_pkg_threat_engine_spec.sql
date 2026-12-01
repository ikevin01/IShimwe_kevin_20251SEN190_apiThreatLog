-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/packages/09_pkg_threat_engine_spec.sql
-- Purpose      : Public specification for PKG_THREAT_ENGINE grouping threat
--                scoring, validation, ingestion, quarantine, and batch scanning.
-- ============================================================================

CREATE OR REPLACE PACKAGE pkg_threat_engine AS

    -- Centralized security policy & batch tuning constants
    c_risk_flag_threshold    CONSTANT security_threats.risk_score%TYPE := 50;
    c_quarantine_threshold   CONSTANT security_threats.risk_score%TYPE := 80;
    c_default_quarantine_hrs CONSTANT PLS_INTEGER := 24;
    c_weight_badword         CONSTANT PLS_INTEGER := 15;
    c_weight_special_char    CONSTANT PLS_INTEGER := 2;
    c_weight_ml_prediction   CONSTANT PLS_INTEGER := 35;
    c_bulk_batch_limit       CONSTANT PLS_INTEGER := 50;

    -- Public Calculation, Validation & Lookup Functions
    FUNCTION fn_calc_risk_score (
        p_log_id           IN request_logs.log_id%TYPE,
        p_model_prediction IN security_threats.model_prediction%TYPE DEFAULT 0
    ) RETURN security_threats.risk_score%TYPE;

    FUNCTION fn_is_ip_quarantined (
        p_blocked_ip IN ip_quarantine_list.blocked_ip%TYPE
    ) RETURN CHAR;

    FUNCTION fn_get_endpoint_threat_rate (
        p_endpoint_id IN api_endpoints.endpoint_id%TYPE
    ) RETURN NUMBER;

    -- Public Transactional & Batch Procedures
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
    );

    PROCEDURE sp_batch_scan_unscored_logs (
        p_min_risk_score  IN  security_threats.risk_score%TYPE DEFAULT c_risk_flag_threshold,
        p_threats_created OUT NUMBER
    );

    PROCEDURE sp_release_expired_quarantines (
        p_cutoff_time    IN  ip_quarantine_list.expires_at%TYPE DEFAULT SYSTIMESTAMP,
        p_released_count OUT NUMBER
    );

END pkg_threat_engine;
/
SHOW ERRORS PACKAGE pkg_threat_engine;