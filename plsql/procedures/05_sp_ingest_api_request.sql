-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/procedures/05_sp_ingest_api_request.sql
-- Purpose      : Atomically validates and ingests an API request into
--                REQUEST_LOGS and REQUEST_LEXICAL_METRICS using SAVEPOINT.
-- ============================================================================

CREATE OR REPLACE PROCEDURE sp_ingest_api_request (
    p_endpoint_id        IN  request_logs.endpoint_id%TYPE,
    p_source_ip          IN  request_logs.source_ip%TYPE,
    p_body_length        IN  request_logs.body_length%TYPE,
    p_http_status        IN  request_logs.http_status%TYPE,
    p_url_special_chars  IN  request_lexical_metrics.url_special_chars%TYPE DEFAULT 0,
    p_url_badwords       IN  request_lexical_metrics.url_badwords%TYPE DEFAULT 0,
    p_body_special_chars IN  request_lexical_metrics.body_special_chars%TYPE DEFAULT 0,
    p_body_badwords      IN  request_lexical_metrics.body_badwords%TYPE DEFAULT 0,
    p_log_id             OUT request_logs.log_id%TYPE
)
IS
    v_method        api_endpoints.http_method%TYPE;
    v_valid_check   VARCHAR2(20);
    v_quarantined   CHAR(1);

    e_ip_quarantined EXCEPTION;
    PRAGMA EXCEPTION_INIT(e_ip_quarantined, -20010);
BEGIN
    SAVEPOINT sp_before_ingest;

    IF p_source_ip IS NULL OR TRIM(p_source_ip) IS NULL THEN
        RAISE_APPLICATION_ERROR(-20004, 'Source IP address is required for request ingestion.');
    END IF;

    -- Block traffic from currently quarantined source IPs
    v_quarantined := fn_is_ip_quarantined(TRIM(p_source_ip));
    IF v_quarantined = 'Y' THEN
        RAISE_APPLICATION_ERROR(-20010, 'Ingress rejected: source IP ' || TRIM(p_source_ip) || ' is currently quarantined.');
    END IF;

    -- Lookup parent endpoint HTTP method (raises NO_DATA_FOUND if endpoint_id invalid)
    SELECT http_method
      INTO v_method
      FROM api_endpoints
     WHERE endpoint_id = p_endpoint_id;

    -- Validate HTTP request bounds
    v_valid_check := fn_validate_http_request(v_method, p_body_length, p_http_status);

    IF NVL(p_url_special_chars, 0) < 0 OR NVL(p_url_badwords, 0) < 0
       OR NVL(p_body_special_chars, 0) < 0 OR NVL(p_body_badwords, 0) < 0 THEN
        RAISE_APPLICATION_ERROR(-20012, 'Lexical anomaly counts cannot be negative.');
    END IF;

    INSERT INTO request_logs (
        endpoint_id, source_ip, body_length, http_status, logged_at
    ) VALUES (
        p_endpoint_id, TRIM(p_source_ip), p_body_length, p_http_status, SYSTIMESTAMP
    )
    RETURNING log_id INTO p_log_id;

    INSERT INTO request_lexical_metrics (
        log_id,
        url_single_q, url_double_q, url_dashes, url_braces, url_spaces,
        url_percentages, url_semicolons, url_angle_brackets, url_special_chars, url_badwords,
        body_single_q, body_double_q, body_dashes, body_braces, body_spaces,
        body_percentages, body_semicolons, body_angle_brackets, body_special_chars, body_badwords
    ) VALUES (
        p_log_id,
        0, 0, 0, 0, 0,
        0, 0, 0, NVL(p_url_special_chars, 0), NVL(p_url_badwords, 0),
        0, 0, 0, 0, 0,
        0, 0, 0, NVL(p_body_special_chars, 0), NVL(p_body_badwords, 0)
    );

EXCEPTION
    WHEN NO_DATA_FOUND THEN
        ROLLBACK TO sp_before_ingest;
        RAISE_APPLICATION_ERROR(-20001, 'Endpoint ID ' || p_endpoint_id || ' does not exist in API_ENDPOINTS.');
    WHEN DUP_VAL_ON_INDEX THEN
        ROLLBACK TO sp_before_ingest;
        RAISE_APPLICATION_ERROR(-20003, 'Duplicate request log or lexical metric entry detected.');
    WHEN OTHERS THEN
        ROLLBACK TO sp_before_ingest;
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Failed to ingest API request: ' || SQLERRM);
END sp_ingest_api_request;
/
SHOW ERRORS PROCEDURE sp_ingest_api_request;