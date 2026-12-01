-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/functions/03_fn_validate_http_request.sql
-- Purpose      : Validates HTTP method allowlist, body length bounds, and
--                HTTP status code range before request ingestion.
-- ============================================================================

CREATE OR REPLACE FUNCTION fn_validate_http_request (
    p_http_method IN api_endpoints.http_method%TYPE,
    p_body_length IN request_logs.body_length%TYPE,
    p_http_status IN request_logs.http_status%TYPE
) RETURN VARCHAR2
IS
    v_method_clean api_endpoints.http_method%TYPE;
BEGIN
    IF p_http_method IS NULL THEN
        RAISE_APPLICATION_ERROR(-20011, 'HTTP method cannot be null.');
    END IF;

    v_method_clean := UPPER(TRIM(p_http_method));

    IF v_method_clean NOT IN ('GET', 'POST', 'PUT', 'DELETE', 'PATCH', 'OPTIONS', 'HEAD') THEN
        RAISE_APPLICATION_ERROR(-20011, 'Unsupported HTTP method: ' || v_method_clean || '.');
    END IF;

    IF p_body_length IS NULL OR p_body_length < 0 OR p_body_length > 10485760 THEN
        RAISE_APPLICATION_ERROR(-20005, 'Body length must be between 0 and 10,485,760 bytes (10 MB).');
    END IF;

    IF p_http_status IS NULL OR p_http_status < 100 OR p_http_status > 599 THEN
        RAISE_APPLICATION_ERROR(-20005, 'HTTP status code must be within valid range 100-599.');
    END IF;

    RETURN 'VALID';

EXCEPTION
    WHEN VALUE_ERROR THEN
        RAISE_APPLICATION_ERROR(-20004, 'Invalid data type or length in HTTP request validation.');
    WHEN OTHERS THEN
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Unexpected error in FN_VALIDATE_HTTP_REQUEST: ' || SQLERRM);
END fn_validate_http_request;
/
SHOW ERRORS FUNCTION fn_validate_http_request;