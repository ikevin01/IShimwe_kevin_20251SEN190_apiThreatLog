-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/functions/02_fn_is_ip_quarantined.sql
-- Purpose      : Validates whether a source IP address currently has an
--                active (IS_ACTIVE = 'Y'), non-expired quarantine ban.
-- ============================================================================

CREATE OR REPLACE FUNCTION fn_is_ip_quarantined (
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

    IF v_active_count > 0 THEN
        RETURN 'Y';
    ELSE
        RETURN 'N';
    END IF;

EXCEPTION
    WHEN VALUE_ERROR THEN
        RAISE_APPLICATION_ERROR(-20004, 'Invalid IP address format supplied to FN_IS_IP_QUARANTINED.');
    WHEN OTHERS THEN
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Unexpected error in FN_IS_IP_QUARANTINED: ' || SQLERRM);
END fn_is_ip_quarantined;
/
SHOW ERRORS FUNCTION fn_is_ip_quarantined;