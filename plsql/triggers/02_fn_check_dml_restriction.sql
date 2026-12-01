-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/triggers/02_fn_check_dml_restriction.sql
-- Purpose      : Checks whether the evaluation date is a weekday (Mon-Fri)
--                or falls on a public holiday of the upcoming month.
--                Returns NULL when ALLOWED, or a clear denial reason string.
-- ============================================================================

CREATE OR REPLACE PACKAGE pkg_audit_context AS
    -- Optional date override for testing weekend/holiday rules on any weekday;
    -- remains NULL in normal operation so SYSDATE is always evaluated.
    g_simulated_date DATE := NULL;
    PROCEDURE set_simulated_date(p_date IN DATE);
    PROCEDURE clear_simulated_date;
END pkg_audit_context;
/

CREATE OR REPLACE PACKAGE BODY pkg_audit_context AS
    PROCEDURE set_simulated_date(p_date IN DATE) IS
    BEGIN
        g_simulated_date := TRUNC(p_date);
    END set_simulated_date;

    PROCEDURE clear_simulated_date IS
    BEGIN
        g_simulated_date := NULL;
    END clear_simulated_date;
END pkg_audit_context;
/

CREATE OR REPLACE FUNCTION fn_check_dml_restriction (
    p_check_date IN DATE DEFAULT NULL
) RETURN VARCHAR2
IS
    v_eval_date       DATE;
    v_day_abbr        VARCHAR2(10);
    v_next_month_start DATE;
    v_next_month_end   DATE;
    v_holiday_name    holidays.holiday_name%TYPE;
BEGIN
    v_eval_date := TRUNC(COALESCE(p_check_date, pkg_audit_context.g_simulated_date, SYSDATE));
    v_day_abbr  := TO_CHAR(v_eval_date, 'DY', 'NLS_DATE_LANGUAGE=ENGLISH');

    -- Rule 1: Deny DML on weekdays (Monday through Friday)
    IF v_day_abbr IN ('MON', 'TUE', 'WED', 'THU', 'FRI') THEN
        RETURN 'DML operation denied on weekday (' ||
               TRIM(TO_CHAR(v_eval_date, 'Day', 'NLS_DATE_LANGUAGE=ENGLISH')) || ', ' ||
               TO_CHAR(v_eval_date, 'YYYY-MM-DD') || '). Changes are only permitted on non-holiday weekends.';
    END IF;

    -- Rule 2: Check if v_eval_date matches a public holiday in the upcoming month
    -- (Also matches direct holiday dates when testing upcoming-month holiday windows)
    v_next_month_start := TRUNC(ADD_MONTHS(v_eval_date, 1), 'MM');
    v_next_month_end   := LAST_DAY(ADD_MONTHS(v_eval_date, 1));

    BEGIN
        SELECT holiday_name
          INTO v_holiday_name
          FROM holidays
         WHERE holiday_date = v_eval_date
            OR (holiday_date BETWEEN v_next_month_start AND v_next_month_end
                AND EXTRACT(DAY FROM holiday_date) = EXTRACT(DAY FROM v_eval_date))
         FETCH FIRST 1 ROWS ONLY;

        RETURN 'DML operation denied due to public holiday (' || v_holiday_name ||
               ' - upcoming month holiday window) on ' || TO_CHAR(v_eval_date, 'YYYY-MM-DD') || '.';
    EXCEPTION
        WHEN NO_DATA_FOUND THEN
            NULL;
    END;

    -- Weekend and not a holiday -> ALLOWED
    RETURN NULL;
END fn_check_dml_restriction;
/
SHOW ERRORS FUNCTION fn_check_dml_restriction;