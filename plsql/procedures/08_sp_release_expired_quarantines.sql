-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/procedures/08_sp_release_expired_quarantines.sql
-- Purpose      : Deactivates expired IP quarantine records (IS_ACTIVE = 'N')
--                and returns the number of released IPs.
-- ============================================================================

CREATE OR REPLACE PROCEDURE sp_release_expired_quarantines (
    p_cutoff_time    IN  ip_quarantine_list.expires_at%TYPE DEFAULT SYSTIMESTAMP,
    p_released_count OUT NUMBER
)
IS
BEGIN
    SAVEPOINT sp_before_release;

    IF p_cutoff_time IS NULL THEN
        RAISE_APPLICATION_ERROR(-20004, 'Cutoff timestamp cannot be null.');
    END IF;

    UPDATE ip_quarantine_list
       SET is_active = 'N'
     WHERE is_active = 'Y'
       AND expires_at IS NOT NULL
       AND expires_at <= p_cutoff_time;

    p_released_count := SQL%ROWCOUNT;

EXCEPTION
    WHEN OTHERS THEN
        ROLLBACK TO sp_before_release;
        IF SQLCODE BETWEEN -20099 AND -20000 THEN
            RAISE;
        END IF;
        RAISE_APPLICATION_ERROR(-20099, 'Failed to release expired quarantines: ' || SQLERRM);
END sp_release_expired_quarantines;
/
SHOW ERRORS PROCEDURE sp_release_expired_quarantines;