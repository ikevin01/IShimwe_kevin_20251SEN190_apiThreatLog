-- ============================================================================
-- Student Name : Ishimwe Kevin
-- Student ID   : 20251SEN190
-- Group        : Group B
-- Project Name : Automated Threat Detection and API Anomaly Logging Engine
-- File         : plsql/analytics/11_window_function_analytics.sql
-- Purpose      : Analytical SQL queries using window functions (DENSE_RANK,
--                LAG, running SUM, ROW_NUMBER) answering security decisions.
-- ============================================================================

SET PAGESIZE 100 LINESIZE 150
COLUMN endpoint_path FORMAT A32
COLUMN source_ip FORMAT A18
COLUMN threat_type FORMAT A22

-- ============================================================================
-- ANALYSIS 1: Endpoint Threat Severity Ranking (DENSE_RANK)
-- Business Question: Which API endpoints attract the highest volume and highest
-- average risk score of detected threats, and how do they rank for WAF rules?
-- ============================================================================
PROMPT === ANALYSIS 1: ENDPOINT THREAT SEVERITY RANKING (DENSE_RANK) ===
SELECT ae.endpoint_id,
       ae.http_method,
       ae.endpoint_path,
       ae.sensitivity_level,
       COUNT(st.threat_id) AS threat_count,
       ROUND(AVG(st.risk_score), 2) AS avg_risk_score,
       DENSE_RANK() OVER (
           ORDER BY COUNT(st.threat_id) DESC, AVG(st.risk_score) DESC
       ) AS threat_severity_rank
  FROM api_endpoints ae
  JOIN request_logs rl
    ON ae.endpoint_id = rl.endpoint_id
  JOIN security_threats st
    ON rl.log_id = st.log_id
 GROUP BY ae.endpoint_id, ae.http_method, ae.endpoint_path, ae.sensitivity_level
 ORDER BY threat_severity_rank, ae.endpoint_id;

-- ============================================================================
-- ANALYSIS 2: Per-IP Attack Escalation Velocity (LAG)
-- Business Question: How rapidly does each source IP escalate its risk score
-- between consecutive requests, and how many seconds elapse between probes?
-- ============================================================================
PROMPT === ANALYSIS 2: PER-IP ATTACK ESCALATION VELOCITY (LAG) ===
SELECT rl.source_ip,
       rl.log_id,
       TO_CHAR(rl.logged_at, 'YYYY-MM-DD HH24:MI:SS') AS request_time,
       st.risk_score AS current_risk,
       LAG(st.risk_score, 1, 0) OVER (
           PARTITION BY rl.source_ip
           ORDER BY rl.logged_at, rl.log_id
       ) AS prev_risk,
       st.risk_score - LAG(st.risk_score, 1, 0) OVER (
           PARTITION BY rl.source_ip
           ORDER BY rl.logged_at, rl.log_id
       ) AS risk_delta,
       ROUND(
           EXTRACT(SECOND FROM (rl.logged_at - LAG(rl.logged_at) OVER (
               PARTITION BY rl.source_ip ORDER BY rl.logged_at, rl.log_id
           ))) +
           EXTRACT(MINUTE FROM (rl.logged_at - LAG(rl.logged_at) OVER (
               PARTITION BY rl.source_ip ORDER BY rl.logged_at, rl.log_id
           ))) * 60,
           2
       ) AS seconds_since_prev
  FROM request_logs rl
  JOIN security_threats st
    ON rl.log_id = st.log_id
 ORDER BY rl.source_ip, rl.logged_at, rl.log_id;

-- ============================================================================
-- ANALYSIS 3: Cumulative Threat Exposure & Malicious Payload Trend (Running SUM)
-- Business Question: How do cumulative detected threats and cumulative malicious
-- body bytes accumulate chronologically across the API traffic timeline?
-- ============================================================================
PROMPT === ANALYSIS 3: CUMULATIVE THREAT EXPOSURE TREND (RUNNING SUM) ===
SELECT rl.log_id,
       TO_CHAR(rl.logged_at, 'YYYY-MM-DD HH24:MI:SS') AS logged_at,
       rl.source_ip,
       rl.body_length,
       CASE WHEN st.threat_id IS NOT NULL THEN 1 ELSE 0 END AS is_threat,
       SUM(CASE WHEN st.threat_id IS NOT NULL THEN 1 ELSE 0 END) OVER (
           ORDER BY rl.logged_at, rl.log_id
           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
       ) AS cumulative_threats,
       SUM(CASE WHEN st.threat_id IS NOT NULL THEN rl.body_length ELSE 0 END) OVER (
           ORDER BY rl.logged_at, rl.log_id
           ROWS BETWEEN UNBOUNDED PRECEDING AND CURRENT ROW
       ) AS cumulative_malicious_bytes
  FROM request_logs rl
  LEFT JOIN security_threats st
    ON rl.log_id = st.log_id
 FETCH FIRST 25 ROWS ONLY;

-- ============================================================================
-- ANALYSIS 4: Top Offending IP per Attack Category (ROW_NUMBER Partitioned)
-- Business Question: Which single source IP represents the highest-risk
-- offender within each distinct threat category for immediate firewall blocking?
-- ============================================================================
PROMPT === ANALYSIS 4: TOP OFFENDING IP PER THREAT CATEGORY (ROW_NUMBER) ===
WITH ranked_offenders AS (
    SELECT st.threat_type,
           rl.source_ip,
           st.threat_id,
           st.risk_score,
           TO_CHAR(st.detected_at, 'YYYY-MM-DD HH24:MI:SS') AS detected_at,
           ROW_NUMBER() OVER (
               PARTITION BY st.threat_type
               ORDER BY st.risk_score DESC, st.detected_at ASC
           ) AS category_rank
      FROM security_threats st
      JOIN request_logs rl
        ON st.log_id = rl.log_id
)
SELECT threat_type,
       source_ip AS top_offending_ip,
       threat_id,
       risk_score,
       detected_at
  FROM ranked_offenders
 WHERE category_rank = 1
 ORDER BY risk_score DESC;