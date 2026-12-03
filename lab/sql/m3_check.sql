-- M3 "done when" check. Paste the full output back to Claude.
USE WideWorldImporters;
SET NOCOUNT ON;
PRINT '--- 1. Server';
SELECT SERVERPROPERTY('ProductVersion') AS version, SERVERPROPERTY('Edition') AS edition;
PRINT '--- 2. Database settings (expect compat 150, query store ON, READ_WRITE)';
SELECT d.compatibility_level, d.is_query_store_on, o.actual_state_desc, o.interval_length_minutes
FROM sys.databases d CROSS JOIN sys.database_query_store_options o
WHERE d.name = DB_NAME();
PRINT '--- 3. Lab tables (expect 1,000,000 and 200,000 when healthy)';
SELECT 'OrdersSkew' AS t, COUNT_BIG(*) AS rows_ FROM Lab.OrdersSkew
UNION ALL SELECT 'Events', COUNT_BIG(*) FROM Lab.Events;
PRINT '--- 4. Query Store has captured the workload procs (expect 4 rows with executions > 0)';
SELECT OBJECT_NAME(q.object_id) AS proc_name, COUNT(DISTINCT p.plan_id) AS plans,
       SUM(rs.count_executions) AS executions,
       CAST(AVG(rs.avg_duration) / 1000.0 AS decimal(10,2)) AS avg_ms,
       CAST(AVG(rs.avg_logical_io_reads) AS decimal(12,1)) AS avg_reads
FROM sys.query_store_query q
JOIN sys.query_store_plan p ON p.query_id = q.query_id
JOIN sys.query_store_runtime_stats rs ON rs.plan_id = p.plan_id
WHERE OBJECT_SCHEMA_NAME(q.object_id) = 'Lab'
GROUP BY q.object_id ORDER BY proc_name;
PRINT '--- 5. Runtime intervals captured (want 6+ for a 30-min baseline)';
SELECT COUNT(*) AS intervals, MIN(start_time) AS first_, MAX(end_time) AS last_
FROM sys.query_store_runtime_stats_interval;
PRINT '--- 6. Fault log';
SELECT * FROM Lab.FaultLog ORDER BY id;
