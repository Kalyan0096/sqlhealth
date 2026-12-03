-- FAULT 3: stale statistics. Expected rules: Stale statistics (3).
-- 300k rows with EventType 999, which the frozen (NORECOMPUTE) statistics have never seen.
-- The workload already asks for 999 in 10% of event lookups, so the same query now
-- estimates a few thousand rows at most but reads 300k, and the modification counter jumps.
USE WideWorldImporters;
WITH n AS (SELECT TOP (300000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS rn
           FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT Lab.Events WITH (TABLOCK) (EventType, CreatedAt, Payload)
SELECT 999, SYSUTCDATETIME(), 'synthetic' FROM n;
INSERT Lab.FaultLog (fault, action) VALUES ('f3_stale_stats', 'inject');
SELECT 'f3 injected' AS status, SYSUTCDATETIME() AS at_utc;
