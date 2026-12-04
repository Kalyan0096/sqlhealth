-- FAULT 9: configuration change. Expected rules: Configuration change (10).
-- Someone caps max server memory far below the machine's RAM.
-- Note: this RECONFIGURE flushes the plan cache, so ci_run.sh injects f9 before the other faults.
USE master;
EXEC sp_configure 'max server memory (MB)', 2048; RECONFIGURE;
INSERT WideWorldImporters.Lab.FaultLog (fault, action) VALUES ('f9_config_change', 'inject');
SELECT 'f9 injected' AS status, SYSUTCDATETIME() AS at_utc;
