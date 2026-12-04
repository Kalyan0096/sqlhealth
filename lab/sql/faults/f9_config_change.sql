-- FAULT 9: configuration change. Expected rules: Configuration change (10).
-- Someone caps max server memory far below the machine's RAM.
USE master;
EXEC sp_configure 'max server memory (MB)', 2048; RECONFIGURE;
INSERT WideWorldImporters.Lab.FaultLog (fault, action) VALUES ('f9_config_change', 'inject');
SELECT 'f9 injected' AS status, SYSUTCDATETIME() AS at_utc;
