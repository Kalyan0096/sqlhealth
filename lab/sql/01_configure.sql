-- M3 step 2: configure the database for the lab.
USE master;
GO
-- Compatibility level 150 on purpose: level 160 turns on Parameter Sensitive Plan
-- optimization, which can hide the parameter-sniffing fault. We test 160 separately later.
ALTER DATABASE WideWorldImporters SET COMPATIBILITY_LEVEL = 150;
ALTER DATABASE WideWorldImporters SET QUERY_STORE = ON;
ALTER DATABASE WideWorldImporters SET QUERY_STORE (
    OPERATION_MODE = READ_WRITE,
    QUERY_CAPTURE_MODE = ALL,           -- lab only; customers usually run AUTO
    INTERVAL_LENGTH_MINUTES = 5,        -- short buckets so baselines build fast
    DATA_FLUSH_INTERVAL_SECONDS = 60,
    MAX_STORAGE_SIZE_MB = 1024,
    SIZE_BASED_CLEANUP_MODE = AUTO);
-- Advanced options visible from the start, so f9 (max server memory) is the only config change.
EXEC sp_configure 'show advanced options', 1; RECONFIGURE;
-- Make sure automatic plan correction doesn't fix our faults before we detect them.
ALTER DATABASE WideWorldImporters SET AUTOMATIC_TUNING (FORCE_LAST_GOOD_PLAN = OFF);
GO
SELECT name, compatibility_level, is_query_store_on, is_read_committed_snapshot_on
FROM sys.databases WHERE name = 'WideWorldImporters';
