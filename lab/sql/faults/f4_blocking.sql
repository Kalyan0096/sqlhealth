-- FAULT 4: blocking. Expected rules: Blocking and deadlocks (6), Wait-stat shift (9, LCK_M_*).
-- Holds an exclusive lock on Lab.Stock for 3 minutes while f4_blocking_victim.sql sessions
-- (an app's stock-update path) queue behind it. inject.sh starts both in the background.
-- Lab.Stock is used by nothing else, so the main workload keeps running and the other
-- faults stay visible (in Phase 2 a table lock on OrdersSkew stalled every workload thread).
USE WideWorldImporters;
INSERT Lab.FaultLog (fault, action) VALUES ('f4_blocking', 'inject');
BEGIN TRAN;
    UPDATE Lab.Stock WITH (TABLOCKX) SET Qty = Qty WHERE StockID = 1;
    WAITFOR DELAY '00:03:00';
ROLLBACK;
SELECT 'f4 released' AS status, SYSUTCDATETIME() AS at_utc;
