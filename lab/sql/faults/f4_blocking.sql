-- FAULT 4: blocking. Expected rules: Blocking and deadlocks (6), Wait-stat shift (9, LCK_M_*).
-- Holds an exclusive table lock for 3 minutes. Run it in the background with:
--   ./inject.sh f4_blocking      (the script backgrounds this one automatically)
-- Workload UPDATEs queue behind it (writers block writers even with RCSI).
USE WideWorldImporters;
INSERT Lab.FaultLog (fault, action) VALUES ('f4_blocking', 'inject');
BEGIN TRAN;
    UPDATE Lab.OrdersSkew WITH (TABLOCKX) SET Amount = Amount WHERE OrderID = 1;
    WAITFOR DELAY '00:03:00';
ROLLBACK;
SELECT 'f4 released' AS status, SYSUTCDATETIME() AS at_utc;
