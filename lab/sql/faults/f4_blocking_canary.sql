-- M8: a fourth f4 victim whose blocked statement carries canary values, so the blocking
-- path (statement text captured while it waits) is covered by the privacy scan too.
USE WideWorldImporters;
SET NOCOUNT ON;
WAITFOR DELAY '00:00:03';   -- let the blocker take its lock first
UPDATE Lab.Stock SET Qty = Qty
WHERE StockID = 1 AND N'CNRY-BLK-9a8b' <> N'' /* CNRY-BLKC-7c6d */;
SELECT 'canary victim done' AS status;
