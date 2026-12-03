-- FAULT 1: missing index. Expected rules: Missing index (4), Plan regression (1).
-- Sales.Orders lookups by CustomerID go from Index Seek to Clustered Index Scan.
USE WideWorldImporters;
IF INDEXPROPERTY(OBJECT_ID('Sales.Orders'), 'FK_Sales_Orders_CustomerID', 'IndexID') IS NOT NULL
    DROP INDEX FK_Sales_Orders_CustomerID ON Sales.Orders;
INSERT Lab.FaultLog (fault, action) VALUES ('f1_missing_index', 'inject');
SELECT 'f1 injected' AS status, SYSUTCDATETIME() AS at_utc;
