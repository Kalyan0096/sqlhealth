-- Undo every fault and return the lab to a healthy baseline.
USE WideWorldImporters;
-- f1
IF INDEXPROPERTY(OBJECT_ID('Sales.Orders'), 'FK_Sales_Orders_CustomerID', 'IndexID') IS NULL
    CREATE INDEX FK_Sales_Orders_CustomerID ON Sales.Orders (CustomerID) ON [USERDATA];
-- f2
EXEC sp_recompile 'Lab.usp_GetOrdersByCustomer';
-- f3
DELETE Lab.Events WHERE EventType = 999;
UPDATE STATISTICS Lab.Events WITH FULLSCAN, NORECOMPUTE;
INSERT Lab.FaultLog (fault, action) VALUES ('all', 'reset');
SELECT 'lab reset' AS status, SYSUTCDATETIME() AS at_utc;
