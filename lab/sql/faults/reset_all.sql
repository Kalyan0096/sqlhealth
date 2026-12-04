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
-- f5, f6
UPDATE Lab.Switches SET value = 0;
-- f7
IF INDEXPROPERTY(OBJECT_ID('Lab.Accounts'), 'IX_Accounts_Code_Dup', 'IndexID') IS NOT NULL
    DROP INDEX IX_Accounts_Code_Dup ON Lab.Accounts;
IF INDEXPROPERTY(OBJECT_ID('Lab.Accounts'), 'IX_Accounts_Balance', 'IndexID') IS NOT NULL
    DROP INDEX IX_Accounts_Balance ON Lab.Accounts;
-- f8
ALTER INDEX PK_GuidTable ON Lab.GuidTable REBUILD WITH (FILLFACTOR = 100);
-- f9
EXEC sp_configure 'max server memory (MB)', 2147483647; RECONFIGURE;
GO
-- f10
CREATE OR ALTER PROCEDURE Lab.usp_RecentNotes @Days int AS
SET NOCOUNT ON;
SELECT COUNT(*) AS Recent FROM Lab.Notes
WHERE CreatedAt >= DATEADD(DAY, -@Days, SYSUTCDATETIME());
GO
INSERT Lab.FaultLog (fault, action) VALUES ('all', 'reset');
SELECT 'lab reset' AS status, SYSUTCDATETIME() AS at_utc;
