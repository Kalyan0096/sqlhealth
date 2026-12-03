-- M3 step 3: synthetic lab tables whose problems we control.
-- All data is generated, so it's safe to look at anything in this lab.
USE WideWorldImporters;
GO
IF SCHEMA_ID('Lab') IS NULL EXEC('CREATE SCHEMA Lab');
GO
DROP TABLE IF EXISTS Lab.OrdersSkew, Lab.Events;
GO
-- Skewed table for parameter sniffing: CustomerID 1 has ~40% of rows, everyone else ~30.
CREATE TABLE Lab.OrdersSkew (
    OrderID    int IDENTITY PRIMARY KEY,
    CustomerID int NOT NULL,
    OrderDate  datetime2(0) NOT NULL,
    Amount     decimal(12,2) NOT NULL,
    Notes      char(200) NOT NULL);
WITH n AS (SELECT TOP (1000000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS rn
           FROM sys.all_objects a CROSS JOIN sys.all_objects b CROSS JOIN sys.all_objects c)
INSERT Lab.OrdersSkew WITH (TABLOCK) (CustomerID, OrderDate, Amount, Notes)
SELECT CASE WHEN rn % 10 < 4 THEN 1 ELSE 2 + rn % 20000 END,
       DATEADD(MINUTE, -CAST(rn AS int), SYSUTCDATETIME()),
       rn % 1000 + 0.99, 'synthetic'
FROM n;
CREATE INDEX IX_OrdersSkew_Customer ON Lab.OrdersSkew (CustomerID);
GO
-- Events table for stale statistics: stats are frozen (NORECOMPUTE) so inserts make them stale.
CREATE TABLE Lab.Events (
    EventID   int IDENTITY PRIMARY KEY,
    EventType int NOT NULL,
    CreatedAt datetime2(0) NOT NULL,
    Payload   char(100) NOT NULL);
WITH n AS (SELECT TOP (200000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS rn
           FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT Lab.Events WITH (TABLOCK) (EventType, CreatedAt, Payload)
SELECT 1 + rn % 100, DATEADD(SECOND, -CAST(rn AS int), SYSUTCDATETIME()), 'synthetic'
FROM n;
CREATE INDEX IX_Events_Type ON Lab.Events (EventType);
UPDATE STATISTICS Lab.Events WITH FULLSCAN, NORECOMPUTE;
GO
-- Procedures the workload calls (named so they're easy to find in Query Store).
CREATE OR ALTER PROCEDURE Lab.usp_GetOrdersByCustomer @CustomerID int AS
SET NOCOUNT ON;
SELECT COUNT(*) AS Orders, SUM(Amount) AS Total, MAX(Notes) AS AnyNote
FROM Lab.OrdersSkew WHERE CustomerID = @CustomerID;
GO
CREATE OR ALTER PROCEDURE Lab.usp_EventsByType @EventType int AS
SET NOCOUNT ON;
SELECT e.EventType, COUNT(*) AS N, MAX(e.Payload) AS P
FROM Lab.Events e WHERE e.EventType = @EventType
GROUP BY e.EventType
OPTION (RECOMPILE);  -- estimate comes from the (stale) statistics every time
GO
CREATE OR ALTER PROCEDURE Lab.usp_SalesOrdersByCustomer @CustomerID int AS
SET NOCOUNT ON;
SELECT COUNT(*) AS Orders, MAX(OrderDate) AS LastOrder
FROM Sales.Orders WHERE CustomerID = @CustomerID;
GO
CREATE OR ALTER PROCEDURE Lab.usp_TouchOrder @OrderID int AS
SET NOCOUNT ON;
UPDATE Lab.OrdersSkew SET Amount = Amount WHERE OrderID = @OrderID;
GO
-- Workload: a random mix of calls for @Minutes. Baseline traffic never asks for customer 1.
CREATE OR ALTER PROCEDURE Lab.usp_RunWorkload @Minutes int = 10 AS
SET NOCOUNT ON;
DECLARE @end datetime2 = DATEADD(MINUTE, @Minutes, SYSUTCDATETIME()), @r int, @calls int = 0;
WHILE SYSUTCDATETIME() < @end
BEGIN
    SET @r = ABS(CHECKSUM(NEWID())) % 100;
    IF @r < 40 BEGIN DECLARE @c int = 2 + ABS(CHECKSUM(NEWID())) % 20000; EXEC Lab.usp_GetOrdersByCustomer @c; END
    -- 10% of event lookups ask for type 999: zero rows until fault f3 inserts 300k of them.
    ELSE IF @r < 65 BEGIN DECLARE @t int = CASE WHEN ABS(CHECKSUM(NEWID())) % 10 = 0 THEN 999
                                                ELSE 1 + ABS(CHECKSUM(NEWID())) % 100 END;
                          EXEC Lab.usp_EventsByType @t; END
    ELSE IF @r < 90 BEGIN DECLARE @s int = 1 + ABS(CHECKSUM(NEWID())) % 1060; EXEC Lab.usp_SalesOrdersByCustomer @s; END
    ELSE BEGIN DECLARE @o int = 1 + ABS(CHECKSUM(NEWID())) % 1000000; EXEC Lab.usp_TouchOrder @o; END
    SET @calls += 1;
    WAITFOR DELAY '00:00:00.050';
END
SELECT @calls AS calls_made;
GO
SELECT 'OrdersSkew' AS t, COUNT(*) AS rows_ FROM Lab.OrdersSkew
UNION ALL SELECT 'Events', COUNT(*) FROM Lab.Events;
