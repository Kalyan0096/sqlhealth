-- M3 step 3: synthetic lab tables whose problems we control.
-- All data is generated, so it's safe to look at anything in this lab.
USE WideWorldImporters;
GO
IF SCHEMA_ID('Lab') IS NULL EXEC('CREATE SCHEMA Lab');
GO
DROP TABLE IF EXISTS Lab.OrdersSkew, Lab.Events, Lab.Accounts, Lab.Notes, Lab.GuidTable, Lab.Switches, Lab.Stock;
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
-- Phase 2 tables (faults f5-f10).
-- Accounts: SQL collation on purpose. Compared with an nvarchar parameter, a SQL-collation
-- varchar column must be converted, so the index can't be seeked (f5 implicit conversion).
CREATE TABLE Lab.Accounts (
    AccountID   int IDENTITY PRIMARY KEY,
    AccountCode varchar(20) COLLATE SQL_Latin1_General_CP1_CI_AS NOT NULL,
    Balance     decimal(12,2) NOT NULL,
    Filler      char(100) NOT NULL);
WITH n AS (SELECT TOP (200000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS rn
           FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT Lab.Accounts WITH (TABLOCK) (AccountCode, Balance, Filler)
SELECT 'AC' + RIGHT('0000000' + CAST(rn AS varchar(10)), 7), rn % 5000, 'synthetic' FROM n;
CREATE INDEX IX_Accounts_Code ON Lab.Accounts (AccountCode) INCLUDE (Balance);
GO
-- Notes: Top-N sort target (f6 spill) and the deploy target (f10).
CREATE TABLE Lab.Notes (
    NoteID    int IDENTITY PRIMARY KEY,
    CreatedAt datetime2(0) NOT NULL,
    Body      char(200) NOT NULL);
WITH n AS (SELECT TOP (400000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)) AS rn
           FROM sys.all_objects a CROSS JOIN sys.all_objects b)
INSERT Lab.Notes WITH (TABLOCK) (CreatedAt, Body)
SELECT DATEADD(MINUTE, -CAST(rn AS int) / 2, SYSUTCDATETIME()), CAST(CHECKSUM(NEWID()) AS varchar(20)) FROM n;
CREATE INDEX IX_Notes_CreatedAt ON Lab.Notes (CreatedAt);
GO
-- GuidTable: random GUID keys, rebuilt full, so it starts unfragmented with every page full.
-- f8 adds more random GUIDs: they land between existing keys on every page, so pages split.
-- (With sequential keys the new random ones sort into a separate range and fill fresh pages.)
CREATE TABLE Lab.GuidTable (
    Id     uniqueidentifier NOT NULL CONSTRAINT DF_GuidTable_Id DEFAULT NEWID(),
    Filler char(100) NOT NULL,
    CONSTRAINT PK_GuidTable PRIMARY KEY CLUSTERED (Id));
INSERT Lab.GuidTable (Filler) SELECT TOP (100000) 'synthetic' FROM sys.all_objects a CROSS JOIN sys.all_objects b;
ALTER INDEX PK_GuidTable ON Lab.GuidTable REBUILD WITH (FILLFACTOR = 100);
GO
-- Stock: the f4 blocking target. Only f4's own sessions touch it, so blocking it never
-- stalls the main workload (which would hide the other faults).
CREATE TABLE Lab.Stock (StockID int PRIMARY KEY, Qty int NOT NULL);
INSERT Lab.Stock (StockID, Qty) SELECT TOP (1000) ROW_NUMBER() OVER (ORDER BY (SELECT NULL)), 100
FROM sys.all_objects;
GO
CREATE OR ALTER PROCEDURE Lab.usp_TouchStock @StockID int AS
SET NOCOUNT ON;
UPDATE Lab.Stock SET Qty = Qty WHERE StockID = @StockID;
GO
-- Switches let a fault change what the workload sends, the way an app release would.
CREATE TABLE Lab.Switches (name varchar(40) PRIMARY KEY, value int NOT NULL);
INSERT Lab.Switches VALUES ('f5_implicit_conversion', 0), ('f6_spill', 0);
GO
CREATE OR ALTER PROCEDURE Lab.usp_TouchAccount @AccountID int AS
SET NOCOUNT ON;
UPDATE Lab.Accounts SET Balance = Balance + 1 WHERE AccountID = @AccountID;
GO
-- Ranks the newest @N notes by Body. The plan is always compiled for a 20-row range
-- (OPTIMIZE FOR), so the sort behind ROW_NUMBER gets a grant sized for ~20 rows: fine for
-- the baseline's 20, a tempdb spill when the app asks for 100,000 (f6).
-- (Phase 2 used TOP (@k): SQL Server sorted all 400k rows with a large grant either way.)
CREATE OR ALTER PROCEDURE Lab.usp_TopNotes @N int AS
SET NOCOUNT ON;
DECLARE @from int = (SELECT MAX(NoteID) FROM Lab.Notes) - @N;
SELECT MAX(t.rn) AS N, MAX(t.Body) AS B
FROM (SELECT Body, ROW_NUMBER() OVER (ORDER BY Body DESC) AS rn
      FROM Lab.Notes WHERE NoteID > @from) AS t
-- Lab only: stop memory grant feedback from resizing the grant, so the spill stays visible.
OPTION (OPTIMIZE FOR (@from = 399980), MAXDOP 1, USE HINT ('DISABLE_ROW_MODE_MEMORY_GRANT_FEEDBACK'));
GO
CREATE OR ALTER PROCEDURE Lab.usp_RecentNotes @Days int AS
SET NOCOUNT ON;
SELECT COUNT(*) AS Recent FROM Lab.Notes
WHERE CreatedAt >= DATEADD(DAY, -@Days, SYSUTCDATETIME());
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
DECLARE @end datetime2 = DATEADD(MINUTE, @Minutes, SYSUTCDATETIME()), @r int, @calls int = 0,
        @f5 int, @f6 int, @code varchar(20), @ncode nvarchar(20);
WHILE SYSUTCDATETIME() < @end
BEGIN
    SELECT @f5 = MAX(CASE WHEN name = 'f5_implicit_conversion' THEN value END),
           @f6 = MAX(CASE WHEN name = 'f6_spill' THEN value END)
    FROM Lab.Switches;
    SET @r = ABS(CHECKSUM(NEWID())) % 100;
    IF @r < 35 BEGIN DECLARE @c int = 2 + ABS(CHECKSUM(NEWID())) % 20000; EXEC Lab.usp_GetOrdersByCustomer @c; END
    -- 10% of event lookups ask for type 999: zero rows until fault f3 inserts 300k of them.
    ELSE IF @r < 57 BEGIN DECLARE @t int = CASE WHEN ABS(CHECKSUM(NEWID())) % 10 = 0 THEN 999
                                                ELSE 1 + ABS(CHECKSUM(NEWID())) % 100 END;
                          EXEC Lab.usp_EventsByType @t; END
    ELSE IF @r < 79 BEGIN DECLARE @s int = 1 + ABS(CHECKSUM(NEWID())) % 1060; EXEC Lab.usp_SalesOrdersByCustomer @s; END
    ELSE IF @r < 87 BEGIN DECLARE @o int = 1 + ABS(CHECKSUM(NEWID())) % 1000000; EXEC Lab.usp_TouchOrder @o; END
    -- Account lookup as an app would send it. f5 flips the parameter type to nvarchar.
    ELSE IF @r < 93 BEGIN
        SET @code = 'AC' + RIGHT('0000000' + CAST(1 + ABS(CHECKSUM(NEWID())) % 200000 AS varchar(10)), 7);
        IF @f5 = 1 BEGIN
            SET @ncode = @code;
            EXEC sp_executesql N'SELECT AccountID, Balance FROM Lab.Accounts WHERE AccountCode = @c',
                               N'@c nvarchar(20)', @c = @ncode;
        END ELSE
            EXEC sp_executesql N'SELECT AccountID, Balance FROM Lab.Accounts WHERE AccountCode = @c',
                               N'@c varchar(20)', @c = @code;
    END
    ELSE IF @r < 97 BEGIN DECLARE @a int = 1 + ABS(CHECKSUM(NEWID())) % 200000; EXEC Lab.usp_TouchAccount @a; END
    ELSE IF @r < 98 BEGIN DECLARE @n int = CASE WHEN @f6 = 1 THEN 100000 ELSE 20 END; EXEC Lab.usp_TopNotes @n; END
    ELSE BEGIN DECLARE @d int = 1 + ABS(CHECKSUM(NEWID())) % 3; EXEC Lab.usp_RecentNotes @d; END
    SET @calls += 1;
    WAITFOR DELAY '00:00:00.050';
END
SELECT @calls AS calls_made;
GO
SELECT 'OrdersSkew' AS t, COUNT(*) AS rows_ FROM Lab.OrdersSkew
UNION ALL SELECT 'Events', COUNT(*) FROM Lab.Events
UNION ALL SELECT 'Accounts', COUNT(*) FROM Lab.Accounts
UNION ALL SELECT 'Notes', COUNT(*) FROM Lab.Notes
UNION ALL SELECT 'GuidTable', COUNT(*) FROM Lab.GuidTable
UNION ALL SELECT 'Stock', COUNT(*) FROM Lab.Stock;
