-- Windows pilot test database: Query Store on (1-minute intervals), 200k orders, one proc.
-- Works on SQL Server 2016 RTM and later (no CREATE OR ALTER).
SET NOCOUNT ON;
IF DB_ID('PilotDb') IS NOT NULL
BEGIN
    ALTER DATABASE PilotDb SET SINGLE_USER WITH ROLLBACK IMMEDIATE;
    DROP DATABASE PilotDb;
END
GO
CREATE DATABASE PilotDb;
GO
ALTER DATABASE PilotDb SET QUERY_STORE = ON;
ALTER DATABASE PilotDb SET QUERY_STORE (OPERATION_MODE = READ_WRITE, INTERVAL_LENGTH_MINUTES = 1,
    DATA_FLUSH_INTERVAL_SECONDS = 60, QUERY_CAPTURE_MODE = ALL);
GO
USE PilotDb;
GO
CREATE TABLE dbo.Orders (OrderID int IDENTITY PRIMARY KEY, CustomerID int NOT NULL,
                         Amount money NOT NULL, Note varchar(50) NOT NULL);
INSERT dbo.Orders (CustomerID, Amount, Note)
SELECT TOP (200000) ABS(CHECKSUM(NEWID())) % 5000, ABS(CHECKSUM(NEWID())) % 100000 / 100.0, 'note'
FROM sys.all_objects a CROSS JOIN sys.all_objects b;
CREATE INDEX IX_Orders_Customer ON dbo.Orders (CustomerID);
GO
CREATE PROCEDURE dbo.usp_OrdersByCustomer @c int
AS
SET NOCOUNT ON;
SELECT OrderID, Amount FROM dbo.Orders WHERE CustomerID = @c;
GO
