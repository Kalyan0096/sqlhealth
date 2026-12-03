-- Ground-truth log of when each fault was injected or reset.
-- Gate 2 scoring compares rule findings against this table.
USE WideWorldImporters;
IF OBJECT_ID('Lab.FaultLog') IS NULL
CREATE TABLE Lab.FaultLog (
    id     int IDENTITY PRIMARY KEY,
    fault  varchar(50) NOT NULL,
    action varchar(10) NOT NULL,
    at_utc datetime2(0) NOT NULL DEFAULT SYSUTCDATETIME());
SELECT 'FaultLog ready' AS status;
