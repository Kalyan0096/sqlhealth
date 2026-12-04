-- FAULT 10: deploy / DDL. Expected rules: Schema change / deploy (11).
-- A "refactor" ships a non-SARGable predicate: the index seek on CreatedAt becomes a scan.
USE WideWorldImporters;
GO
CREATE OR ALTER PROCEDURE Lab.usp_RecentNotes @Days int AS
SET NOCOUNT ON;
SELECT COUNT(*) AS Recent FROM Lab.Notes
WHERE DATEDIFF(DAY, CreatedAt, SYSUTCDATETIME()) <= @Days;
GO
INSERT Lab.FaultLog (fault, action) VALUES ('f10_deploy', 'inject');
SELECT 'f10 injected' AS status, SYSUTCDATETIME() AS at_utc;
