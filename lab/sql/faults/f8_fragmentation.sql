-- FAULT 8: fragmentation. Expected rules: Index hygiene (8, fragmentation).
-- 100k random GUIDs into a clustered index built on sequential GUIDs: page splits everywhere.
USE WideWorldImporters;
INSERT Lab.GuidTable (Id, Filler) SELECT TOP (100000) NEWID(), 'synthetic'
FROM sys.all_objects a CROSS JOIN sys.all_objects b;
INSERT Lab.FaultLog (fault, action) VALUES ('f8_fragmentation', 'inject');
SELECT 'f8 injected' AS status, SYSUTCDATETIME() AS at_utc;
