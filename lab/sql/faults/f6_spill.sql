-- FAULT 6: tempdb spill. Expected rules: Memory grant / tempdb spill (7).
-- The workload starts asking usp_TopNotes for 100,000 rows instead of 20. Its sort was
-- sized for the optimizer's 100-row guess (TOP from a local variable), so it spills.
USE WideWorldImporters;
UPDATE Lab.Switches SET value = 1 WHERE name = 'f6_spill';
INSERT Lab.FaultLog (fault, action) VALUES ('f6_spill', 'inject');
SELECT 'f6 injected' AS status, SYSUTCDATETIME() AS at_utc;
