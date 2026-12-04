-- FAULT 5: implicit conversion. Expected rules: Implicit conversion (5).
-- Simulates an app release that sends the account code as nvarchar instead of varchar.
-- The SQL-collation varchar column must be converted, so the index seek becomes a scan.
USE WideWorldImporters;
UPDATE Lab.Switches SET value = 1 WHERE name = 'f5_implicit_conversion';
INSERT Lab.FaultLog (fault, action) VALUES ('f5_implicit_conversion', 'inject');
SELECT 'f5 injected' AS status, SYSUTCDATETIME() AS at_utc;
