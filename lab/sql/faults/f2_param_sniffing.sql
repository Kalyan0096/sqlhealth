-- FAULT 2: parameter sniffing. Expected rules: Parameter sniffing (2), Plan regression (1).
-- Recompile the proc and run it first for the huge customer (40% of rows). The cached
-- plan becomes a scan, and every small-customer call in the workload reuses it.
USE WideWorldImporters;
EXEC sp_recompile 'Lab.usp_GetOrdersByCustomer';
EXEC Lab.usp_GetOrdersByCustomer @CustomerID = 1;
INSERT Lab.FaultLog (fault, action) VALUES ('f2_param_sniffing', 'inject');
SELECT 'f2 injected' AS status, SYSUTCDATETIME() AS at_utc;
