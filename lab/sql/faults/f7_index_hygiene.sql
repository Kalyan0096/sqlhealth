-- FAULT 7: unused + duplicate index. Expected rules: Index hygiene (8).
-- IX_Accounts_Code_Dup repeats the key of IX_Accounts_Code. IX_Accounts_Balance is updated
-- by every usp_TouchAccount call and never read.
USE WideWorldImporters;
IF INDEXPROPERTY(OBJECT_ID('Lab.Accounts'), 'IX_Accounts_Code_Dup', 'IndexID') IS NULL
    CREATE INDEX IX_Accounts_Code_Dup ON Lab.Accounts (AccountCode);
IF INDEXPROPERTY(OBJECT_ID('Lab.Accounts'), 'IX_Accounts_Balance', 'IndexID') IS NULL
    CREATE INDEX IX_Accounts_Balance ON Lab.Accounts (Balance);
INSERT Lab.FaultLog (fault, action) VALUES ('f7_index_hygiene', 'inject');
SELECT 'f7 injected' AS status, SYSUTCDATETIME() AS at_utc;
