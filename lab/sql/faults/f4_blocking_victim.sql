-- Victim session for FAULT 4: keeps updating Lab.Stock for 4 minutes. While f4 holds its
-- table lock, each call waits (LCK_M_IX); afterwards the calls run normally until the end.
USE WideWorldImporters;
SET NOCOUNT ON;
WAITFOR DELAY '00:00:02';   -- let the blocker take its lock first
DECLARE @end datetime2 = DATEADD(MINUTE, 4, SYSUTCDATETIME()), @calls int = 0;
WHILE SYSUTCDATETIME() < @end
BEGIN
    DECLARE @s int = 1 + ABS(CHECKSUM(NEWID())) % 1000;
    EXEC Lab.usp_TouchStock @s;
    SET @calls += 1;
    WAITFOR DELAY '00:00:00.200';
END
SELECT @calls AS victim_calls;
