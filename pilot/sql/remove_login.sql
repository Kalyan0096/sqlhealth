-- End of pilot: remove the collector login and its user from every database. Run as sysadmin
-- after stopping the collector (python -m pilot stop):
--   sqlcmd -S <server> -E -i pilot/sql/remove_login.sql      (or open in SSMS and run)
-- Removes nothing else. The server-level GRANT and the schema DENYs go with the login and users.
SET NOCOUNT ON;
DECLARE @sql nvarchar(max) = N'';
SELECT @sql += N'USE ' + QUOTENAME(name) + N'; IF USER_ID(N''shi_collector'') IS NOT NULL '
             + N'BEGIN DROP USER shi_collector; PRINT N''dropped user shi_collector in '' + DB_NAME(); END;' + CHAR(10)
FROM sys.databases
WHERE state_desc = 'ONLINE' AND HAS_DBACCESS(name) = 1 AND is_read_only = 0;
EXEC sys.sp_executesql @sql;

IF EXISTS (SELECT 1 FROM sys.dm_exec_sessions WHERE login_name = N'shi_collector')
    PRINT N'shi_collector still has an open session: stop the collector first, then run this again.';
ELSE IF SUSER_ID(N'shi_collector') IS NOT NULL
BEGIN
    DROP LOGIN shi_collector;
    PRINT N'dropped login shi_collector';
END

SELECT CASE WHEN SUSER_ID(N'shi_collector') IS NULL THEN 'REMOVED' ELSE 'STILL PRESENT' END AS result;
