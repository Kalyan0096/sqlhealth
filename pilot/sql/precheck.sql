-- Pilot pre-check (read-only). Run as any login that can see all databases, e.g. sysadmin:
--   sqlcmd -S <server> -E -i pilot/sql/precheck.sql        (or open in SSMS and run)
-- Shows the version, and per database whether Query Store is on, which the pilot needs.
SET NOCOUNT ON;
SELECT CAST(SERVERPROPERTY('ProductVersion') AS varchar(20)) AS product_version,
       CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS major_version,
       CAST(SERVERPROPERTY('Edition') AS varchar(60)) AS edition,
       CASE WHEN CAST(SERVERPROPERTY('ProductMajorVersion') AS int) >= 13 THEN 'OK'
            ELSE 'NOT SUPPORTED: needs SQL Server 2016 or later (Query Store)' END AS supported,
       CASE WHEN CAST(SERVERPROPERTY('IsIntegratedSecurityOnly') AS int) = 0 THEN 'OK (mixed mode)'
            ELSE 'Windows-only: the collector''s SQL login needs mixed-mode authentication (restart required)'
       END AS authentication;

IF CAST(SERVERPROPERTY('ProductMajorVersion') AS int) >= 13
BEGIN
    CREATE TABLE #qs (db sysname, qs_state nvarchar(60), size_mb bigint, max_mb bigint,
                      capture_mode nvarchar(60), interval_min bigint);
    DECLARE @sql nvarchar(max) = N'';
    SELECT @sql += N'USE ' + QUOTENAME(name) + N'; INSERT #qs SELECT DB_NAME(), actual_state_desc, '
                 + N'current_storage_size_mb, max_storage_size_mb, query_capture_mode_desc, interval_length_minutes '
                 + N'FROM sys.database_query_store_options;' + CHAR(10)
    FROM sys.databases
    WHERE database_id > 4 AND state_desc = 'ONLINE' AND HAS_DBACCESS(name) = 1;
    EXEC sys.sp_executesql @sql;

    SELECT d.name AS database_name, d.compatibility_level, d.is_read_only,
           ISNULL(q.qs_state, 'OFF') AS query_store, q.size_mb, q.max_mb, q.capture_mode, q.interval_min,
           CASE WHEN q.qs_state = 'READ_WRITE' THEN 'ready'
                WHEN q.qs_state = 'READ_ONLY' THEN 'Query Store is READ_ONLY (often full): raise MAX_STORAGE_SIZE_MB'
                ELSE 'needs: ALTER DATABASE ' + QUOTENAME(d.name) + ' SET QUERY_STORE = ON (OPERATION_MODE = READ_WRITE);'
           END AS pilot_status
    FROM sys.databases d
    LEFT JOIN #qs q ON q.db = d.name
    WHERE d.database_id > 4
    ORDER BY d.name;
    DROP TABLE #qs;
END
