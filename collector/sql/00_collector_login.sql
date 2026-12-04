-- M4: least-privilege, read-only collector login.
-- Run as sysadmin with sqlcmd:  -v CollectorPassword="..." CollectorDb="WideWorldImporters"
--
-- What the login CAN see: performance DMVs, Query Store, catalog metadata (names of
-- tables, indexes, statistics). What it CANNOT do: read a single row of user data,
-- change anything, or run any procedure. The collector refuses to run if it finds
-- itself with more privilege than this (see collector/snapshot.py: privilege guard).
--
-- SQL Server 2022+ (major version 16) has finer-grained "PERFORMANCE STATE" permissions;
-- older versions fall back to VIEW SERVER STATE / VIEW DATABASE STATE.
SET NOCOUNT ON;
USE master;
IF SUSER_ID('shi_collector') IS NULL
    CREATE LOGIN shi_collector WITH PASSWORD = '$(CollectorPassword)',
        DEFAULT_DATABASE = master, CHECK_POLICY = ON, CHECK_EXPIRATION = OFF;
ELSE
    ALTER LOGIN shi_collector WITH PASSWORD = '$(CollectorPassword)';

DECLARE @major int = CAST(SERVERPROPERTY('ProductMajorVersion') AS int);
IF @major >= 16
    EXEC('GRANT VIEW SERVER PERFORMANCE STATE TO shi_collector;');
ELSE
    EXEC('GRANT VIEW SERVER STATE TO shi_collector;');
GO

USE [$(CollectorDb)];
IF USER_ID('shi_collector') IS NULL
    CREATE USER shi_collector FOR LOGIN shi_collector;

DECLARE @major int = CAST(SERVERPROPERTY('ProductMajorVersion') AS int);
IF @major >= 16
    EXEC('GRANT VIEW DATABASE PERFORMANCE STATE TO shi_collector;');
ELSE
    EXEC('GRANT VIEW DATABASE STATE TO shi_collector;');

-- Metadata visibility only (object/index/stats names, STATS_DATE). Does not grant data access.
GRANT VIEW DEFINITION TO shi_collector;

-- Defence in depth: explicitly deny data and execution on every user schema, so a
-- permissive grant to [public] on a customer database can't leak data to the collector.
DECLARE @sql nvarchar(max) = N'';
SELECT @sql += N'DENY SELECT, INSERT, UPDATE, DELETE, EXECUTE ON SCHEMA::' + QUOTENAME(name)
             + N' TO shi_collector;' + CHAR(10)
FROM sys.schemas
WHERE schema_id BETWEEN 5 AND 16383 OR name = 'dbo';
EXEC sys.sp_executesql @sql;
GO

-- Self-test: impersonate the collector and compare what it sees against sysadmin.
-- Fewer rows (silent filtering) or an error means the fine-grained 2022 permission was not
-- enough for that view; only then do we widen to VIEW DATABASE STATE / VIEW SERVER STATE.
USE [$(CollectorDb)];
SET NOCOUNT ON;
DECLARE @checks TABLE (id int IDENTITY, scope varchar(8), name sysname, q nvarchar(max),
                       as_sa bigint, as_collector bigint, err nvarchar(400), round_ int, widened varchar(40));
INSERT @checks (scope, name, q) VALUES
 ('database', 'query_store_query',         N'SELECT @c = COUNT_BIG(*) FROM sys.query_store_query'),
 ('database', 'query_store_plan',          N'SELECT @c = COUNT_BIG(*) FROM sys.query_store_plan'),
 ('database', 'query_store_runtime_stats', N'SELECT @c = COUNT_BIG(*) FROM sys.query_store_runtime_stats'),
 ('database', 'query_store_wait_stats',    N'SELECT @c = COUNT_BIG(*) FROM sys.query_store_wait_stats'),
 ('database', 'dm_db_partition_stats',     N'SELECT @c = COUNT_BIG(*) FROM sys.dm_db_partition_stats'),
 ('database', 'stats_meta (STATS_DATE)',   N'SELECT @c = COUNT_BIG(STATS_DATE(s.object_id, s.stats_id)) FROM sys.stats s JOIN sys.objects o ON o.object_id = s.object_id AND o.is_ms_shipped = 0'),
 ('database', 'sysindexes.rowmodctr',      N'SELECT @c = COUNT_BIG(rowmodctr) FROM sys.sysindexes WHERE id > 100'),
 ('database', 'objects (OBJECT_DEFINITION)', N'SELECT @c = COUNT_BIG(HASHBYTES(''SHA2_256'', OBJECT_DEFINITION(o.object_id))) FROM sys.objects o WHERE o.is_ms_shipped = 0 AND o.type = ''P'''),
 ('database', 'dm_db_index_physical_stats', N'SELECT @c = COUNT_BIG(*) FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, ''LIMITED'')'),
 ('server',   'dm_db_index_usage_stats',   N'SELECT @c = COUNT_BIG(*) FROM sys.dm_db_index_usage_stats WHERE database_id = DB_ID()'),
 ('server',   'dm_db_missing_index_details', N'SELECT @c = COUNT_BIG(*) FROM sys.dm_db_missing_index_details'),
 ('server',   'dm_os_wait_stats',          N'SELECT @c = COUNT_BIG(*) FROM sys.dm_os_wait_stats'),
 ('server',   'dm_exec_sessions',          N'SELECT @c = COUNT_BIG(*) FROM sys.dm_exec_sessions'),
 ('server',   'dm_exec_connections',       N'SELECT @c = COUNT_BIG(*) FROM sys.dm_exec_connections');
-- sys.query_store_wait_stats exists from SQL Server 2017; the collector skips it on 2016.
IF CAST(SERVERPROPERTY('ProductMajorVersion') AS int) < 14
    DELETE @checks WHERE name = 'query_store_wait_stats';

DECLARE @round int = 1, @id int, @q nvarchar(max), @c1 bigint, @c2 bigint, @e nvarchar(400);
WHILE @round <= 2
BEGIN
    SET @id = 0;
    WHILE 1 = 1
    BEGIN
        SELECT TOP (1) @id = id, @q = q FROM @checks WHERE id > @id ORDER BY id;
        IF @@ROWCOUNT = 0 BREAK;
        SELECT @c1 = NULL, @c2 = NULL, @e = NULL;
        EXEC sys.sp_executesql @q, N'@c bigint OUTPUT', @c = @c1 OUTPUT;
        EXECUTE AS LOGIN = 'shi_collector';
        BEGIN TRY EXEC sys.sp_executesql @q, N'@c bigint OUTPUT', @c = @c2 OUTPUT; END TRY
        BEGIN CATCH SET @e = LEFT(ERROR_MESSAGE(), 400); END CATCH
        REVERT;
        UPDATE @checks SET as_sa = @c1, as_collector = @c2, err = @e, round_ = @round WHERE id = @id;
    END
    IF @round = 2 OR NOT EXISTS (SELECT 1 FROM @checks WHERE err IS NOT NULL OR as_collector < as_sa) BREAK;
    -- Widen only the scope that fell short.
    IF EXISTS (SELECT 1 FROM @checks WHERE scope = 'database' AND (err IS NOT NULL OR as_collector < as_sa))
    BEGIN
        GRANT VIEW DATABASE STATE TO shi_collector;
        UPDATE @checks SET widened = 'VIEW DATABASE STATE' WHERE scope = 'database' AND (err IS NOT NULL OR as_collector < as_sa);
    END
    IF EXISTS (SELECT 1 FROM @checks WHERE scope = 'server' AND (err IS NOT NULL OR as_collector < as_sa))
    BEGIN
        EXEC master.sys.sp_executesql N'GRANT VIEW SERVER STATE TO shi_collector;';
        UPDATE @checks SET widened = 'VIEW SERVER STATE' WHERE scope = 'server' AND (err IS NOT NULL OR as_collector < as_sa);
    END
    SET @round += 1;
END
SELECT scope, name, as_sa, as_collector,
       CASE WHEN err IS NOT NULL THEN 'ERROR' WHEN as_collector < as_sa THEN 'FILTERED'
            WHEN widened IS NOT NULL THEN 'OK after widening' ELSE 'OK' END AS result,
       widened, err
FROM @checks ORDER BY id;
GO

-- Show what we ended up with.
SELECT 'server' AS scope, permission_name, state_desc
FROM sys.server_permissions WHERE grantee_principal_id = SUSER_ID('shi_collector')
UNION ALL
SELECT 'db:' + DB_NAME(), permission_name + ISNULL(' ON ' + SCHEMA_NAME(major_id), ''), state_desc
FROM sys.database_permissions
WHERE grantee_principal_id = USER_ID('shi_collector')
  AND (class = 0 OR class = 3)
ORDER BY scope, state_desc, permission_name;
