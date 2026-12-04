"""Every query the collector is allowed to run. Nothing outside this list is ever executed.

Rules for adding a query here:
  * Read-only DMVs, catalog views and Query Store views only. Never a user table.
  * Alias every column (the column names become SQLite column names).
  * datetimeoffset columns go through utc() so every driver returns a plain UTC datetime.
  * scope="server" runs once per snapshot; scope="database" runs once per monitored database.
  * key=(...) makes the table an upsert keyed on those columns (Query Store rows, which
    keep changing until their interval closes). No key = one copy per snapshot (DMVs whose
    values are cumulative, so M5 diffs consecutive snapshots).
  * incremental=True queries receive %(since)s (UTC) and only return rows changed since then.
"""
from dataclasses import dataclass, field


def utc(col: str) -> str:
    return f"CAST(SWITCHOFFSET({col}, '+00:00') AS datetime2(3))"


def cols_of(object_col: str, id_col: str, kind: str) -> str:
    """Comma-separated column names of an index or statistics object (names only, no data).

    FOR XML PATH rather than STRING_AGG, which needs SQL Server 2017; TYPE + value() keeps
    names containing & or < intact. Same output on every version."""
    if kind == "index":
        return (f"STUFF((SELECT ',' + c.name FROM sys.index_columns ic JOIN sys.columns c "
                f"ON c.object_id = ic.object_id AND c.column_id = ic.column_id "
                f"WHERE ic.object_id = {object_col} AND ic.index_id = {id_col} "
                f"AND ic.is_included_column = 0 AND ic.key_ordinal > 0 ORDER BY ic.key_ordinal "
                f"FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 1, '')")
    return (f"STUFF((SELECT ',' + c.name FROM sys.stats_columns sc JOIN sys.columns c "
            f"ON c.object_id = sc.object_id AND c.column_id = sc.column_id "
            f"WHERE sc.object_id = {object_col} AND sc.stats_id = {id_col} ORDER BY sc.stats_column_id "
            f"FOR XML PATH(''), TYPE).value('.', 'nvarchar(max)'), 1, 1, '')")


USER_TABLE = "JOIN sys.objects o ON o.object_id = {col} AND o.type = 'U' AND o.is_ms_shipped = 0"


@dataclass
class Query:
    name: str
    scope: str                    # "server" | "database"
    sql: str
    key: tuple = ()
    incremental: bool = False
    transform: str = ""           # name of a function in privacy.py applied to each row
    optional: bool = False        # failure is expected/acceptable (permission probes)
    note: str = ""
    min_major: int = 13           # SQL Server 2016 = 13 (Query Store)
    every_minutes: int = 0        # >0: expensive query, run at most this often (SHI_SLOW_EVERY_MIN overrides)
    meta: bool = False            # slow-changing metadata: may run every SHI_META_EVERY_MIN (<= 5) minutes
    sql13: str = ""               # variant for SQL Server 2016 (major 13), when `sql` uses a 2017+ column

    def sql_for(self, major: int) -> str:
        return self.sql13 if major == 13 and self.sql13 else self.sql


QUERIES: list[Query] = [
    # ---------------------------------------------------------------- server
    Query("server_info", "server", f"""
SELECT CAST(SERVERPROPERTY('ProductVersion') AS nvarchar(128)) AS product_version,
       CAST(SERVERPROPERTY('ProductMajorVersion') AS int)       AS major_version,
       CAST(SERVERPROPERTY('Edition') AS nvarchar(128))         AS edition,
       CAST(SERVERPROPERTY('EngineEdition') AS int)             AS engine_edition,
       si.sqlserver_start_time AS sqlserver_start_time,
       si.cpu_count AS cpu_count, si.physical_memory_kb AS physical_memory_kb,
       si.committed_target_kb AS committed_target_kb
FROM sys.dm_os_sys_info si"""),

    Query("wait_stats", "server", """
SELECT wait_type AS wait_type, waiting_tasks_count AS waiting_tasks_count,
       wait_time_ms AS wait_time_ms, max_wait_time_ms AS max_wait_time_ms,
       signal_wait_time_ms AS signal_wait_time_ms
FROM sys.dm_os_wait_stats WHERE waiting_tasks_count > 0""",
          note="cumulative since restart; M5 diffs consecutive snapshots"),

    Query("server_config", "server", """
SELECT configuration_id AS configuration_id, name AS name,
       CAST(value AS nvarchar(100)) AS value, CAST(value_in_use AS nvarchar(100)) AS value_in_use,
       is_dynamic AS is_dynamic, is_advanced AS is_advanced
FROM sys.configurations"""),

    # Blocked requests plus their blockers (a blocker may be an idle session with an open
    # transaction, so it is read from sys.dm_exec_sessions, not only from requests).
    # No login or host names are collected. Statement text is literal-redacted.
    Query("blocking", "server", """
WITH chain AS (
    SELECT session_id, blocking_session_id FROM sys.dm_exec_requests WHERE blocking_session_id > 0)
SELECT s.session_id AS session_id, r.blocking_session_id AS blocking_session_id,
       CASE WHEN s.session_id IN (SELECT blocking_session_id FROM chain) THEN 1 ELSE 0 END AS is_blocker,
       s.status AS session_status, r.status AS request_status, r.command AS command,
       r.wait_type AS wait_type, r.wait_time AS wait_time_ms, r.wait_resource AS wait_resource,
       s.open_transaction_count AS open_transaction_count, s.program_name AS program_name,
       DB_NAME(COALESCE(r.database_id, s.database_id)) AS database_name,
       CONVERT(varchar(18), r.query_hash, 1) AS query_hash,
       OBJECT_SCHEMA_NAME(t.objectid, t.dbid) + '.' + OBJECT_NAME(t.objectid, t.dbid) AS object_name,
       LEFT(CASE WHEN r.statement_start_offset IS NULL THEN t.text
                 ELSE SUBSTRING(t.text, r.statement_start_offset / 2 + 1,
                      (CASE r.statement_end_offset WHEN -1 THEN DATALENGTH(t.text)
                            ELSE r.statement_end_offset END - r.statement_start_offset) / 2 + 1)
            END, 4000) AS statement_text
FROM sys.dm_exec_sessions s
LEFT JOIN sys.dm_exec_requests r ON r.session_id = s.session_id
OUTER APPLY sys.dm_exec_sql_text(COALESCE(r.sql_handle,
        (SELECT c.most_recent_sql_handle FROM sys.dm_exec_connections c
         WHERE c.session_id = s.session_id))) t
WHERE s.is_user_process = 1 AND s.session_id <> @@SPID
  AND (s.session_id IN (SELECT session_id FROM chain)
       OR s.session_id IN (SELECT blocking_session_id FROM chain))""",
          transform="redact_statement"),

    # ---------------------------------------------------------------- database
    Query("db_info", "database", """
SELECT d.compatibility_level AS compatibility_level, d.recovery_model_desc AS recovery_model,
       d.is_read_committed_snapshot_on AS rcsi_on, d.snapshot_isolation_state_desc AS snapshot_isolation,
       d.is_auto_create_stats_on AS auto_create_stats, d.is_auto_update_stats_on AS auto_update_stats,
       d.is_auto_update_stats_async_on AS auto_update_stats_async,
       d.is_parameterization_forced AS forced_parameterization,
       d.is_query_store_on AS query_store_on, qs.actual_state_desc AS qs_state,
       qs.readonly_reason AS qs_readonly_reason, qs.interval_length_minutes AS qs_interval_minutes,
       qs.query_capture_mode_desc AS qs_capture_mode,
       qs.current_storage_size_mb AS qs_storage_mb, qs.max_storage_size_mb AS qs_max_storage_mb
FROM sys.databases d CROSS JOIN sys.database_query_store_options qs
WHERE d.database_id = DB_ID()"""),

    Query("db_scoped_config", "database", """
SELECT configuration_id AS configuration_id, name AS name,
       CAST(value AS nvarchar(200)) AS value,
       CAST(value_for_secondary AS nvarchar(200)) AS value_for_secondary
FROM sys.database_scoped_configurations"""),

    Query("indexes", "database", f"""
SELECT OBJECT_SCHEMA_NAME(i.object_id) AS schema_name, OBJECT_NAME(i.object_id) AS table_name,
       i.index_id AS index_id, i.name AS index_name, i.type_desc AS type_desc,
       i.is_unique AS is_unique, i.is_primary_key AS is_primary_key, i.is_disabled AS is_disabled,
       i.has_filter AS has_filter, {cols_of('i.object_id', 'i.index_id', 'index')} AS key_columns,
       us.user_seeks AS user_seeks, us.user_scans AS user_scans, us.user_lookups AS user_lookups,
       us.user_updates AS user_updates, us.last_user_seek AS last_user_seek,
       us.last_user_scan AS last_user_scan, us.last_user_update AS last_user_update
FROM sys.indexes i {USER_TABLE.format(col='i.object_id')}
LEFT JOIN sys.dm_db_index_usage_stats us
       ON us.database_id = DB_ID() AND us.object_id = i.object_id AND us.index_id = i.index_id""",
          note="index list + cumulative usage; an index vanishing between snapshots is a DDL signal"),

    Query("partition_stats", "database", f"""
SELECT OBJECT_SCHEMA_NAME(ps.object_id) AS schema_name, OBJECT_NAME(ps.object_id) AS table_name,
       ps.index_id AS index_id, SUM(ps.row_count) AS row_count,
       SUM(ps.used_page_count) AS used_pages, SUM(ps.reserved_page_count) AS reserved_pages
FROM sys.dm_db_partition_stats ps {USER_TABLE.format(col='ps.object_id')}
GROUP BY ps.object_id, ps.index_id"""),

    Query("missing_indexes", "database", """
SELECT OBJECT_SCHEMA_NAME(d.object_id) AS schema_name, OBJECT_NAME(d.object_id) AS table_name,
       d.equality_columns AS equality_columns, d.inequality_columns AS inequality_columns,
       d.included_columns AS included_columns, gs.unique_compiles AS unique_compiles,
       gs.user_seeks AS user_seeks, gs.user_scans AS user_scans, gs.last_user_seek AS last_user_seek,
       gs.avg_total_user_cost AS avg_total_user_cost, gs.avg_user_impact AS avg_user_impact
FROM sys.dm_db_missing_index_details d
JOIN sys.dm_db_missing_index_groups g ON g.index_handle = d.index_handle
JOIN sys.dm_db_missing_index_group_stats gs ON gs.group_handle = g.index_group_handle
WHERE d.database_id = DB_ID()"""),

    # Statistics freshness WITHOUT reading the table (design issue from M3):
    # STATS_DATE + sys.sysindexes.rowmodctr + partition row counts need only metadata
    # visibility (VIEW DEFINITION), not SELECT.
    Query("stats_meta", "database", f"""
SELECT OBJECT_SCHEMA_NAME(s.object_id) AS schema_name, OBJECT_NAME(s.object_id) AS table_name,
       s.stats_id AS stats_id, s.name AS stats_name, s.auto_created AS auto_created,
       s.user_created AS user_created, s.no_recompute AS no_recompute, s.has_filter AS has_filter,
       STATS_DATE(s.object_id, s.stats_id) AS last_updated,
       si.rowmodctr AS modification_counter, si.rowcnt AS rows_sysindexes,
       (SELECT SUM(ps.row_count) FROM sys.dm_db_partition_stats ps
        WHERE ps.object_id = s.object_id AND ps.index_id IN (0, 1)) AS table_rows,
       {cols_of('s.object_id', 's.stats_id', 'stats')} AS stats_columns
FROM sys.stats s {USER_TABLE.format(col='s.object_id')}
LEFT JOIN sys.sysindexes si ON si.id = s.object_id AND si.indid = s.stats_id"""),

    # The "proper" source. Needs SELECT on the table, which the collector is denied, so we
    # expect 0 rows. Kept as a probe so the report shows the outcome on every server version.
    Query("stats_props_probe", "database", f"""
SELECT OBJECT_SCHEMA_NAME(s.object_id) AS schema_name, OBJECT_NAME(s.object_id) AS table_name,
       s.stats_id AS stats_id, sp.last_updated AS last_updated, sp.rows AS rows_,
       sp.rows_sampled AS rows_sampled, sp.modification_counter AS modification_counter
FROM sys.stats s {USER_TABLE.format(col='s.object_id')}
CROSS APPLY sys.dm_db_stats_properties(s.object_id, s.stats_id) sp""",
          optional=True, note="expected empty or denied for a read-only login"),

    # Objects and a hash of their code, to see deploys and DDL (rule 11). The definition text
    # itself is never stored: only its SHA-256, so "did this procedure change?" is answerable.
    # sys.objects dates are server-local; shifted to UTC here.
    Query("objects", "database", """
SELECT o.object_id AS object_id, SCHEMA_NAME(o.schema_id) AS schema_name, o.name AS object_name,
       RTRIM(o.type) AS type,
       DATEADD(MINUTE, DATEDIFF(MINUTE, GETDATE(), GETUTCDATE()), o.create_date) AS create_date_utc,
       DATEADD(MINUTE, DATEDIFF(MINUTE, GETDATE(), GETUTCDATE()), o.modify_date) AS modify_date_utc,
       CONVERT(varchar(66), HASHBYTES('SHA2_256', OBJECT_DEFINITION(o.object_id)), 1) AS definition_hash
FROM sys.objects o
WHERE o.is_ms_shipped = 0 AND o.type IN ('U', 'V', 'P', 'FN', 'IF', 'TF', 'TR')""",
          note="names, dates and a code hash only; definitions are never stored"),

    # Fragmentation (rule 8). LIMITED mode reads only the upper index levels, never data rows,
    # and needs VIEW DATABASE (PERFORMANCE) STATE for object_id = NULL. Still the most
    # expensive query here, so it runs every 15 minutes, not every snapshot.
    Query("index_frag", "database", f"""
SELECT OBJECT_SCHEMA_NAME(ps.object_id) AS schema_name, OBJECT_NAME(ps.object_id) AS table_name,
       ps.index_id AS index_id, i.name AS index_name, ps.index_type_desc AS index_type,
       ps.avg_fragmentation_in_percent AS avg_fragmentation_pct, ps.fragment_count AS fragment_count,
       ps.page_count AS page_count
FROM sys.dm_db_index_physical_stats(DB_ID(), NULL, NULL, NULL, 'LIMITED') ps
JOIN sys.indexes i ON i.object_id = ps.object_id AND i.index_id = ps.index_id
{USER_TABLE.format(col='ps.object_id')}
WHERE ps.page_count >= 100 AND ps.alloc_unit_type_desc = 'IN_ROW_DATA' AND ps.index_level = 0""",
          every_minutes=15, note="LIMITED mode; every 15 min by default"),

    # ---------------------------------------------------------------- Query Store
    Query("qs_intervals", "database", f"""
SELECT runtime_stats_interval_id AS runtime_stats_interval_id,
       {utc('start_time')} AS start_time, {utc('end_time')} AS end_time
FROM sys.query_store_runtime_stats_interval
WHERE end_time >= %(since)s""", key=("runtime_stats_interval_id",), incremental=True),

    Query("qs_queries", "database", f"""
SELECT q.query_id AS query_id, q.query_text_id AS query_text_id, q.object_id AS object_id,
       OBJECT_SCHEMA_NAME(q.object_id) AS schema_name, OBJECT_NAME(q.object_id) AS object_name,
       CONVERT(varchar(18), q.query_hash, 1) AS query_hash,
       q.query_parameterization_type_desc AS parameterization, q.count_compiles AS count_compiles,
       {utc('q.last_execution_time')} AS last_execution_time, q.is_internal_query AS is_internal,
       t.query_sql_text AS query_text
FROM sys.query_store_query q
JOIN sys.query_store_query_text t ON t.query_text_id = q.query_text_id
WHERE q.last_execution_time >= %(since)s OR q.last_compile_start_time >= %(since)s""",
          key=("query_id",), incremental=True, transform="redact_query_text"),

    Query("qs_plans", "database", f"""
SELECT p.plan_id AS plan_id, p.query_id AS query_id,
       CONVERT(varchar(18), p.query_plan_hash, 1) AS query_plan_hash,
       p.engine_version AS engine_version, p.compatibility_level AS compatibility_level,
       p.is_forced_plan AS is_forced_plan, p.is_parallel_plan AS is_parallel_plan,
       p.force_failure_count AS force_failure_count, p.count_compiles AS count_compiles,
       {utc('p.initial_compile_start_time')} AS initial_compile_time,
       {utc('p.last_compile_start_time')} AS last_compile_time,
       {utc('p.last_execution_time')} AS last_execution_time,
       p.avg_compile_duration AS avg_compile_duration_us,
       p.query_plan AS query_plan
FROM sys.query_store_plan p
WHERE p.last_execution_time >= %(since)s OR p.last_compile_start_time >= %(since)s""",
          key=("plan_id",), incremental=True, transform="summarise_plan",
          note="plan XML is parsed in memory and discarded; only its shape is stored"),

    Query("qs_runtime_stats", "database", f"""
SELECT rs.runtime_stats_id AS runtime_stats_id, rs.plan_id AS plan_id,
       rs.runtime_stats_interval_id AS runtime_stats_interval_id,
       rs.execution_type_desc AS execution_type, rs.count_executions AS count_executions,
       {utc('rs.first_execution_time')} AS first_execution_time,
       {utc('rs.last_execution_time')} AS last_execution_time,
       rs.avg_duration AS avg_duration_us, rs.max_duration AS max_duration_us,
       rs.stdev_duration AS stdev_duration_us, rs.avg_cpu_time AS avg_cpu_us,
       rs.avg_logical_io_reads AS avg_logical_reads, rs.max_logical_io_reads AS max_logical_reads,
       rs.stdev_logical_io_reads AS stdev_logical_reads, rs.avg_physical_io_reads AS avg_physical_reads,
       rs.avg_rowcount AS avg_rowcount, rs.max_rowcount AS max_rowcount,
       rs.avg_query_max_used_memory AS avg_memory_grant_pages, rs.avg_tempdb_space_used AS avg_tempdb_pages,
       rs.avg_dop AS avg_dop
FROM sys.query_store_runtime_stats rs
JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = rs.runtime_stats_interval_id
WHERE i.end_time >= %(since)s""", key=("runtime_stats_id",), incremental=True,
          note="one row per plan per interval: M5 compares intervals, never blended averages"),

    Query("qs_wait_stats", "database", f"""
SELECT ws.wait_stats_id AS wait_stats_id, ws.plan_id AS plan_id,
       ws.runtime_stats_interval_id AS runtime_stats_interval_id,
       ws.wait_category_desc AS wait_category, ws.execution_type_desc AS execution_type,
       ws.total_query_wait_time_ms AS total_wait_ms, ws.avg_query_wait_time_ms AS avg_wait_ms,
       ws.max_query_wait_time_ms AS max_wait_ms
FROM sys.query_store_wait_stats ws
JOIN sys.query_store_runtime_stats_interval i ON i.runtime_stats_interval_id = ws.runtime_stats_interval_id
WHERE i.end_time >= %(since)s""", key=("wait_stats_id",), incremental=True, min_major=14),
]

# Session options, sent first on every connection: never wait long on a lock, always lose a
# deadlock, never truncate text before it is redacted.
SESSION_SETUP = "SET LOCK_TIMEOUT 5000; SET DEADLOCK_PRIORITY LOW; SET TEXTSIZE 2147483647;"

VERSION_QUERY = "SELECT CAST(SERVERPROPERTY('ProductMajorVersion') AS int) AS v"

# Run once per session before anything else. The collector refuses to continue if any of
# these is 1 (it must never run with more privilege than it needs).
PRIVILEGE_GUARD = """
SELECT SUSER_SNAME() AS login_name,
       IS_SRVROLEMEMBER('sysadmin') AS is_sysadmin,
       HAS_PERMS_BY_NAME(NULL, NULL, 'CONTROL SERVER') AS has_control_server,
       IS_ROLEMEMBER('db_owner') AS is_db_owner,
       IS_ROLEMEMBER('db_datareader') AS is_db_datareader,
       IS_ROLEMEMBER('db_datawriter') AS is_db_datawriter,
       HAS_PERMS_BY_NAME(DB_NAME(), 'DATABASE', 'SELECT') AS has_db_select"""

# Probe only: object-level permission check on every user table / proc, without touching data.
DATA_ACCESS_CHECK = """
SELECT SCHEMA_NAME(o.schema_id) + '.' + o.name AS object_name, o.type_desc AS type_desc,
       HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(o.schema_id)) + '.' + QUOTENAME(o.name), 'OBJECT', 'SELECT')  AS can_select,
       HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(o.schema_id)) + '.' + QUOTENAME(o.name), 'OBJECT', 'INSERT')  AS can_insert,
       HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(o.schema_id)) + '.' + QUOTENAME(o.name), 'OBJECT', 'UPDATE')  AS can_update,
       HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(o.schema_id)) + '.' + QUOTENAME(o.name), 'OBJECT', 'DELETE')  AS can_delete,
       HAS_PERMS_BY_NAME(QUOTENAME(SCHEMA_NAME(o.schema_id)) + '.' + QUOTENAME(o.name), 'OBJECT', 'EXECUTE') AS can_execute
FROM sys.objects o WHERE o.is_ms_shipped = 0 AND o.type IN ('U', 'V', 'P')"""

MY_PERMISSIONS = """
SELECT 'server' AS scope, permission_name AS permission_name FROM fn_my_permissions(NULL, 'SERVER')
UNION ALL
SELECT 'database', permission_name FROM fn_my_permissions(NULL, 'DATABASE')"""

# Probe only: a column a zero-row INSERT/UPDATE could name (not identity, computed,
# rowversion or GENERATED ALWAYS), used to verify a flagged write permission.
INSERTABLE_COLUMN = """
SELECT TOP (1) c.name AS name FROM sys.columns c
WHERE c.object_id = OBJECT_ID(%s) AND c.is_identity = 0 AND c.is_computed = 0
  AND c.generated_always_type = 0 AND TYPE_NAME(c.system_type_id) <> 'timestamp'
ORDER BY c.column_id"""


# Metadata that changes slowly but is large on real estates (one row per index / statistic /
# object per snapshot). SHI_META_EVERY_MIN lets a pilot collect it less often to keep the
# repository small. Capped at META_EVERY_MAX: the analyzer links a regression to a stale-stats,
# dropped-index or deploy cause only if it sees that cause within minutes (tested by thinning
# the lab runs: every offset at 5 min keeps Gate 2 at 14/14, 0 FP; 10 min misses or misattributes).
META_QUERIES = {"indexes", "partition_stats", "stats_meta", "objects"}
META_EVERY_MAX = 5
for _q in QUERIES:
    _q.meta = _q.name in META_QUERIES


# SQL Server 2016: sys.query_store_runtime_stats has no avg_tempdb_space_used (added in 2017).
# The column is returned as NULL, so the tempdb-spill rule (7) cannot fire on 2016.
for _q in QUERIES:
    if _q.name == "qs_runtime_stats":
        _q.sql13 = _q.sql.replace("rs.avg_tempdb_space_used", "CAST(NULL AS float)")
        assert _q.sql13 != _q.sql
