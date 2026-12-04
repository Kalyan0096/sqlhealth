# Field manifest

Generated from `collector/fields.py` and `collector/manifest.py` (collector 0.8.0). Do not edit by hand: `python -m collector.trustpack manifest > docs/field_manifest.md`.

This is everything the collector writes to its local SQLite repository. Every column of every table is listed with the kind of value it holds; `python -m collector.scan` checks each stored value against its kind and fails on any column that is not listed here.

## Never stored

- Rows of any user table. The collector login has no SELECT on user data and the probe proves every table is denied.
- Literal values in SQL text: strings, numbers, money, binary, dates, double-quoted text and comments.
- Parameter values. Plans are parsed in memory and only their shape is kept; the plan XML is discarded.
- Object definitions (procedure, view, function, trigger code). Only a SHA-256 of each is kept, to detect deploys.
- Login names and host names of other sessions. Program names are reduced to a client family or a hash.
- Filter definitions of filtered indexes and statistics (they contain literals): only a has_filter flag.
- Key hashes from lock resources (derived from key values) and application lock names.

- `qs_plans.query_plan` is read from SQL Server but never written: showplan XML: parsed into the summary columns below, then discarded.

## Kinds of value

| Kind | What it can contain |
|---|---|
| `sql` | SQL text with every literal replaced by ? and comments removed (strings, numbers, money, hex, dates, double-quoted text) |
| `ident` | SQL Server object names: database, schema, table, index, statistics, column and parameter names |
| `enum` | a value from a fixed vocabulary: wait types, states, *_desc columns, warning names |
| `hex` | a hash or binary id (query hash, plan hash, SHA-256 of an object definition), never a row value |
| `time` | a UTC timestamp |
| `number` | a count, duration, size, id, percentage or 0/1 flag |
| `version` | a product, engine or collector version |
| `json` | JSON whose strings are object names or enum values (missing-index columns, implicit conversions) |
| `ops` | a plan's operator chain: operator(schema.table.index) > ... |
| `setting` | a server or database configuration value |
| `lock` | a lock resource made of database/object/page ids; key hashes and application lock names removed |
| `app` | the client program family (SSMS, SQLCMD, SqlClient...) or app:<hash> for anything else |
| `error` | error number and wording; quoted parts and numbers replaced by ? |
| `config` | set by whoever runs the collector: snapshot label, the collector's own login, database list |
| `audit` | audit entry: names, counts, hashes and the server endpoint (see collector/audit.py) |

## Tables

### `meta`

Repository format version.

Written by the collector itself (not read from SQL Server).

| Column | Kind |
|---|---|
| `key` | `enum` |
| `value` | `config` |

### `snapshots`

One row per snapshot: when it ran, collector version, its own login, how many queries succeeded.

Written by the collector itself (not read from SQL Server).

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `started_at_utc` | `time` |
| `finished_at_utc` | `time` |
| `label` | `config` |
| `collector_version` | `version` |
| `login_name` | `config` |
| `product_version` | `version` |
| `databases` | `config` |
| `queries_ok` | `number` |
| `queries_failed` | `number` |

### `query_runs`

Outcome of each manifest query in each snapshot (rows, time, sanitized error).

Written by the collector itself (not read from SQL Server).

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `query_name` | `enum` |
| `database_name` | `ident` |
| `status` | `enum` |
| `row_count` | `number` |
| `elapsed_ms` | `number` |
| `error` | `error` |

### `lab_fault_log`

Lab only: ground truth of injected faults, used to score Gate 2. Empty on customer systems.

Written by the collector itself (not read from SQL Server).

| Column | Kind |
|---|---|
| `fault` | `enum` |
| `action` | `enum` |
| `at_utc` | `time` |

### `audit_log`

Hash-chained record of every collector run and snapshot: statements sent (by hash), rows written.

Written by the collector itself (not read from SQL Server).

| Column | Kind |
|---|---|
| `seq` | `number` |
| `at_utc` | `time` |
| `event` | `enum` |
| `detail` | `audit` |
| `prev_hash` | `hex` |
| `hash` | `hex` |

### `server_info`

SQL Server version, edition, start time, CPUs and memory.

Source: `sys.dm_os_sys_info`. Scope: server. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `product_version` | `version` |
| `major_version` | `number` |
| `edition` | `enum` |
| `engine_edition` | `number` |
| `sqlserver_start_time` | `time` |
| `cpu_count` | `number` |
| `physical_memory_kb` | `number` |
| `committed_target_kb` | `number` |

### `wait_stats`

Cumulative server wait statistics; consecutive snapshots are diffed.

Source: `sys.dm_os_wait_stats`. Scope: server. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `wait_type` | `enum` |
| `waiting_tasks_count` | `number` |
| `wait_time_ms` | `number` |
| `max_wait_time_ms` | `number` |
| `signal_wait_time_ms` | `number` |

### `server_config`

sys.configurations values, to detect configuration changes.

Source: `sys.configurations`. Scope: server. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `configuration_id` | `number` |
| `name` | `enum` |
| `value` | `setting` |
| `value_in_use` | `setting` |
| `is_dynamic` | `number` |
| `is_advanced` | `number` |

### `blocking`

Blocked sessions and their blockers: ids, waits, lock resource, redacted current statement.

Source: `sys.dm_exec_connections`, `sys.dm_exec_requests`, `sys.dm_exec_sessions`, `sys.dm_exec_sql_text`. Scope: server. Collected every snapshot; one copy per snapshot. Privacy transform: `redact_statement`.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `session_id` | `number` |
| `blocking_session_id` | `number` |
| `is_blocker` | `number` |
| `session_status` | `enum` |
| `request_status` | `enum` |
| `command` | `enum` |
| `wait_type` | `enum` |
| `wait_time_ms` | `number` |
| `wait_resource` | `lock` |
| `open_transaction_count` | `number` |
| `program_name` | `app` |
| `database_name` | `ident` |
| `query_hash` | `hex` |
| `object_name` | `ident` |
| `statement_text` | `sql` |

### `db_info`

Database options and Query Store state.

Source: `sys.database_query_store_options`, `sys.databases`. Scope: database. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `compatibility_level` | `number` |
| `recovery_model` | `enum` |
| `rcsi_on` | `number` |
| `snapshot_isolation` | `enum` |
| `auto_create_stats` | `number` |
| `auto_update_stats` | `number` |
| `auto_update_stats_async` | `number` |
| `forced_parameterization` | `number` |
| `query_store_on` | `number` |
| `qs_state` | `enum` |
| `qs_readonly_reason` | `number` |
| `qs_interval_minutes` | `number` |
| `qs_capture_mode` | `enum` |
| `qs_storage_mb` | `number` |
| `qs_max_storage_mb` | `number` |

### `db_scoped_config`

Database scoped configuration values.

Source: `sys.database_scoped_configurations`. Scope: database. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `configuration_id` | `number` |
| `name` | `enum` |
| `value` | `setting` |
| `value_for_secondary` | `setting` |

### `indexes`

Index list with key column names and cumulative usage counters.

Source: `sys.columns`, `sys.dm_db_index_usage_stats`, `sys.index_columns`, `sys.indexes`, `sys.objects`. Scope: database. Collected every snapshot, or every SHI_META_EVERY_MIN minutes (at most 5); one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `schema_name` | `ident` |
| `table_name` | `ident` |
| `index_id` | `number` |
| `index_name` | `ident` |
| `type_desc` | `enum` |
| `is_unique` | `number` |
| `is_primary_key` | `number` |
| `is_disabled` | `number` |
| `has_filter` | `number` |
| `key_columns` | `ident` |
| `user_seeks` | `number` |
| `user_scans` | `number` |
| `user_lookups` | `number` |
| `user_updates` | `number` |
| `last_user_seek` | `time` |
| `last_user_scan` | `time` |
| `last_user_update` | `time` |

### `partition_stats`

Row and page counts per index (metadata, not rows).

Source: `sys.dm_db_partition_stats`, `sys.objects`. Scope: database. Collected every snapshot, or every SHI_META_EVERY_MIN minutes (at most 5); one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `schema_name` | `ident` |
| `table_name` | `ident` |
| `index_id` | `number` |
| `row_count` | `number` |
| `used_pages` | `number` |
| `reserved_pages` | `number` |

### `missing_indexes`

SQL Server's missing-index suggestions (column names and estimated impact).

Source: `sys.dm_db_missing_index_details`, `sys.dm_db_missing_index_group_stats`, `sys.dm_db_missing_index_groups`. Scope: database. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `schema_name` | `ident` |
| `table_name` | `ident` |
| `equality_columns` | `ident` |
| `inequality_columns` | `ident` |
| `included_columns` | `ident` |
| `unique_compiles` | `number` |
| `user_seeks` | `number` |
| `user_scans` | `number` |
| `last_user_seek` | `time` |
| `avg_total_user_cost` | `number` |
| `avg_user_impact` | `number` |

### `stats_meta`

Statistics freshness from metadata: last update, modification counter, row counts.

Source: `sys.columns`, `sys.dm_db_partition_stats`, `sys.objects`, `sys.stats`, `sys.stats_columns`, `sys.sysindexes`. Scope: database. Collected every snapshot, or every SHI_META_EVERY_MIN minutes (at most 5); one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `schema_name` | `ident` |
| `table_name` | `ident` |
| `stats_id` | `number` |
| `stats_name` | `ident` |
| `auto_created` | `number` |
| `user_created` | `number` |
| `no_recompute` | `number` |
| `has_filter` | `number` |
| `last_updated` | `time` |
| `modification_counter` | `number` |
| `rows_sysindexes` | `number` |
| `table_rows` | `number` |
| `stats_columns` | `ident` |

### `stats_props_probe`

Expected to stay empty: proves the login cannot use sys.dm_db_stats_properties.

Source: `sys.dm_db_stats_properties`, `sys.objects`, `sys.stats`. Scope: database. Collected every snapshot; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `schema_name` | `ident` |
| `table_name` | `ident` |
| `stats_id` | `number` |
| `last_updated` | `time` |
| `rows_` | `number` |
| `rows_sampled` | `number` |
| `modification_counter` | `number` |

### `objects`

Object names, dates and a SHA-256 of each definition, to detect deploys and DDL.

Source: `sys.objects`. Scope: database. Collected every snapshot, or every SHI_META_EVERY_MIN minutes (at most 5); one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `object_id` | `number` |
| `schema_name` | `ident` |
| `object_name` | `ident` |
| `type` | `enum` |
| `create_date_utc` | `time` |
| `modify_date_utc` | `time` |
| `definition_hash` | `hex` |

### `index_frag`

Leaf-level fragmentation from dm_db_index_physical_stats in LIMITED mode.

Source: `sys.dm_db_index_physical_stats`, `sys.indexes`, `sys.objects`. Scope: database. Collected every 15 min; one copy per snapshot.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `schema_name` | `ident` |
| `table_name` | `ident` |
| `index_id` | `number` |
| `index_name` | `ident` |
| `index_type` | `enum` |
| `avg_fragmentation_pct` | `number` |
| `fragment_count` | `number` |
| `page_count` | `number` |

### `qs_intervals`

Query Store runtime intervals.

Source: `sys.query_store_runtime_stats_interval`. Scope: database. Collected every snapshot; upsert (latest version of each row).

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `runtime_stats_interval_id` | `number` |
| `start_time` | `time` |
| `end_time` | `time` |

### `qs_queries`

Query Store queries with literal-redacted text.

Source: `sys.query_store_query`, `sys.query_store_query_text`. Scope: database. Collected every snapshot; upsert (latest version of each row). Privacy transform: `redact_query_text`.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `query_id` | `number` |
| `query_text_id` | `number` |
| `object_id` | `number` |
| `schema_name` | `ident` |
| `object_name` | `ident` |
| `query_hash` | `hex` |
| `parameterization` | `enum` |
| `count_compiles` | `number` |
| `last_execution_time` | `time` |
| `is_internal` | `number` |
| `query_text` | `sql` |

### `qs_plans`

Query Store plans as a shape summary; the plan XML itself is never stored.

Source: `sys.query_store_plan`. Scope: database. Collected every snapshot; upsert (latest version of each row). Privacy transform: `summarise_plan`.

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `plan_id` | `number` |
| `query_id` | `number` |
| `query_plan_hash` | `hex` |
| `engine_version` | `version` |
| `compatibility_level` | `number` |
| `is_forced_plan` | `number` |
| `is_parallel_plan` | `number` |
| `force_failure_count` | `number` |
| `count_compiles` | `number` |
| `initial_compile_time` | `time` |
| `last_compile_time` | `time` |
| `last_execution_time` | `time` |
| `avg_compile_duration_us` | `number` |
| `plan_parse_ok` | `number` |
| `est_rows` | `number` |
| `est_cost` | `number` |
| `ce_version` | `version` |
| `optimization_level` | `enum` |
| `early_abort` | `enum` |
| `operators` | `ops` |
| `plan_shape_hash` | `hex` |
| `scans` | `number` |
| `seeks` | `number` |
| `key_lookups` | `number` |
| `missing_index_count` | `number` |
| `missing_indexes` | `json` |
| `warnings` | `enum` |
| `implicit_converts` | `json` |
| `parameter_names` | `ident` |

### `qs_runtime_stats`

Per-plan, per-interval runtime statistics.

Source: `sys.query_store_runtime_stats`, `sys.query_store_runtime_stats_interval`. Scope: database. Collected every snapshot; upsert (latest version of each row).

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `runtime_stats_id` | `number` |
| `plan_id` | `number` |
| `runtime_stats_interval_id` | `number` |
| `execution_type` | `enum` |
| `count_executions` | `number` |
| `first_execution_time` | `time` |
| `last_execution_time` | `time` |
| `avg_duration_us` | `number` |
| `max_duration_us` | `number` |
| `stdev_duration_us` | `number` |
| `avg_cpu_us` | `number` |
| `avg_logical_reads` | `number` |
| `max_logical_reads` | `number` |
| `stdev_logical_reads` | `number` |
| `avg_physical_reads` | `number` |
| `avg_rowcount` | `number` |
| `max_rowcount` | `number` |
| `avg_memory_grant_pages` | `number` |
| `avg_tempdb_pages` | `number` |
| `avg_dop` | `number` |

### `qs_wait_stats`

Per-plan, per-interval wait categories.

Source: `sys.query_store_runtime_stats_interval`, `sys.query_store_wait_stats`. Scope: database. Collected every snapshot; upsert (latest version of each row).

| Column | Kind |
|---|---|
| `snapshot_id` | `number` |
| `database_name` | `ident` |
| `wait_stats_id` | `number` |
| `plan_id` | `number` |
| `runtime_stats_interval_id` | `number` |
| `wait_category` | `enum` |
| `execution_type` | `enum` |
| `total_wait_ms` | `number` |
| `avg_wait_ms` | `number` |
| `max_wait_ms` | `number` |
