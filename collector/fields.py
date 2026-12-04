"""What every stored field is, and so what it may contain.

Every column of every table in repository.sqlite must be listed here. collector.scan fails
on a column that is not, so a new query cannot add a field without someone deciding what
kind of data it holds. This is also the source for the field manifest (M9).

Kinds (what the scanner checks):
  sql      redacted SQL text: no literal other than '?', no comment, no digit-led token
  ident    SQL Server object names (database, schema, table, index, stats, column lists)
  enum     a short value from a fixed vocabulary (wait types, states, *_desc columns)
  hex      a hash or binary id in hex (0x...), never a value from a row
  time     a UTC timestamp
  number   a count, duration, size, id or flag
  version  a product or engine version
  json     JSON whose strings are identifiers or enums (missing-index columns, conversions)
  ops      a plan operator chain: operator(schema.table.index) > ...
  setting  a server or database configuration value
  lock     a lock resource with key hashes and app-lock names removed
  app      a client program family, or app:<hash> for anything unknown
  error    a sanitized error: "error N: wording" with quoted parts and numbers as '?'
  config   supplied by whoever runs the collector (label, its own login, database list)
"""

N, T, I, E = "number", "time", "ident", "enum"

# Read from SQL Server, used in memory, never written to disk.
NEVER_STORED: dict[str, dict[str, str]] = {
    "qs_plans": {"query_plan": "showplan XML: parsed into the summary columns below, then discarded"},
}

FIELDS: dict[str, dict[str, str]] = {
    # ---------------------------------------------------------------- collector bookkeeping
    "meta": {"key": E, "value": "config"},
    "sqlite_sequence": {"name": I, "seq": N},
    "snapshots": {"snapshot_id": N, "started_at_utc": T, "finished_at_utc": T, "label": "config",
                  "collector_version": "version", "login_name": "config", "product_version": "version",
                  "databases": "config", "queries_ok": N, "queries_failed": N},
    "query_runs": {"snapshot_id": N, "query_name": E, "database_name": I, "status": E,
                   "row_count": N, "elapsed_ms": N, "error": "error"},
    "lab_fault_log": {"fault": E, "action": E, "at_utc": T},
    # ---------------------------------------------------------------- server
    "server_info": {"snapshot_id": N, "product_version": "version", "major_version": N, "edition": E,
                    "engine_edition": N, "sqlserver_start_time": T, "cpu_count": N,
                    "physical_memory_kb": N, "committed_target_kb": N},
    "wait_stats": {"snapshot_id": N, "wait_type": E, "waiting_tasks_count": N, "wait_time_ms": N,
                   "max_wait_time_ms": N, "signal_wait_time_ms": N},
    "server_config": {"snapshot_id": N, "configuration_id": N, "name": E, "value": "setting",
                      "value_in_use": "setting", "is_dynamic": N, "is_advanced": N},
    "blocking": {"snapshot_id": N, "session_id": N, "blocking_session_id": N, "is_blocker": N,
                 "session_status": E, "request_status": E, "command": E, "wait_type": E,
                 "wait_time_ms": N, "wait_resource": "lock", "open_transaction_count": N,
                 "program_name": "app", "database_name": I, "query_hash": "hex", "object_name": I,
                 "statement_text": "sql"},
    # ---------------------------------------------------------------- database
    "db_info": {"snapshot_id": N, "database_name": I, "compatibility_level": N, "recovery_model": E,
                "rcsi_on": N, "snapshot_isolation": E, "auto_create_stats": N, "auto_update_stats": N,
                "auto_update_stats_async": N, "forced_parameterization": N, "query_store_on": N,
                "qs_state": E, "qs_readonly_reason": N, "qs_interval_minutes": N, "qs_capture_mode": E,
                "qs_storage_mb": N, "qs_max_storage_mb": N},
    "db_scoped_config": {"snapshot_id": N, "database_name": I, "configuration_id": N, "name": E,
                         "value": "setting", "value_for_secondary": "setting"},
    "indexes": {"snapshot_id": N, "database_name": I, "schema_name": I, "table_name": I, "index_id": N,
                "index_name": I, "type_desc": E, "is_unique": N, "is_primary_key": N, "is_disabled": N,
                "has_filter": N, "key_columns": I, "user_seeks": N, "user_scans": N, "user_lookups": N,
                "user_updates": N, "last_user_seek": T, "last_user_scan": T, "last_user_update": T},
    "partition_stats": {"snapshot_id": N, "database_name": I, "schema_name": I, "table_name": I,
                        "index_id": N, "row_count": N, "used_pages": N, "reserved_pages": N},
    "missing_indexes": {"snapshot_id": N, "database_name": I, "schema_name": I, "table_name": I,
                        "equality_columns": I, "inequality_columns": I, "included_columns": I,
                        "unique_compiles": N, "user_seeks": N, "user_scans": N, "last_user_seek": T,
                        "avg_total_user_cost": N, "avg_user_impact": N},
    "stats_meta": {"snapshot_id": N, "database_name": I, "schema_name": I, "table_name": I,
                   "stats_id": N, "stats_name": I, "auto_created": N, "user_created": N,
                   "no_recompute": N, "has_filter": N, "last_updated": T, "modification_counter": N,
                   "rows_sysindexes": N, "table_rows": N, "stats_columns": I},
    "stats_props_probe": {"snapshot_id": N, "database_name": I, "schema_name": I, "table_name": I,
                          "stats_id": N, "last_updated": T, "rows_": N, "rows_sampled": N,
                          "modification_counter": N},
    "objects": {"snapshot_id": N, "database_name": I, "object_id": N, "schema_name": I,
                "object_name": I, "type": E, "create_date_utc": T, "modify_date_utc": T,
                "definition_hash": "hex"},
    "index_frag": {"snapshot_id": N, "database_name": I, "schema_name": I, "table_name": I,
                   "index_id": N, "index_name": I, "index_type": E, "avg_fragmentation_pct": N,
                   "fragment_count": N, "page_count": N},
    # ---------------------------------------------------------------- Query Store
    "qs_intervals": {"snapshot_id": N, "database_name": I, "runtime_stats_interval_id": N,
                     "start_time": T, "end_time": T},
    "qs_queries": {"snapshot_id": N, "database_name": I, "query_id": N, "query_text_id": N,
                   "object_id": N, "schema_name": I, "object_name": I, "query_hash": "hex",
                   "parameterization": E, "count_compiles": N, "last_execution_time": T,
                   "is_internal": N, "query_text": "sql"},
    "qs_plans": {"snapshot_id": N, "database_name": I, "plan_id": N, "query_id": N,
                 "query_plan_hash": "hex", "engine_version": "version", "compatibility_level": N,
                 "is_forced_plan": N, "is_parallel_plan": N, "force_failure_count": N,
                 "count_compiles": N, "initial_compile_time": T, "last_compile_time": T,
                 "last_execution_time": T, "avg_compile_duration_us": N, "plan_parse_ok": N,
                 "est_rows": N, "est_cost": N, "ce_version": "version", "optimization_level": E,
                 "early_abort": E, "operators": "ops", "plan_shape_hash": "hex", "scans": N,
                 "seeks": N, "key_lookups": N, "missing_index_count": N, "missing_indexes": "json",
                 "warnings": E, "implicit_converts": "json", "parameter_names": I},
    "qs_runtime_stats": {"snapshot_id": N, "database_name": I, "runtime_stats_id": N, "plan_id": N,
                         "runtime_stats_interval_id": N, "execution_type": E, "count_executions": N,
                         "first_execution_time": T, "last_execution_time": T, "avg_duration_us": N,
                         "max_duration_us": N, "stdev_duration_us": N, "avg_cpu_us": N,
                         "avg_logical_reads": N, "max_logical_reads": N, "stdev_logical_reads": N,
                         "avg_physical_reads": N, "avg_rowcount": N, "max_rowcount": N,
                         "avg_memory_grant_pages": N, "avg_tempdb_pages": N, "avg_dop": N},
    "qs_wait_stats": {"snapshot_id": N, "database_name": I, "wait_stats_id": N, "plan_id": N,
                      "runtime_stats_interval_id": N, "wait_category": E, "execution_type": E,
                      "total_wait_ms": N, "avg_wait_ms": N, "max_wait_ms": N},
}
