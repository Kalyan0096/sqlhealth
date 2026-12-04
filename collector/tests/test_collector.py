"""Offline tests (no SQL Server needed):  python -m pytest collector/tests -q"""
import pytest
import sqlite3

from collector import manifest, privacy, snapshot
from collector.repository import Repository

PLAN = """<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT ..." StatementEstRows="12.5" StatementSubTreeCost="3.2" CardinalityEstimationModelVersion="150" StatementOptmLevel="FULL">
<QueryPlan><MissingIndexes><MissingIndexGroup Impact="91.3"><MissingIndex Database="[WWI]" Schema="[Sales]" Table="[Orders]">
<ColumnGroup Usage="EQUALITY"><Column Name="[CustomerID]" ColumnId="2"/></ColumnGroup></MissingIndex></MissingIndexGroup></MissingIndexes>
<RelOp PhysicalOp="Nested Loops" LogicalOp="Inner Join"><NestedLoops>
 <RelOp PhysicalOp="Clustered Index Scan" LogicalOp="Clustered Index Scan"><IndexScan><Object Database="[WWI]" Schema="[Sales]" Table="[Orders]" Index="[PK_Sales_Orders]"/></IndexScan></RelOp>
 <RelOp PhysicalOp="Key Lookup" LogicalOp="Key Lookup"><IndexScan Lookup="1"><Object Schema="[Sales]" Table="[Orders]" Index="[PK_Sales_Orders]"/></IndexScan></RelOp>
</NestedLoops></RelOp>
<Warnings><SpillToTempDb SpillLevel="1"/></Warnings>
<ParameterList><ColumnReference Column="@CustomerID" ParameterCompiledValue="(1)" ParameterRuntimeValue="(4242)"/></ParameterList>
</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"""


def test_redact_strings_numbers_comments():
    sql = "SELECT [Col1], t2.x FROM dbo.T2 WHERE name = N'O''Brien' AND id = 42 AND amt > 1.5e3 -- secret 99\n AND b = 0xFF /* 7 */ AND @p1 = 3"
    out = privacy.redact_sql(sql)
    assert "Brien" not in out and "42" not in out and "1.5e3" not in out and "secret" not in out
    assert "0xFF" not in out and " 7 " not in out
    assert "[Col1]" in out and "t2.x" in out and "dbo.T2" in out and "@p1" in out
    assert out.count("?") >= 5


def test_redact_keeps_identifiers_with_digits():
    assert privacy.redact_sql("SELECT TOP (10) a1, [x 2] FROM t3") == "SELECT TOP (?) a1, [x 2] FROM t3"


def test_plan_summary_drops_values():
    row = privacy.summarise_plan({"plan_id": 1, "query_plan": PLAN})
    assert "query_plan" not in row and row["plan_parse_ok"] == 1
    assert row["est_rows"] == 12.5 and row["scans"] == 1 and row["key_lookups"] == 1
    assert row["operators"].startswith("Nested Loops > Clustered Index Scan(Sales.Orders.PK_Sales_Orders)")
    assert row["missing_index_count"] == 1 and "CustomerID" in row["missing_indexes"]
    assert row["warnings"] == "SpillToTempDb" and row["parameter_names"] == "@CustomerID"
    assert "4242" not in str(row) and "(1)" not in str(row)


def test_bad_plan_is_tolerated():
    assert privacy.summarise_plan({"query_plan": "<not xml"})["plan_parse_ok"] == 0


def test_repository_upsert_and_append(tmp_path):
    repo = Repository(tmp_path / "r.sqlite")
    s1 = repo.start_snapshot("t", "x")
    repo.write("qs_plans", [{"plan_id": 1, "v": 1}], s1, database="db", key=("plan_id",))
    repo.write("qs_plans", [{"plan_id": 1, "v": 2, "new_col": "a"}], s1, database="db", key=("plan_id",))
    repo.write("wait_stats", [{"wait_type": "X", "ms": 1}], s1)
    repo.write("wait_stats", [{"wait_type": "X", "ms": 2}], s1)
    repo.close()
    db = sqlite3.connect(tmp_path / "r.sqlite")
    assert db.execute("SELECT v, new_col FROM qs_plans").fetchall() == [(2, "a")]
    assert db.execute("SELECT COUNT(*) FROM wait_stats").fetchone()[0] == 2


class FakeCursor:
    def __init__(self, guard):
        self.guard, self.description, self._rows = guard, None, []

    def execute(self, sql, params=None):
        if sql.startswith("USE") or sql.startswith("SET"):
            self.description, self._rows = None, []
        elif "IS_SRVROLEMEMBER" in sql:
            self._rows, self.description = [self.guard], True
        elif "ProductMajorVersion') AS int) AS v" in sql:
            self._rows, self.description = [{"v": 16}], True
        elif "dm_db_stats_properties" in sql:
            raise RuntimeError("denied")
        elif "query_store_plan p" in sql:
            assert params and "since" in params
            self._rows, self.description = [{"plan_id": 7, "query_id": 1, "query_plan": PLAN}], True
        else:
            self._rows, self.description = [{"a": 1, "product_version": "16.0"}], True

    def fetchall(self):
        return self._rows


class FakeConn:
    def __init__(self, guard):
        self.c = FakeCursor(guard)

    def cursor(self):
        return self.c

    def close(self):
        pass


SAFE = {"login_name": "shi_collector", "is_sysadmin": 0, "has_control_server": 0, "is_db_owner": 0,
        "is_db_datareader": 0, "is_db_datawriter": 0, "has_db_select": 0}


def test_collect_end_to_end(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "connect", lambda db: FakeConn(SAFE))
    repo = Repository(tmp_path / "r.sqlite")
    sid, ok, failed = snapshot.collect(repo, "t")
    assert failed == 0 and ok == len(manifest.QUERIES) + 0 - 1  # stats_props_probe is an expected failure
    sid2, _, _ = snapshot.collect(repo, "t")
    repo.close()
    db = sqlite3.connect(tmp_path / "r.sqlite")
    assert db.execute("SELECT COUNT(*) FROM qs_plans").fetchone()[0] == 1      # upserted, not duplicated
    assert db.execute("SELECT COUNT(*) FROM wait_stats").fetchone()[0] == 2    # one per snapshot
    assert db.execute("SELECT status FROM query_runs WHERE query_name='stats_props_probe' LIMIT 1").fetchone()[0] == "expected_fail"
    assert "query_plan" not in [r[1] for r in db.execute("PRAGMA table_info(qs_plans)")]


def test_guard_refuses_sysadmin(tmp_path, monkeypatch):
    monkeypatch.setattr(snapshot, "connect", lambda db: FakeConn({**SAFE, "login_name": "sa", "is_sysadmin": 1}))
    repo = Repository(tmp_path / "r.sqlite")
    try:
        snapshot.collect(repo, "t")
        raise AssertionError("should have refused")
    except snapshot.PrivilegeError as e:
        assert "is_sysadmin" in str(e)


CONVERT_PLAN = """<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT ..."><QueryPlan><Warnings>
<PlanAffectingConvert ConvertIssue="Seek Plan" Expression="CONVERT_IMPLICIT(nvarchar(20),[WWI].[Lab].[Accounts].[AccountCode],0)=[@c]"/>
<PlanAffectingConvert ConvertIssue="Cardinality Estimate" Expression="CONVERT_IMPLICIT(int,[@p],0)"/>
</Warnings><RelOp PhysicalOp="Index Scan"><IndexScan><Object Schema="[Lab]" Table="[Accounts]" Index="[IX_Accounts_Code]"/></IndexScan></RelOp>
</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"""


def test_plan_summary_records_implicit_conversion_column_only():
    import json
    row = privacy.summarise_plan({"plan_id": 2, "query_plan": CONVERT_PLAN})
    assert "PlanAffectingConvert:Seek Plan" in row["warnings"]
    assert "PlanAffectingConvert:Cardinality Estimate" in row["warnings"]
    conv = json.loads(row["implicit_converts"])
    assert conv == [{"issue": "Seek Plan", "to_type": "nvarchar(20)", "table": "Lab.Accounts", "column": "AccountCode"}]


def test_slow_queries_have_a_schedule():
    slow = {q.name: q.every_minutes for q in manifest.QUERIES if q.every_minutes}
    assert slow == {"index_frag": 15}


@pytest.mark.parametrize("value,expect", [("", 0), ("0", 0), ("5", 5), ("2.5", 2.5)])
def test_meta_every_accepts_0_to_5_minutes(monkeypatch, value, expect):
    from collector import snapshot
    monkeypatch.setenv("SHI_META_EVERY_MIN", value)
    assert snapshot.meta_every() == expect


@pytest.mark.parametrize("value", ["6", "-1", "ten"])
def test_meta_every_refuses_values_the_analyzer_was_not_tested_with(monkeypatch, value):
    from collector import snapshot
    monkeypatch.setenv("SHI_META_EVERY_MIN", value)
    with pytest.raises(SystemExit):
        snapshot.meta_every()


def test_meta_queries_exist_and_are_flagged():
    from collector import manifest
    names = {q.name for q in manifest.QUERIES}
    assert manifest.META_QUERIES <= names
    assert {q.name for q in manifest.QUERIES if q.meta} == manifest.META_QUERIES
    assert not any(q.meta and q.every_minutes for q in manifest.QUERIES)


class _DriverError(Exception):
    pass


@pytest.mark.parametrize("code,final,words", [(18456, True, "rejected the login"), (4060, True, "cannot open the database"),
                                               (20009, False, "Will retry")])
def test_connection_errors_are_plain_and_rejected_logins_are_final(code, final, words):
    e = snapshot.connect_error(_DriverError(code, b"Login failed for user 'shi_collector'. (10.1.2.3)"))
    assert e.final is final and words in str(e)
    assert "shi_collector" not in str(e) and "10.1.2.3" not in str(e)     # it is logged: no names or addresses


def test_sql_server_2016_variants():
    """2016 (major 13) lacks STRING_AGG and avg_tempdb_space_used; the collector must not send them there."""
    from collector import audit
    for q in manifest.QUERIES:
        if q.min_major <= 13:
            assert "STRING_AGG" not in q.sql_for(13).upper(), q.name
            assert "avg_tempdb_space_used" not in q.sql_for(13), q.name
    rs = next(q for q in manifest.QUERIES if q.name == "qs_runtime_stats")
    assert "avg_tempdb_space_used" in rs.sql_for(16) and rs.sql_for(14) == rs.sql
    allowed = audit.allowed_statements()
    assert audit.sha(rs.sql13) in allowed and audit.sha(rs.sql) in allowed      # both audited as listed
