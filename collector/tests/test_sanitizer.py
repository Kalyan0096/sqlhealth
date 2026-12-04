"""M8: sanitizer test set. Every case hides canary values (CNRY..., or long digit runs) in a
place where real SQL carries customer data; none may survive, and identifiers must.
python -m pytest collector/tests -q"""
import sqlite3

import pytest

from collector import privacy, scan
from collector.repository import Repository

# (name, sql, canaries that must disappear, fragments that must survive)
CASES = [
    ("string", "SELECT a FROM t WHERE n = 'CNRYalpha'", ["CNRYalpha"], ["SELECT a FROM t WHERE n ="]),
    ("unicode string", "WHERE n = N'CNRYuni ☃'", ["CNRYuni", "☃"], ["WHERE n ="]),
    ("lower n prefix", "WHERE n = n'CNRYlowern'", ["CNRYlowern"], []),
    ("escaped quote", "WHERE n = 'O''CNRYbrien' AND k = 1", ["CNRYbrien"], ["AND k ="]),
    ("dashes in string", "WHERE n = 'x--CNRYdash' AND k = 2", ["CNRYdash"], ["AND k"]),
    ("comment marker in string", "WHERE n = '/* CNRYslash */' AND k = 3", ["CNRYslash"], ["AND k"]),
    ("brackets in string", "WHERE n = 'a]CNRYbr[b' AND k = 4", ["CNRYbr"], ["AND k"]),
    ("double quote in string", "WHERE n = 'say \"CNRYdq\"' AND k = 5", ["CNRYdq"], ["AND k"]),
    ("QUOTED_IDENTIFIER OFF string", 'WHERE n = "CNRYdouble"', ["CNRYdouble"], ["WHERE n ="]),
    ("escaped double quote", 'WHERE n = "a""CNRYdd" AND k = 6', ["CNRYdd"], ["AND k"]),
    ("integer", "WHERE id = 9876543210", ["9876543210"], ["WHERE id ="]),
    ("negative", "WHERE id = -7654321", ["7654321"], ["WHERE id = -"]),
    ("decimal", "WHERE amt > 31415.9265", ["31415", "9265"], []),
    ("scientific", "WHERE x = 6.02214e+23", ["02214", "+23"], []),
    ("leading dot", "WHERE x = .5551234", ["5551234"], []),
    ("money", "WHERE amt = $98765.43", ["98765"], []),
    ("money euro", "WHERE amt = €54321", ["54321"], []),
    ("binary", "WHERE h = 0xCAFEBABE1234", ["CAFEBABE"], []),
    ("digit-led token", "WHERE x = 1234567AND y = 2", ["1234567"], []),
    ("line comment", "SELECT a -- CNRYcomment\nFROM t", ["CNRYcomment"], ["SELECT a", "FROM t"]),
    ("block comment", "SELECT a /* CNRYblock */ FROM t", ["CNRYblock"], ["FROM t"]),
    ("nested comment", "SELECT a /* x /* CNRYnest */ y */ FROM t", ["CNRYnest"], ["FROM t"]),
    ("apostrophe in comment", "SELECT a -- it's\nFROM t WHERE x = 'CNRYafterapos'", ["CNRYafterapos"], ["FROM t WHERE x ="]),
    ("unterminated comment", "SELECT a /* CNRYopen", ["CNRYopen"], ["SELECT a"]),
    ("unterminated string", "WHERE n = 'CNRYunterm AND k = 1", ["CNRYunterm"], ["WHERE n ="]),
    ("unterminated identifier", "SELECT [abc FROM t WHERE n = 'CNRYafterbr'", ["CNRYafterbr"], ["SELECT"]),
    ("IN list", "WHERE c IN (11112222, 'CNRYin1', N'CNRYin2')", ["11112222", "CNRYin1", "CNRYin2"], ["WHERE c IN"]),
    ("LIKE", r"WHERE n LIKE '%CNRYlike%' ESCAPE '\'", ["CNRYlike"], ["LIKE", "ESCAPE"]),
    ("dynamic SQL", "EXEC('SELECT * FROM t WHERE n = ''CNRYdyn''')", ["CNRYdyn"], ["EXEC("]),
    ("sp_executesql", "EXEC sp_executesql N'SELECT * FROM t WHERE n = @p', N'@p int', @p = 55554444",
     ["55554444"], ["sp_executesql", "@p ="]),
    ("JSON path", "SELECT JSON_VALUE(doc, '$.CNRYpath') FROM t", ["CNRYpath"], ["JSON_VALUE(doc,"]),
    ("XML", "SELECT x.value('(/r/@CNRYxml)[1]', 'int') FROM t", ["CNRYxml"], ["x.value("]),
    ("CASE", "SELECT CASE WHEN x = 'CNRYcase' THEN 1 ELSE 0 END", ["CNRYcase"], ["CASE WHEN x ="]),
    ("no space after literal", "WHERE x='CNRYtight'AND y=1", ["CNRYtight"], ["WHERE x="]),
    ("ODBC escape", "WHERE d > {ts '1987-06-05 04:03:02'}", ["1987", "04:03"], []),
    ("email", "WHERE email = 'kalyan.cnry@example.com'", ["cnry@example"], []),
    ("GUID", "WHERE g = 'CNRY6F9619FF-8B86-D011'", ["CNRY6F9619FF"], []),
    ("arithmetic", "SELECT a*12345678, b-987654 FROM t", ["12345678", "987654"], ["SELECT a*", "FROM t"]),
    ("OFFSET", "ORDER BY 1 OFFSET 444333 ROWS FETCH NEXT 222111 ROWS ONLY", ["444333", "222111"], ["OFFSET", "ROWS ONLY"]),
    ("VALUES", "INSERT t VALUES (0x01AB, 'CNRYv1', 7776665, N'CNRYv2')", ["CNRYv1", "CNRYv2", "7776665"], ["INSERT t VALUES ("]),
    ("quote in identifier", "SELECT [it's] FROM t WHERE n = 'CNRYafterid'", ["CNRYafterid"], ["[it's]"]),
    ("parameter declaration", "(@CustomerID int,@Name nvarchar(50))SELECT * FROM t WHERE c = @CustomerID",
     [], ["@CustomerID int", "@Name nvarchar(", "WHERE c = @CustomerID"]),
]

IDENTIFIERS = ("SELECT [Col 1], t1.c2, @p3, #tmp4, Expr1003, dbo.[Order Details], x COLLATE Latin1_General_CI_AS "
               "FROM Sales.Orders2 o JOIN [dbo].[t]]x] q ON q.id = o.id")


@pytest.mark.parametrize("name,sql,canaries,keep", CASES, ids=[c[0] for c in CASES])
def test_sanitizer_case(name, sql, canaries, keep):
    out = privacy.redact_sql(sql)
    for c in canaries:
        assert c.lower() not in out.lower(), f"{name}: {c} survived in {out!r}"
    for k in keep:
        assert k in out, f"{name}: {k!r} lost from {out!r}"
    assert scan.check_sql(out) == [], f"{name}: scanner rejects {out!r}"


def test_identifiers_survive():
    assert privacy.redact_sql(IDENTIFIERS) == IDENTIFIERS
    assert scan.check_sql(IDENTIFIERS) == []


def test_scanner_catches_raw_sql():
    for _, sql, canaries, _ in CASES:
        if canaries:
            assert scan.check_sql(sql), f"scanner missed literals in {sql!r}"


PLAN = """<ShowPlanXML xmlns="http://schemas.microsoft.com/sqlserver/2004/07/showplan"><BatchSequence><Batch><Statements>
<StmtSimple StatementText="SELECT * FROM t WHERE n = 'CNRYstmt'" StatementEstRows="3" StatementSubTreeCost="1">
<QueryPlan><Warnings><PlanAffectingConvert ConvertIssue="Seek Plan" Expression="CONVERT_IMPLICIT(nvarchar(50),'CNRYconv',0)"/></Warnings>
<RelOp PhysicalOp="Index Seek" LogicalOp="Index Seek"><IndexScan><Object Schema="[Sales]" Table="[Orders]" Index="[IX_N]"/>
<SeekPredicates><SeekPredicateNew><SeekKeys><Prefix ScanType="EQ"><RangeExpressions><ScalarOperator ScalarString="N'CNRYscalar'">
<Const ConstValue="N'CNRYconst'"/></ScalarOperator></RangeExpressions></Prefix></SeekKeys></SeekPredicateNew></SeekPredicates>
<Predicate><ScalarOperator ScalarString="[t].[amt]&gt;(98765432)"/></Predicate></IndexScan></RelOp>
<ParameterList><ColumnReference Column="@n" ParameterCompiledValue="N'CNRYcompiled'" ParameterRuntimeValue="N'CNRYruntime'"/></ParameterList>
</QueryPlan></StmtSimple></Statements></Batch></BatchSequence></ShowPlanXML>"""


def test_plan_keeps_no_values():
    row = privacy.summarise_plan({"plan_id": 1, "query_plan": PLAN})
    text = str(row)
    for c in ("CNRYstmt", "CNRYconv", "CNRYscalar", "CNRYconst", "98765432", "CNRYcompiled", "CNRYruntime"):
        assert c not in text, c
    assert row["operators"] == "Index Seek(Sales.Orders.IX_N)" and row["parameter_names"] == "@n"
    assert row["implicit_converts"] is None          # a converted constant carries no column: dropped


@pytest.mark.parametrize("raw,canary", [
    ("(245, b\"Conversion failed when converting the varchar value 'CNRYerr@x.com' to data type int.\")", "CNRYerr"),
    ("(2627, b\"Violation of PRIMARY KEY constraint 'PK_T'. The duplicate key value is (98761234).\")", "98761234"),
    ("(8152, b'String or binary data would be truncated in table t, column c. Truncated value: CNRYtrunc')", None),
    ("Login failed for user 'CNRYuser'.", "CNRYuser"),
])
def test_error_messages(raw, canary):
    out = privacy.redact_error(raw)
    if canary:
        assert canary not in out
    assert scan.check_value("error", out) == [], out


def test_error_keeps_number_and_wording():
    out = privacy.redact_error("(1222, b'Lock request time out period exceeded.DB-Lib error message 20018, severity 16:\\n')")
    assert out.startswith("error 1222: Lock request time out period exceeded.")


def test_wait_resource_and_program():
    assert privacy.redact_wait_resource("KEY: 5:72057594045071360 (8194443284a0)") == "KEY: 5:72057594045071360 (?)"
    assert "CNRYlock" not in privacy.redact_wait_resource("APPLICATION: 5:0:[CNRYlock]:(8a9f3d47)")
    assert privacy.redact_wait_resource("OBJECT: 5:2011154210:0 ") == "OBJECT: 5:2011154210:0 "
    assert privacy.redact_program("SQLCMD") == "SQLCMD"
    assert privacy.redact_program("Microsoft SQL Server Management Studio - Query") == \
        "Microsoft SQL Server Management Studio"
    p = privacy.redact_program("BillingApp on CNRYHOST")
    assert p.startswith("app:") and "CNRY" not in p and scan.check_value("app", p) == []


# ------------------------------------------------------------------ scanner end to end
def _repo(tmp_path, statement):
    repo = Repository(tmp_path / "r.sqlite")
    sid = repo.start_snapshot("t", "0.6.0")
    row = {"session_id": 55, "blocking_session_id": 0, "is_blocker": 1, "wait_resource": "KEY: 5:7205 (8194443284a0)",
           "program_name": "BillingApp CNRYHOST", "statement_text": statement}
    repo.write("blocking", [privacy.redact_statement(row)], sid)
    repo.write("qs_queries", [privacy.redact_query_text({"query_id": 1, "query_text": statement})], sid,
               database="db", key=("query_id",))
    repo.log_run(sid, "blocking", None, "error", 0, 5, "(245, b\"converting the varchar value 'CNRYerr' to int\")")
    repo.finish_snapshot(sid, login_name="shi_collector", databases="db", queries_ok=1, queries_failed=1)
    repo.close()
    canaries = tmp_path / "canaries.txt"
    canaries.write_text("# test\nCNRYstatement\nCNRYHOST\nCNRYerr\n8194443284a0\n")
    return tmp_path / "r.sqlite", canaries


def test_scan_passes_sanitized_repository(tmp_path):
    path, canaries = _repo(tmp_path, "UPDATE t SET n = 'CNRYstatement' WHERE id = 1")
    assert scan.scan(str(path), str(canaries), out=lambda *_: None)


def test_scan_fails_on_leak_and_unclassified_column(tmp_path):
    path, canaries = _repo(tmp_path, "UPDATE t SET n = 'x'")
    db = sqlite3.connect(path)
    db.execute("UPDATE qs_queries SET query_text = 'SELECT 1 WHERE n = ''CNRYstatement'''")
    db.execute("ALTER TABLE blocking ADD COLUMN host_name TEXT")
    db.commit()
    db.close()
    lines = []
    assert not scan.scan(str(path), str(canaries), out=lines.append)
    report = "\n".join(lines)
    assert "qs_queries.query_text [sql]: string literal" in report
    assert "blocking.host_name" in report and "canary #1 found" in report
    assert "CNRYstatement" not in report.replace("canaries", "")   # the report never repeats a leak


def test_every_manifest_query_is_classified():
    """A new collector query must be classified in fields.py before it can ship."""
    import re
    from collector import fields, manifest
    for q in manifest.QUERIES:
        assert q.name in fields.FIELDS, f"{q.name} missing from collector/fields.py"
        for alias in re.findall(r"\bAS\s+([A-Za-z_][A-Za-z0-9_]*)\s*(?:,|\n|$|FROM)", q.sql):
            if alias.lower() in ("varchar", "nvarchar", "int", "datetime2"):
                continue
            assert alias in fields.FIELDS[q.name] or alias in fields.NEVER_STORED.get(q.name, {}), \
                f"{q.name}.{alias} missing from collector/fields.py"


# ------------------------------------------------------------------ real lab repositories
import glob  # noqa: E402

LAB = sorted(glob.glob("results/*/repository.sqlite"))


@pytest.mark.skipif(not LAB, reason="no lab repositories in results/")
@pytest.mark.parametrize("path", LAB)
def test_lab_repository_privacy_scan(path):
    """Collector >= 0.6.0 must pass the field scan outright. Older runs (before M8) may only
    fail on raw error text, which 0.6.0 now redacts: their SQL text and plans were clean."""
    db = sqlite3.connect(f"file:{path}?mode=ro", uri=True)
    version = db.execute("SELECT MAX(collector_version) FROM snapshots").fetchone()[0] or "0"
    findings, checked = scan.scan_fields(db)
    db.close()
    assert checked["sql"] > 0
    if tuple(int(x) for x in version.split(".")) >= (0, 6, 0):
        assert findings == []
    else:
        assert {(t, c) for t, c, _, _ in findings} <= {("query_runs", "error")}, findings
