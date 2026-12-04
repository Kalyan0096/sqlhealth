"""Privacy transforms applied to rows before anything is written to disk.

redact_sql():    SQL text keeps its shape (keywords, identifiers, parameters) but every
                 string, number and binary literal becomes '?' and comments are dropped,
                 because ad-hoc SQL often carries customer values inline.
summarise_plan(): showplan XML is parsed in memory and only its shape is kept (operators,
                 object names, missing-index suggestions, warnings, parameter NAMES).
                 Compiled/runtime parameter VALUES and the raw XML are never stored.
"""
import hashlib
import json
import re
import xml.etree.ElementTree as ET

_NUM = re.compile(r"(?<![\w@#$.])(?:0x[0-9A-Fa-f]*|\d+(?:\.\d*)?(?:[eE][+-]?\d+)?|\.\d+(?:[eE][+-]?\d+)?)(?![\w])")


def redact_sql(text):
    if text is None:
        return None
    out, buf, i, n = [], [], 0, len(text)

    def flush():
        if buf:
            out.append(_NUM.sub("?", "".join(buf)))
            buf.clear()

    while i < n:
        c = text[i]
        if text.startswith("--", i):                      # line comment
            j = text.find("\n", i)
            i = n if j < 0 else j
            buf.append(" ")
        elif text.startswith("/*", i):                    # block comment (nested in T-SQL)
            depth, i = 1, i + 2
            while i < n and depth:
                if text.startswith("/*", i):
                    depth, i = depth + 1, i + 2
                elif text.startswith("*/", i):
                    depth, i = depth - 1, i + 2
                else:
                    i += 1
            buf.append(" ")
        elif c == "[":                                    # [identifier]
            j = i + 1
            while j < n:
                if text[j] == "]":
                    if text.startswith("]]", j):
                        j += 2
                        continue
                    break
                j += 1
            flush()
            out.append(text[i:j + 1])
            i = j + 1
        elif c == '"':                                    # "identifier"
            j = text.find('"', i + 1)
            j = n - 1 if j < 0 else j
            flush()
            out.append(text[i:j + 1])
            i = j + 1
        elif c == "'" or (c in "Nn" and i + 1 < n and text[i + 1] == "'"
                          and (i == 0 or not (text[i - 1].isalnum() or text[i - 1] in "_@#$"))):
            j = i + (2 if c != "'" else 1)                # string literal, '' is an escaped quote
            while j < n:
                if text[j] == "'":
                    if text.startswith("''", j):
                        j += 2
                        continue
                    break
                j += 1
            flush()
            out.append("'?'")
            i = j + 1
        else:
            buf.append(c)
            i += 1
    flush()
    return "".join(out)


def redact_query_text(row):
    row["query_text"] = redact_sql(row.get("query_text"))
    return row


def redact_statement(row):
    row["statement_text"] = redact_sql(row.get("statement_text"))
    return row


_NS = "{http://schemas.microsoft.com/sqlserver/2004/07/showplan}"


def _obj_name(el):
    if el is None:
        return None
    parts = [el.get(k, "").strip("[]") for k in ("Schema", "Table", "Index")]
    return ".".join(p for p in parts if p) or None


def summarise_plan(row):
    xml = row.pop("query_plan", None)
    row.update(plan_parse_ok=0, est_rows=None, est_cost=None, ce_version=None,
               optimization_level=None, early_abort=None, operators=None, plan_shape_hash=None,
               scans=0, seeks=0, key_lookups=0, missing_index_count=0, missing_indexes=None,
               warnings=None, implicit_converts=None, parameter_names=None)
    if not xml:
        return row
    try:
        root = ET.fromstring(xml)
    except ET.ParseError:
        return row
    stmt = root.find(f".//{_NS}StmtSimple")
    if stmt is not None:
        row["est_rows"] = _f(stmt.get("StatementEstRows"))
        row["est_cost"] = _f(stmt.get("StatementSubTreeCost"))
        row["ce_version"] = stmt.get("CardinalityEstimationModelVersion")
        row["optimization_level"] = stmt.get("StatementOptmLevel")
        row["early_abort"] = stmt.get("StatementOptmEarlyAbortReason")

    ops = []
    for relop in root.iter(f"{_NS}RelOp"):
        op = relop.get("PhysicalOp")
        obj = None
        for child in relop:                                 # the operator's own object, not a descendant's
            obj = child.find(f"{_NS}Object")
            if obj is not None:
                break
        name = _obj_name(obj)
        ops.append(f"{op}({name})" if name else op)
        if op and "Scan" in op:
            row["scans"] += 1
        if op and "Seek" in op:
            row["seeks"] += 1
        if op == "Key Lookup" or op == "RID Lookup":
            row["key_lookups"] += 1
    row["operators"] = " > ".join(ops)[:2000]
    row["plan_shape_hash"] = hashlib.sha1("|".join(ops).encode()).hexdigest()[:16]

    missing = []
    for group in root.iter(f"{_NS}MissingIndexGroup"):
        for mi in group.iter(f"{_NS}MissingIndex"):
            entry = {"impact": _f(group.get("Impact")),
                     "table": ".".join(mi.get(k, "").strip("[]") for k in ("Schema", "Table"))}
            for cg in mi.iter(f"{_NS}ColumnGroup"):
                entry[cg.get("Usage", "").lower()] = [c.get("Name", "").strip("[]")
                                                     for c in cg.iter(f"{_NS}Column")]
            missing.append(entry)
    row["missing_index_count"] = len(missing)
    row["missing_indexes"] = json.dumps(missing) if missing else None

    warnings, converts = set(), []
    for w in root.iter(f"{_NS}Warnings"):
        warnings.update(k for k, v in w.attrib.items() if v in ("true", "1"))
        for child in w:
            tag = child.tag.replace(_NS, "")
            if tag == "PlanAffectingConvert":
                issue = child.get("ConvertIssue") or "?"
                warnings.add(f"{tag}:{issue}")
                conv = _convert_column(child.get("Expression"))
                if conv:
                    converts.append(dict(issue=issue, **conv))
            else:
                warnings.add(tag)
    row["warnings"] = ",".join(sorted(warnings)) or None
    # Which column was converted to what type. Identifiers only: expressions that convert a
    # parameter or a constant carry no column and are dropped.
    row["implicit_converts"] = json.dumps(converts) if converts else None

    params = sorted({c.get("Column") for pl in root.iter(f"{_NS}ParameterList")
                     for c in pl.iter(f"{_NS}ColumnReference") if c.get("Column")})
    row["parameter_names"] = ",".join(params) or None   # names only; values are discarded
    row["plan_parse_ok"] = 1
    return row


_CONVERT_RE = re.compile(r"CONVERT_IMPLICIT\(([A-Za-z0-9_]+(?:\((?:max|\d+(?:,\d+)?)\))?),((?:\[[^\]]+\]\.?)+)")


def _convert_column(expr):
    m = _CONVERT_RE.search(expr or "")
    if not m:
        return None
    parts = re.findall(r"\[([^\]]+)\]", m.group(2))
    if len(parts) < 2:
        return None
    return {"to_type": m.group(1), "table": ".".join(parts[-3:-1]), "column": parts[-1]}


def _f(v):
    try:
        return float(v)
    except (TypeError, ValueError):
        return None


TRANSFORMS = {"redact_query_text": redact_query_text, "redact_statement": redact_statement,
              "summarise_plan": summarise_plan}
