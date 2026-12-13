"""Checks for the mistakes reviewers asked contributors to fix most often (validate.py runs them).

Each check returns ("error" | "warning", message). Errors are clear-cut; warnings are rough pattern checks, so read
them and decide. Ranked by how often reviewers asked for them:
  1. vulnerable_lines that point at a comment or miss the line that runs the query / command
  2. the wrong placeholder style for the library, or a call with the wrong number of arguments
  3. C functions used without their standard header
  4. a hard row that does not follow its pattern (and so has the wrong label)
  5. fixed_code that does not follow fix_type, or code that does not follow build_style
  6. a cwe_detail library that the code never calls
"""
from __future__ import annotations

import difflib
import re

from checks import flagged

# ---------- helpers ----------

STR_RE = re.compile(r'"""[\s\S]*?"""|\'\'\'[\s\S]*?\'\'\'|"(?:\\.|[^"\\\n])*"|\'(?:\\.|[^\'\\\n])*\'|`[^`]*`')
SQL_WORD = re.compile(r"(?i)\b(select\s|insert\s+into|update\s+\w+|delete\s+from|where\s|order\s+by|limit\s|values\s*\()")


def strings(code):
    return [m.group(0) for m in STR_RE.finditer(code)]


def sql_strings(code):
    return [s for s in strings(code) if SQL_WORD.search(s)]


def lines(code):
    return code.split("\n")


def is_comment(line, lang):
    s = line.strip()
    return s.startswith("#") if lang == "python" else s.startswith(("//", "/*", "*"))


def strip_comments(code, lang):
    if lang == "python":
        return re.sub(r"(?m)^\s*#.*$", "", code)
    return re.sub(r"//[^\n]*|/\*[\s\S]*?\*/", "", code)


def call_args(code, name):
    """Argument lists of every call to `name`, split on top-level commas."""
    out = []
    for m in re.finditer(r"\b" + re.escape(name) + r"\s*\(", code):
        depth, quote, esc, cur, args = 1, None, False, "", []
        for ch in code[m.end():]:
            if quote:
                cur += ch
                if esc:
                    esc = False
                elif ch == "\\":
                    esc = True
                elif ch == quote:
                    quote = None
                continue
            if ch in "\"'":
                quote = ch
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1:
                args.append(cur.strip())
                cur = ""
                continue
            cur += ch
        args.append(cur.strip())
        out.append([a for a in args if a] if args != [""] else [])
    return out


# ---------- 1. vulnerable_lines ----------

SINK = {
    "CWE-89": {
        "python": r"\.(execute|executemany|executescript|raw|exec_driver_sql)\s*\(",
        "c": r"\b(mysql_real_query|mysql_query|mysql_stmt_prepare|PQexec|PQexecParams|PQprepare|PQsendQuery|sqlite3_exec|sqlite3_prepare(?:_v2|_v3)?)\s*\(",
        "cpp": r"\b(mysql_real_query|mysql_query|PQexec|PQexecParams|sqlite3_exec|sqlite3_prepare(?:_v2|_v3)?|executeQuery|executeUpdate|prepareStatement)\s*\(|(?:->|\.)(execute|exec|prepare)\s*\(|\bpqxx::\w+|\.exec\w*\s*\(",
        "go": r"\.(Query|QueryRow|QueryContext|QueryRowContext|Exec|ExecContext|Raw|Select|Get|Prepare)\s*\(",
    },
    "CWE-78": {
        "python": r"\bos\.(system|popen|exec\w*)\s*\(|\bsubprocess\.\w+\s*\(|create_subprocess_\w+\s*\(|\bPopen\s*\(",
        "c": r"\b(system|popen|execl|execlp|execle|execv|execvp|execve)\s*\(",
        "cpp": r"\b(system|popen|execl|execlp|execv|execvp)\s*\(|QProcess|bp::|boost::process",
        "go": r"exec\.Command(Context)?\s*\(",
    },
}


def vulnerable_line_problems(r, code, vl):
    out, lang, ls = [], r["language"], lines(code)
    if not vl:
        return out
    comments = [x for x in vl if 1 <= x <= len(ls) and is_comment(ls[x - 1], lang)]
    if comments:
        out.append(("error", f"vulnerable_lines {comments} point at comment lines; mark the lines that build or run the dangerous value"))
    sink = SINK.get(r["cwe"], {}).get(lang)
    if sink:
        sink_lines = [i for i, l in enumerate(ls, 1) if re.search(sink, l) and not is_comment(l, lang)]
        marked = [x for x in vl if 1 <= x <= len(ls)]
        # the call may span lines: accept a marked line within the call's first 3 lines
        near = lambda x: any(0 <= x - s <= 2 for s in sink_lines)
        if sink_lines and not any(near(x) for x in marked):
            what = "query" if r["cwe"] == "CWE-89" else "command"
            out.append(("error", f"vulnerable_lines {vl} do not include the line that runs the {what} (line {', '.join(map(str, sink_lines))}); mark both the line that builds it and the line that runs it"))
    return out


# ---------- 2. placeholders and call shapes ----------

def placeholder_problems(r, code):
    if r["cwe"] != "CWE-89":
        return []
    out, d, body = [], r["cwe_detail"], strip_comments(code, r["language"])
    sqls = sql_strings(body)
    has = lambda pat: any(re.search(pat, s) for s in sqls)
    if d == "libpq":
        if has(r"\?"):
            out.append(("warning", "libpq placeholders are $1, $2, ...; '?' is not a placeholder there"))
        for args in call_args(body, "PQexecParams"):
            if len(args) != 8:
                out.append(("error", f"PQexecParams takes 8 arguments (conn, sql, nParams, types, values, lengths, formats, resultFormat); this call has {len(args)}"))
                break
        if has(r"\$\d") and re.search(r"\bPQexec\s*\(", body) and not re.search(r"\bPQexec(Params|Prepared)\s*\(|\bPQprepare\s*\(", body):
            out.append(("warning", "the query has $1 placeholders but is run with PQexec, which takes no parameters; use PQexecParams"))
        if re.search(r"(?i)\b(any|unnest)\s*\(\s*(\$\d|\?|%\w+)\s*\)", " ".join(sqls)):
            out.append(("warning", "ANY($1) / UNNEST(...) with a comma-separated list does not work; build one placeholder per value ($1, $2, ...)"))
    if d in ("sqlite3_c", "mysql_c", "mysql_connector_cpp", "qt_qsqlquery", "sqlite3") and has(r"\$\d"):
        out.append(("warning", f"{d} uses '?' placeholders, not $1"))
    if d in ("psycopg2", "mysql_connector", "django_raw") and has(r"\?"):
        out.append(("warning", f"{d} uses %s placeholders, not '?'"))
    if d == "sqlalchemy_text" and re.search(r"\btext\s*\(\s*[fF]?(\"[^\"]*(\?|%s)|'[^']*(\?|%s))", body):
        out.append(("warning", "text() uses named placeholders such as :name, not '?' or %s"))
    for args in call_args(body, "mysql_stmt_bind_param"):
        if len(args) != 2:
            out.append(("error", f"mysql_stmt_bind_param takes 2 arguments (stmt, MYSQL_BIND array); this call has {len(args)}"))
            break
    if re.search(r"\.setString\s*\(|\.setInt\s*\(", body) and re.search(r"createStatement\s*\(", body) and not re.search(r"prepareStatement\s*\(", body):
        out.append(("warning", "setString / setInt exist only on sql::PreparedStatement; use conn->prepareStatement(...)"))
    return out


# ---------- 3. C headers ----------

C_HEADER = {
    "stdio.h": r"\b(printf|fprintf|snprintf|sprintf|puts|fputs|fopen|fclose|fgets|fscanf|sscanf|perror|getline|fread|fwrite)\s*\(|\b(stderr|stdout|stdin|FILE)\b",
    "string.h": r"\b(strlen|strcmp|strncmp|strcpy|strncpy|strcat|strncat|strdup|strndup|strtok|strtok_r|memset|memcpy|memmove|memcmp|strstr|strchr|strrchr|strspn|strcspn|strerror)\s*\(",
    "stdlib.h": r"\b(malloc|calloc|realloc|free|atoi|atol|atof|strtol|strtoul|strtoll|strtod|exit|getenv|abs|qsort|system)\s*\(",
}


def header_problems(r, code):
    if r["language"] != "c":
        return []
    body = strip_comments(re.sub(STR_RE, '""', code), "c")
    out = []
    for h, pat in C_HEADER.items():
        used = sorted({m.group(1) or m.group(2) for m in re.finditer(pat, body)} - set(re.findall(r"^\w[\w\s\*]*?\b(\w+)\s*\(", body, re.M)))
        if used and not re.search(r"#\s*include\s*<" + re.escape(h) + ">", code):
            out.append(("error", f"uses {', '.join(used[:4])} but does not #include <{h}>"))
    return out


# ---------- 4. hard rows that do not follow their pattern ----------

INT_CONV = r"\bint\s*\(|\b(atoi|atol|strtol|strtoul|strtoll|stoi|stol|stoll|stoul)\s*\(|\.toInt\s*\(|strconv\.(Atoi|ParseInt)|\bsscanf\s*\([^)]*%l?d|%l?d"
MEMBERSHIP = r"\bnot\s+in\b|\bin\s+[\[({A-Z_]|\bin\s+\w*(allow|ALLOW|valid|VALID|known|KNOWN|permit|PERMIT)\w*|\bstrcmp\s*\(|==\s*\"|\.count\s*\(|\.contains\s*\(|\.find\s*\(|std::find|\bswitch\b|\.get\s*\(|\bmap\[|\.at\s*\(|std::(any|all|none)_of|\b[Aa]llow\w*|\bALLOW\w*"
ESCAPE_DOUBLING = r"""replace\s*\(\s*(["'])'\1\s*,\s*(["'])''\2|replace\s*\(\s*"'"\s*,\s*"''"|ReplaceAll\([^)]*"'"\s*,\s*"''"|memmove\s*\([^;]*\)\s*;[^;]*=\s*'\\''|"''"|'\\'\\''"""


def fstrings(code):
    return re.findall(r"""\b[fF](?:\"\"\"[\s\S]*?\"\"\"|'''[\s\S]*?'''|"[^"\n]*"|'[^'\n]*')""", code)


def sql_vars(code):
    """Names of variables that hold the SQL text being built."""
    names = set()
    for m in re.finditer(r"(\w+)\s*(?:\[[^\]]*\])?\s*=\s*[^;\n]*?[\"'](?:[^\"'\n]*?)\b(SELECT|UPDATE|DELETE|INSERT)\b", code, re.I):
        names.add(m.group(1))
    for m in re.finditer(r"\b(?:strcpy|strcat|strncat|sprintf|snprintf)\s*\(\s*(\w+)", code):
        names.add(m.group(1))
    names |= set(re.findall(r"\b(\w+)\s*\+=", code)) | set(re.findall(r"\b(\w+)\s*<<\s*\"", code))
    return names


def blocklist_terms(code):
    """(variable checked, term) pairs from strstr / find / `in` / Contains checks."""
    pairs = re.findall(r"\bstrstr\s*\(\s*(\w+)\s*,\s*\"([^\"]+)\"", code)
    pairs += re.findall(r"\b(\w+)\.find\s*\(\s*\"([^\"]+)\"", code)
    pairs += [(v, t) for t, v in re.findall(r"""["']([^"'\n]+)["']\s+in\s+(\w+)""", code)]
    pairs += re.findall(r"strings\.Contains\w*\s*\(\s*(\w+)\s*,\s*\"([^\"]+)\"", code)
    # a list of terms checked in a loop: for term in BLOCKED: if term in value / value.find(term) / strstr(value, term)
    for name, body in re.findall(r"(\w+)\s*(?:\[\s*\]\s*)?=\s*[\[({]\s*((?:[\"'][^\"'\n]*[\"']\s*,?\s*)+)[\])}]", code):
        terms = re.findall(r"[\"']([^\"'\n]+)[\"']", body)
        for var in re.findall(rf"\bfor\s*\(?\s*(?:[\w:&*\s]+?\s)?(\w+)\s*(?:in|:)\s*{name}\b", code):
            checked = re.findall(rf"\b{var}\s+in\s+(\w+)|\b(\w+)\.(?:find|contains|Contains|includes)\s*\(\s*{var}\b|\bstrstr\s*\(\s*(\w+)\s*,\s*{var}\b", code)
            pairs += [(next(x for x in c if x), t) for c in checked for t in terms]
    # Go: for _, kw := range []string{"SELECT", "--"} { if strings.Contains(strings.ToUpper(v), kw) ...
    for var, body in re.findall(r"for\s+\w+\s*,\s*(\w+)\s*:=\s*range\s*\[\]string\s*\{([^}]*)\}", code):
        terms = re.findall(r'"([^"\n]+)"', body)
        for v in re.findall(rf"strings\.Contains\w*\s*\(\s*(?:strings\.To\w+\(\s*)?(\w+)\s*\)?\s*,\s*{var}\b", code):
            pairs += [(v, t) for t in terms]
    return pairs


def pattern_problems(r, code):
    out, ct, p, lang, cwe = [], r["case_type"], r["pattern"], r["language"], r["cwe"]
    body = strip_comments(code, lang)
    w = lambda m: out.append(("warning", m))
    if cwe == "CWE-89":
        if p == "query_builder_bound":
            pieces = re.search(r"\+=|\bstrn?cat\s*\(|\.append\s*\(|<<\s*\"|\.join\s*\(|\.where\s*\(|\.filter\s*\(|\bselect\s*\(|Builder|\.Where\s*\(|squirrel|\.query\s*\(\s*\w+\s*\)\.", body)
            if not pieces:
                w("query_builder_bound: the query is one fixed string, so this row is 'standard_safe'. Build it in pieces (clauses added one by one, or an ORM / query builder) and keep every value bound")
        if p == "integer_forced":
            if not re.search(INT_CONV, body):
                w("integer_forced: no conversion to an integer found (int(), atoi, strtol, std::stoi, toInt, strconv.Atoi)")
            elif not flagged(code, lang, cwe) and not any(re.search(r"%l?d|\{\s*\w*\s*\}", s) for s in sql_strings(body)):
                w("integer_forced: the number is bound as a parameter, which makes this 'standard_safe'. Write the converted integer into the query text")
        if p == "fstring_placeholders_only":
            fmt = [s for s in fstrings(body) if SQL_WORD.search(s)] if lang == "python" else re.findall(r"std::format\s*\(|fmt::format\s*\(|fmt\.Sprintf\s*\(|\bs?n?printf\s*\(|\.arg\s*\(", body)
            if not fmt:
                w("fstring_placeholders_only: the query itself must be a formatted string (f-string, std::format, ...) that inserts only placeholders or constants")
        if p == "allow_listed_identifier" and not re.search(MEMBERSHIP, body):
            w("allow_listed_identifier: no check against a fixed list of names found; compare the identifier with the allowed names before putting it in the query")
        if p == "generated_placeholders" and not re.search(r"\.join\s*\(|\$%d|\brepeat\b|\*\s*len\s*\(|\bfor\b|\bwhile\b|strings\.Repeat", body):
            w("generated_placeholders: no loop or join that builds one placeholder per value")
        if p == "hand_written_escaping" and re.search(ESCAPE_DOUBLING, code):
            w("hand_written_escaping: doubling ' is correct escaping in SQLite and PostgreSQL, so the row may be safe. Use an escape that can be bypassed (for example adding a backslash, which SQLite ignores)")
        if p == "keyword_blocklist":
            terms = blocklist_terms(body)
            if not terms and not re.search(r"(?i)re\.(search|match)\s*\(|regex", body):
                w("keyword_blocklist: no check that rejects keywords or characters found")
            sv = sql_vars(body)
            self_hit = sorted({t for v, t in terms if v in sv and any(t in s for s in sql_strings(body))})
            if self_hit:
                w(f"keyword_blocklist: the check looks for {self_hit} in the built query, which itself contains that text, so every request is rejected. Check the input value instead")
        if p == "param_in_one_branch_only":
            # also fragments such as " AND label = %s" that hold no SELECT of their own
            bound = any(re.search(r"\?|\$\d|%s|:\w+", s) for s in sql_strings(body)) or \
                any(re.search(r"(?i)(=|<|>|\blike|\bin\s*\(|,)\s*(\?|\$\d+|%s|:\w+)", s) for s in strings(body))
            if not bound or not flagged(code, lang, cwe):
                w("param_in_one_branch_only: one branch must bind parameters and another must build the query from input")
        if p == "identifier_from_input" and not re.search(r"(?i)(order\s+by|from|group\s+by)\s*[\"'`]\s*(\+|<<|%|\.)|(order\s+by|from)\s+(\{|%s|%v)", body):
            w("identifier_from_input: the table or column name should come from input (for example ' ORDER BY ' + sort)")
    if cwe == "CWE-78" and p == "validator_too_permissive":
        if re.search(r"\.isalnum\s*\(|\.isdigit\s*\(|\.isalpha\s*\(|fullmatch\s*\(|re\.match\s*\(\s*r?[\"']\^[^\"']*\$[\"']", body):
            w("validator_too_permissive: the check (isalnum, isdigit, fullmatch or an anchored ^...$ pattern) looks strict, so the row may be safe. The validator must let a shell character through (for example re.match without $)")
    return out


# ---------- 5. fix_type, build_style, source ----------

PLACEHOLDER = r"\?|\$\d|%s|:\w+|@\w+"
FIX = {
    "parameterised_query": (lambda f: any(re.search(PLACEHOLDER, s) for s in strings(f)) or re.search(r"\b(bind\w*|setString|setInt|addBindValue|bindValue)\s*\(", f), "fix_type is parameterised_query, but the lines fixed_code adds have no placeholders or bound values"),
    "type_conversion": (lambda f: re.search(INT_CONV, f), "fix_type is type_conversion, but fixed_code does not convert the input (int(), strtol, std::stoi, ...)"),
    "allow_list": (lambda f: re.search(MEMBERSHIP + r"|regex|re\.(full)?match|strspn|isalnum|isdigit|isalpha|all\s*\(", f), "fix_type is allow_list, but fixed_code has no allow-list check (a fixed list of values or of allowed characters)"),
    "query_builder_orm": (lambda f: not re.search(r"\btext\s*\(|\.raw\s*\(|\.execute\s*\(\s*[\"']|\.Raw\s*\(|\.Exec\s*\(\s*\"", f), "fix_type is query_builder_orm, but fixed_code still runs raw SQL; use the ORM or query builder (select().where(), filter(), Where())"),
    "end_of_options": (lambda f: re.search(r"[\"']--[\"']", f), "fix_type is end_of_options, but fixed_code does not pass '--' before the user data"),
    "validate_format": (lambda f: re.search(r"regex|re\.(full)?match|re\.compile|strspn|isdigit|isalnum|regcomp|MatchString|sscanf|ParseIP|ip_address|inet_pton", f), "fix_type is validate_format, but fixed_code has no format check"),
}

BUILD = {
    "sprintf": r"\bs?n?printf\s*\(", "snprintf": r"\bs?n?printf\s*\(", "strcat": r"\bstrn?cat\s*\(",
    "std_format": r"std::format\s*\(", "ostringstream": r"stringstream\b", "fmt_sprintf": r"fmt\.Sprintf\s*\(",
    "strings_builder": r"strings\.Builder", "format_method": r"\.format\s*\(", "percent_format": r"""["')]\s*%\s*[\w(]""",
    "concatenation": r"""["'`]\s*\+|\+\s*["'`]""", "string_concatenation": r"""["'`]\s*\+|\+\s*["'`]""",
    "join_args": r"\.join\s*\(|strings\.Join", "strings_join": r"strings\.Join\s*\(",
}



def added_lines(code, fixed):
    a, b = code.split("\n"), fixed.split("\n")
    return "\n".join(l for t, _, _, j1, j2 in difflib.SequenceMatcher(None, a, b, autojunk=False).get_opcodes() if t != "equal" for l in b[j1:j2])


def fix_and_style_problems(r, code, fixed):
    out = []
    f = strip_comments(added_lines(code, fixed), r["language"]) if fixed else ""
    if f and r["fix_type"] in FIX:
        ok, msg = FIX[r["fix_type"]]
        if not ok(f):
            out.append(("warning", msg))
    body = strip_comments(code, r["language"])
    if r["label"] == "1":
        style = r["build_style"]
        found = bool(fstrings(body)) if style == "f_string" else (re.search(BUILD[style], body) if style in BUILD else True)
        if not found:
            out.append(("warning", f"build_style is {style}, but the code does not build the value that way"))
    return out


# ---------- 6. the library named in cwe_detail is used ----------

DETAIL = {
    "sqlite3_c": r"sqlite3_\w+\s*\(", "libpq": r"\bPQ\w+\s*\(", "mysql_c": r"\bmysql_\w+\s*\(", "mysql_connector_cpp": r"sql::|prepareStatement|createStatement",
    "qt_qsqlquery": r"QSqlQuery", "database_sql": r"\.(Query|QueryRow|Exec|Prepare)\w*\s*\(", "gorm_raw": r"\.(Raw|Exec|Where|Find|First)\s*\(", "sqlx": r"sqlx|\.(Select|Get|Queryx|NamedExec)\s*\(",
    "mysql_connector": r"\.execute\s*\(", "sqlite3": r"\.execute\w*\s*\(", "django_raw": r"\.raw\s*\(|\.execute\s*\(", "psycopg2": r"\.execute\s*\(",
    "sqlalchemy_text": r"\btext\s*\(|\.execute\s*\(",
    "subprocess": r"subprocess\.\w+\s*\(|create_subprocess_\w+|\bPopen\s*\(|\b(run|call|check_output|check_call)\s*\(", "os_system": r"os\.system\s*\(", "os_popen": r"os\.popen\s*\(",
    "system": r"\bsystem\s*\(", "popen": r"\bpopen\s*\(", "execvp": r"\bexecv?p?\w*\s*\(", "execl_shell": r"\bexecl\w*\s*\(",
    "qprocess": r"QProcess", "boost_process": r"bp::|boost::process", "exec_command": r"exec\.Command", "exec_command_sh": r"exec\.Command",
}


def detail_problems(r, code):
    d = r["cwe_detail"]
    if r["case_type"] == "no_code" or d not in DETAIL:
        return []
    if not re.search(DETAIL[d], strip_comments(code, r["language"])):
        return [("warning", f"cwe_detail is {d}, but the code never calls it (a call only inside a comment does not count)")]
    return []


def review_problems(r, code, fixed, vl):
    """All the checks above for one row."""
    out = []
    if r["label"] == "1":
        out += vulnerable_line_problems(r, code, vl)
    out += placeholder_problems(r, code)
    if fixed:
        out += [(lvl, "fixed_code: " + m) for lvl, m in placeholder_problems(r, fixed) + header_problems(r, fixed)]
    out += header_problems(r, code)
    out += pattern_problems(r, code)
    out += fix_and_style_problems(r, code, fixed)
    out += detail_problems(r, code)
    return out
