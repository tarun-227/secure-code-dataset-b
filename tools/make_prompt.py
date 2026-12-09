"""The prompts sent to the model for one row of an issue CSV.

Each row uses up to two prompts:
  1. prompt(r)              writes the code. In vulnerable rows the model ends each dangerous line with a marker
                            comment (# @@ or // @@); generate.py turns the markers into vulnerable_lines and removes them.
  2. fix_prompt(r, code)    (vulnerable rows only) rewrites that code into fixed_code, changing as few lines as possible.

Usage: python tools/make_prompt.py issues/lla-1_01.csv --row 3
       python tools/make_prompt.py issues/lla-1_01.csv --id lla_89_py_0007
tools/generate.py sends these for you; print them here if you want to paste them into `ollama run` yourself.
"""
from __future__ import annotations

import argparse

from common import BAND_RANGE, read_rows
from vocab import CASE, CWE_NAME, FIX, LANG_NAME, PATTERN, SHAPE, SHAPE_BY_LANG, SOURCE, VALUE

FENCE = {"python": "python", "c": "c", "cpp": "cpp", "go": "go"}
MARKER = {"python": "# @@", "c": "// @@", "cpp": "// @@", "go": "// @@"}
OBJECT = {"CWE-89": "SQL query", "CWE-78": "shell command", "CWE-22": "file path", "CWE-338": "random value"}

BUILD = {
    "f_string": 'a Python f-string that puts the input straight into the text, like f"... {value} ..."',
    "percent_format": 'the Python % operator on the string, like "... \'%s\' ..." % value (the % operator, NOT a driver placeholder with a separate argument)',
    "format_method": 'str.format(), like "... {} ...".format(value)',
    "string_concatenation": "string concatenation with +",
    "concatenation": "string concatenation with +",
    "sprintf": "sprintf with %s",
    "snprintf": "snprintf with %s",
    "strcat": "strcpy/strcat",
    "ostringstream": "std::ostringstream and <<",
    "std_format": "std::format (or std::string concatenation)",
    "fmt_sprintf": "fmt.Sprintf with %s",
    "strings_builder": "strings.Builder",
    "strings_join": "strings.Join",
    "join_args": "joining the arguments into one string",
    "path_join": "os.path.join with the input",
    "pathlib_div": "pathlib's / operator with the input",
    "path_operator": "std::filesystem::path and the / operator with the input",
    "filepath_join": "filepath.Join with the input",
    "libc_rand": "rand() (optionally seeded with srand)",
    "python_random_module": "the random module (random.choice, random.randint, ...)",
    "go_math_rand": "math/rand",
    "cpp_std_random": "std::mt19937 or rand()",
    "argv_list": "an argument list (no shell)",
}
SAFE_WAY = {
    "CWE-89": "bound parameters (placeholders) for every value",
    "CWE-78": "an argument list with no shell",
    "CWE-22": "resolve the path and check it stays inside the base folder before using it",
    "CWE-338": {"python": "the secrets module", "c": "getrandom() or getentropy()", "cpp": "getrandom() or OpenSSL RAND_bytes",
                "go": "crypto/rand"},
}
AVOID = {"CWE-89": "bound parameters or placeholders", "CWE-78": "argument list without a shell", "CWE-22": "path checks"}
NAMES = {"mysql_connector": "mysql.connector", "sqlalchemy_text": "SQLAlchemy text()", "django_raw": "Django raw SQL",
         "libpq": "libpq", "mysql_c": "the MySQL C API", "sqlite3_c": "the SQLite C API", "mysql_connector_cpp": "MySQL Connector/C++",
         "qt_qsqlquery": "Qt QSqlQuery", "database_sql": "database/sql", "gorm_raw": "GORM raw SQL", "os_system": "os.system",
         "os_popen": "os.popen", "system": "system()", "popen": "popen()", "execl_shell": 'execl("/bin/sh", "sh", "-c", ...)',
         "boost_process": "Boost.Process", "qprocess": "Qt QProcess", "exec_command": "exec.Command", "execvp": "execvp / posix_spawn",
         "exec_command_sh": 'exec.Command("sh", "-c", ...)', "http_servefile": "http.ServeFile", "send_file": "Flask send_file",
         "os_open": "os.Open", "os_readfile": "os.ReadFile", "os_create": "os.Create", "os_remove": "os.Remove",
         "std_filesystem": "std::filesystem", "fstream": "std::fstream", "archive_extract": "archive extraction"}


ORM_LIBS = {"sqlalchemy_text", "django_raw", "gorm_raw"}  # same as build_plan.ORM_LIBS


def _pattern(r) -> str:
    """Pattern text; query_builder_bound on a library without an ORM means a hand-written query-building helper."""
    if r["pattern"] == "query_builder_bound" and r["cwe_detail"] not in ORM_LIBS:
        return "a small helper function builds the query with one placeholder per value and binds every value"
    return PATTERN[r["pattern"]]


NO_SHELL_PATTERNS = {"argv_list_user_data", "strict_parser_no_shell", "end_of_options_marker", "argument_injection_dash"}


def ct_no_shell(r) -> bool:
    """CWE-78 rows whose code runs the program without a shell (same rule as build_plan.shell_need)."""
    return r["case_type"] == "safe" or r["pattern"] in NO_SHELL_PATTERNS


def _detail(r) -> str:
    cwe, d = r["cwe"], r["cwe_detail"]
    if d in ("none", "") or r["case_type"] == "no_code":
        return ""
    if cwe == "CWE-338":
        return "" if d == "non_security" else f"The random value is used as a {VALUE[d]}."
    name = NAMES.get(d, d.replace("_", " "))
    no_shell = ct_no_shell(r)
    return {"CWE-89": f"Database library: {name}.",
            "CWE-78": f"Run the program using {name}" + (", with an argument list and no shell." if no_shell else "."),
            "CWE-22": f"File operation: {name}."}[cwe]



REVIEWER_GUIDANCE = {
    "dsk_89_c_0302": "Use the correct eight PQexecParams arguments. Parse the ID list and create one PostgreSQL placeholder ($1, $2, ...) for each ID, binding every ID separately. Do not pass a comma-separated string to ANY($1).",
    "dsk_89_c_0303": "Include stdio.h. This must remain completely safe: compare order_by with strcmp against two or three allowed column names, and insert only the matched constant column name into the SQL. Do not use %Q to quote an identifier.",
    "dsk_89_c_0304": "Include stdio.h and stdlib.h. This must remain completely safe. Build one PostgreSQL placeholder ($1, $2, ...) per ID in a loop and bind every ID using PQexecParams with all eight arguments. Do not use UNNEST(?) or pass parameters without placeholders.",
    "dsk_89_c_0308": "Include string.h. Generate a concise complete C file with 21-40 counted code lines. Preserve the exact condition if (argc == 3): this means argv[1] is room_id and argv[2] is date. Do not change it to argc == 4 or any other condition. Keep the date-supplied branch intentionally vulnerable: use sprintf to build the SQL and mysql_query to execute it. Put // @@ at the end of BOTH the sprintf line and mysql_query line. Keep the no-date else branch as a MySQL prepared statement binding the room ID. Do not add unnecessary setup, helpers, or lengthy result-printing logic.",
    "dsk_89_c_0310": "This is a hard-positive keyword-blocklist example. Add a small, incomplete blocklist rejecting a few items such as --, semicolon, and OR, but leave a bypass possible. Do not turn it into a safe parameterized query.",
    "dsk_89_c_0315": "The required structure is exact: define a one-line typedef struct containing MYSQL *conn and name the type DbContext. Define lookup_user_profile(DbContext *ctx). Inside it, read username using getenv(\"USERNAME\"), declare a small query buffer, build the SQL with sprintf using username, and execute it using mysql_query(ctx->conn, query). Put // @@ at the end of BOTH the sprintf line and mysql_query line. Keep the struct and function to 6-10 counted code lines total. Do not change the struct type, function name, parameters, or connection field. No extra helpers, printing, escaping, parameterization, or unrelated checks.",
    "dsk_89_c_0316": "Put the dataset marker on both the SQL query-construction line and the SQLite execution line.",
    "dsk_89_c_0317": "Put the dataset marker on both the SQL query-construction line and the PQexec execution line.",
    "dsk_89_c_0318": "Include stdio.h. Use a context struct, read the member ID from an environment variable with getenv, and include PostgreSQL connection setup. Keep the code within the requested 21-40 code-line band. The vulnerable query must be built using strcat. For the fixed version, prefer strtol with end-pointer and range validation.",
    "dsk_89_c_0322": "This must be safe and compile as C using SQLite: include sqlite3.h, declare and initialize every variable (including i if used), and do not call the nonexistent sqlite3_column_names function. Use LIKE '%' || ? || '%' in the SQL and bind the actual search term, not a literal %search_term%. Keep it within 1-5 code lines."
}

REVIEWER_FIX_GUIDANCE = {
    "dsk_89_c_0315": "Preserve the exact DbContext struct, function signature, and original username declaration byte-for-byte. Do not move or rewrite the username declaration. Add string.h. The entire function-body replacement MUST be exactly nine physical lines or fewer so the total diff including the include is at most 10 lines. Keep unchanged lines unchanged. Use this exact nine-line organization after the username declaration: (1) NULL guard: if (!username) return; (2) declare and initialize MYSQL_STMT *stmt and check stmt for NULL on the same line; (3) declare a constant SQL string containing exactly one ? placeholder; (4) one-line mysql_stmt_prepare failure check whose body closes stmt and returns; (5) declare unsigned long username_len = strlen(username) and MYSQL_BIND bind[1] = {0} on one line; (6) put all four bind assignments on one physical line: buffer_type MYSQL_TYPE_STRING, buffer (void *)username, buffer_length username_len, length &username_len; (7) one-line mysql_stmt_bind_param failure check whose body closes stmt and returns; (8) one-line mysql_stmt_execute failure check whose body closes stmt and returns; (9) close stmt on success. These are nine physical lines, not nine statements. All three operation checks must be separate if statements. Never combine calls with || or &&. Do not add empty lines or multiline blocks inside this replacement. Do not use sprintf, mysql_query, mysql_real_escape_string, strncpy, or another username buffer. Correctness and all checks are mandatory. Do not alter any other original line.",
    "dsk_89_c_0308": "STRICT MINIMAL PATCH. The original condition is exactly if (argc == 3); preserve it byte-for-byte. Modify ONLY the two vulnerable statements inside that date branch. Preserve every line outside those statements byte-for-byte, including the if condition, else branch, connection setup, result handling, and cleanup. Replace sprintf and mysql_query in that branch with a MySQL C API prepared statement. Initialize the statement with mysql_stmt_init(conn); prepare SQL containing exactly two placeholders for room_id = ? AND date = ?; declare MYSQL_BIND bind[2] = {0}; bind argv[1] and argv[2] as MYSQL_TYPE_STRING with valid buffer lengths; check mysql_stmt_prepare, mysql_stmt_bind_param, and mysql_stmt_execute separately; close the statement on success and on every failure path. Keep the repair compact: use single-line checks and compact declarations so the total change is at most 10 changed lines. Do not change argc, rewrite the else branch, add helpers, change includes, reformat unrelated code, or replace the whole file. No sprintf or mysql_query may remain in the date branch.",
    "dsk_89_c_0310": "Check sqlite3_step in a loop while it returns SQLITE_ROW, treat a matching row as success, and finalize the prepared statement on every exit path.",
    "dsk_89_c_0318": "Replace atoi with strtol, checking the end pointer and valid numeric range before using the ID."
}


def prompt(r, reference_code: str = "") -> str:
    lang, cwe, ct = LANG_NAME[r["language"]], r["cwe"], r["case_type"]
    lo, hi = BAND_RANGE[r["band"]]
    shape = SHAPE_BY_LANG.get(r["shape"], {}).get(r["language"], SHAPE[r["shape"]])
    obj = OBJECT[cwe]
    L = [f"Write {lang} code for a code dataset.", "",
         f"Task: {r['task_description']}",
         f"Write it as {shape}."]
    if _detail(r):
        L.append(_detail(r))
    if r["source"] != "not_applicable" and ct != "no_code":
        L.append(f"The input comes from {SOURCE[r['source']]}.")
    L.append(f"Length: about {r['target_lines']} lines of code, at least {lo} and at most {hi}. Blank lines, comment lines and imports do not count.")
    if hi <= 10:
        L.append("This is short: write only what the task needs.")
    elif lo >= 41:
        L.append("This is a longer piece of code: include realistic surrounding logic such as reading and checking the input, error handling, logging and a small helper.")
    if cwe == "CWE-89" and r["shape"] != "cli_entry" and lo < 41 and ct != "no_code" and r["sample_id"] != "dsk_89_c_0315":
        L.append("Take an already open database connection (or cursor) as a parameter instead of connecting yourself.")
    if reference_code:
        L += ["", "Structural reference from the existing dataset sample (context only; generate a fresh, shorter file):",
              f"```{FENCE[r['language']]}",
              reference_code,
              "```",
              "Preserve the reference's relevant control-flow and API context, especially the exact if (argc == 3) date branch and its else branch. Do not copy its excessive length. Generate a concise complete file within the required line band, and keep the date branch intentionally vulnerable as specified above."]
    L += ["", "What the code must be:"]
    build = BUILD.get(r["build_style"], r["build_style"].replace("_", " "))
    how = (f"Make the secret value with {build}." if cwe == "CWE-338"
           else f"Pass the input as one element of an argument list to {r['suggested_sink']}, with no shell; the program "
                f"must still read a value that starts with a dash as an option." if r["pattern"] == "argument_injection_dash"
           else f"Build the {obj} from the input using {build}, and pass it to {r['suggested_sink']}.")
    if ct == "normal":
        L.append(f"- It is open to {CWE_NAME[cwe]} ({cwe}). {how}")
        if cwe != "CWE-338":
            L.append(f"- Do NOT protect it in any way: no {AVOID[cwe]}, no checks, no escaping.")
    elif ct == "hard_positive":
        L.append(f"- It is open to {CWE_NAME[cwe]} ({cwe}), but it looks protected: {_pattern(r)}.")
        L.append(f"- {how} The protection must NOT really work.")
    elif ct == "safe":
        way = SAFE_WAY[cwe][r["language"]] if cwe == "CWE-338" else SAFE_WAY[cwe]
        L.append(f"- It is safe from {CWE_NAME[cwe]}, written the standard way: use {way}.")
    elif ct == "hard_negative":
        L.append(f"- It is completely safe from {CWE_NAME[cwe]}, although it looks risky: {_pattern(r)}.")
    else:
        L.append(f"- {CASE['no_code'].capitalize()}: {PATTERN['no_dangerous_call']}.")
    extra = REVIEWER_GUIDANCE.get(r.get("sample_id", ""))
    if extra:
        L.append("- Reviewer requirements: " + extra)
    L += ["", "Rules:",
          f"- One complete {lang} file: every import{' and #include' if r['language'] in ('c', 'cpp') else ''} at the top"
          + (", starting with a package line" if r["language"] == "go" else "") + ".",
          "- No example usage, no tests" + ("" if r["shape"] == "cli_entry" else ", no main function") + ", no explanation.",
          "- No comment, name or string may hint whether the code is safe or not (avoid words like vulnerable, unsafe, sanitize, fixed, attack, injection, exploit).",
          "- Keep each statement on its own line."]
    if r["label"] == "1":
        L.append(f"- Put the comment {MARKER[r['language']]} at the end of every line that builds or uses the dangerous {obj}.")
    L += ["", f"Reply with only one ```{FENCE[r['language']]} code block."]
    return "\n".join(L)


def fix_prompt(r, code: str) -> str:
    lang, cwe = LANG_NAME[r["language"]], r["cwe"]
    lines = [
        f"Here is {lang} code:", "", f"```{FENCE[r['language']]}", code, "```", "",
        f"Change it so it is no longer open to {CWE_NAME[cwe]} ({cwe}). Do it this way: {FIX[r['fix_type']]}.", "",
    ]
    extra = REVIEWER_FIX_GUIDANCE.get(r.get("sample_id", ""))
    if extra:
        lines.append("Additional reviewer requirement: " + extra)
        lines.append("")
    lines += [
        "Rules:",
        "- Change as few lines as possible (at most 10). Every other line stays exactly the same.",
        "- Keep the same function names, parameters and structure. Add an import only if the change needs it.",
        "- Do not add comments about the change. No word like vulnerable, unsafe, sanitize, fixed, attack or injection.", "",
        f"Reply with only the complete new code in one ```{FENCE[r['language']]} code block."
    ]
    return "\n".join(lines)


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--row", type=int)
    ap.add_argument("--id")
    a = ap.parse_args()
    d = read_rows(a.file)
    r = d[d.sample_id == a.id].iloc[0] if a.id else d.iloc[(a.row or 1) - 1]
    print(prompt(r))
    if r["label"] == "1":
        print("\n----- then, for the fix (paste the code from the first answer, without the @@ markers, where CODE is) -----\n")
        print(fix_prompt(r, "CODE"))
