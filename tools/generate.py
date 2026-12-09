"""Ask your local Ollama model for every row of an issue CSV and write a checked first draft.

For each row:
  1. the model writes the code (prompt from make_prompt.prompt);
  2. for vulnerable rows, a second prompt asks it to fix that code (make_prompt.fix_prompt);
  3. every answer is checked automatically (parses/compiles, imports present, length inside the band, no give-away
     words, case type plausible, fix small) and asked again, up to 3 times, until it passes;
  4. vulnerable_lines comes from the model's '@@' line markers, which are then removed.
If a row still has problems after 3 tries, the best try is kept and its problems are written into `notes`
starting with "AUTO-CHECK:". Fix those by hand or run the row again with --only.

The draft is a starting point: read every row yourself before you commit.

Usage: python tools/generate.py issues/lla-1_01.csv            -> submissions/lla-1_01.csv
       python tools/generate.py issues/lla-1_01.csv --only 3   (redo row 3 only)
Needs Ollama running (ollama serve) and the row's model pulled (ollama pull <generator>).
"""
from __future__ import annotations

import argparse
import difflib
import json
import re
import urllib.request
from pathlib import Path

from checks import extract_code, give_away, label_problems, syntax_problems, take_markers
from common import BAND_RANGE, code_lines, ROOT, numbered, read_rows, write_rows
from make_prompt import fix_prompt, prompt

URL = "http://localhost:11434/api/generate"
TRIES = 3


def ask(model: str, text: str, temperature: float) -> str:
    body = json.dumps({"model": model, "prompt": text, "stream": False,
                       "options": {"temperature": temperature, "num_ctx": 8192, "num_predict": 3000}}).encode()
    req = urllib.request.Request(URL, body, {"Content-Type": "application/json"})
    with urllib.request.urlopen(req, timeout=900) as res:
        return json.loads(res.read())["response"]


def changed_lines(a: str, b: str) -> int:
    ops = difflib.SequenceMatcher(None, a.split("\n"), b.split("\n"), autojunk=False).get_opcodes()
    return sum(max(i2 - i1, j2 - j1) for t, i1, i2, j1, j2 in ops if t != "equal")


def diff_lines(a: str, b: str):
    """Lines of a that the fix replaced or deleted (fallback when the model gave no markers)."""
    ops = difflib.SequenceMatcher(None, a.split("\n"), b.split("\n"), autojunk=False).get_opcodes()
    return [i + 1 for t, i1, i2, _, _ in ops if t in ("replace", "delete") for i in range(i1, i2) if a.split("\n")[i].strip()]



def reviewer_libpq_problems(r, code):
    if r["sample_id"] not in {"dsk_89_c_0302", "dsk_89_c_0304"}:
        return []

    problems = []
    calls = list(re.finditer(r"\bPQexecParams\s*\(", code))
    if not calls:
        return ["reviewer requires PQexecParams with eight arguments"]

    for call in calls:
        start = call.end()
        depth = 1
        quote = None
        escaped = False
        commas = 0
        args = 1
        for ch in code[start:]:
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
                continue
            if ch in ("'", '"'):
                quote = ch
            elif ch == "(":
                depth += 1
            elif ch == ")":
                depth -= 1
                if depth == 0:
                    break
            elif ch == "," and depth == 1:
                commas += 1
                args += 1
        if depth != 0 or args != 8:
            problems.append("PQexecParams must have exactly eight arguments")
            break

    if re.search(r"\bANY\s*\(\s*\$1\s*\)", code, re.I):
        problems.append("do not pass a comma-separated ID list to ANY($1)")
    if not re.search(r"\$1\b", code):
        problems.append("SQL must contain PostgreSQL placeholders beginning with $1")
    if not re.search(r"\b(snprintf|sprintf)\s*\(", code):
        problems.append("build the SQL with one generated PostgreSQL placeholder per ID")
    if not re.search(r"\bPQexecParams\s*\([^;]*,\s*(?!NULL\s*,)(?:\w+)", code, re.S):
        problems.append("PQexecParams must receive actual parameter values, not NULL")
    if re.search(r"\bstd::string\b|\(std::string\)", code):
        problems.append("C sample must not use C++ std::string or C++ casts")
    if re.search(r"\bfor\s*\([^)]*\)[\s\S]{0,250}\$1", code) and not re.search(r"\$%d", code):
        problems.append("do not repeat the literal $1 in a loop; generate sequential placeholders")
    if not re.search(r"\$%d", code):
        problems.append("generate numbered placeholders dynamically using a $%d format")
    if not re.search(r"\b(strtok_r?|strsep)\s*\(", code):
        problems.append("split the supplied ID list into individual IDs")
    if not re.search(r"\bparamValues\b", code):
        problems.append("store individual ID values in a parameter-values array")
    if re.search(r"\bargc\s*-\s*3\b", code):
        problems.append("do not derive the ID count from argc - 3; parse the supplied ID list")
    return problems


def code_problems(r, code, marks):
    p = syntax_problems(code, r["language"])
    n = code_lines(code, r["language"])
    lo, hi = BAND_RANGE[r["band"]]
    if n > hi:
        p.append(f"{n} lines of code, but it must be {lo}-{hi} (make it shorter: leave out setup, printing and extras)")
    elif n < lo:
        p.append(f"{n} lines of code, but it must be {lo}-{hi} (make it longer with realistic input checks, error handling, logging or a helper)")
    if give_away(code):
        p.append(f"contains the give-away word '{give_away(code)}'")
    p += label_problems(r, code)
    p += reviewer_libpq_problems(r, code)
    if r["label"] == "1" and not marks:
        p.append("no line was marked with the @@ comment")
    return p



def reviewer_0315_fix_problems(r, fixed):
    if r["sample_id"] != "dsk_89_c_0315":
        return []
    problems = []
    required = {
        "mysql_stmt_init": r"\bmysql_stmt_init\s*\(",
        "mysql_stmt_prepare": r"\bmysql_stmt_prepare\s*\(",
        "mysql_stmt_bind_param": r"\bmysql_stmt_bind_param\s*\(",
        "mysql_stmt_execute": r"\bmysql_stmt_execute\s*\(",
        "mysql_stmt_close": r"\bmysql_stmt_close\s*\(",
        "MYSQL_TYPE_STRING": r"\bMYSQL_TYPE_STRING\b",
    }
    for name, pattern in required.items():
        if not re.search(pattern, fixed):
            problems.append(f"0315 fixed_code is missing {name}")

    if re.search(r"\b(sprintf|mysql_query|mysql_real_escape_string)\s*\(", fixed):
        problems.append("0315 fixed_code must not use sprintf, mysql_query or mysql_real_escape_string")

    initialized = (
        re.search(r"MYSQL_BIND\s+\w+\s*\[[^]]+\]\s*=\s*\{\s*0\s*\}", fixed)
        or re.search(r"memset\s*\(\s*\w+\s*,\s*0\s*,", fixed)
    )
    if not initialized:
        problems.append("0315 MYSQL_BIND must be zero-initialized")

    if not re.search(r"\.buffer\s*=\s*\(?\s*(?:void|char)\s*\*?\s*\)?\s*username\b|\.buffer\s*=\s*username\b", fixed):
        problems.append("0315 MYSQL_BIND buffer must refer to username")

    length_match = re.search(r"\.length\s*=\s*&\s*(\w+)", fixed)
    if not length_match:
        problems.append("0315 MYSQL_BIND length must point to an unsigned long variable")
    else:
        length_name = re.escape(length_match.group(1))
        if not re.search(r"\bunsigned\s+long\s+" + length_name + r"\b", fixed):
            problems.append("0315 MYSQL_BIND length target must be declared unsigned long")
        if not re.search(
            r"\b" + length_name +
            r"\s*=\s*(?:\(\s*unsigned\s+long\s*\)\s*)?strlen\s*\(\s*username\s*\)",
            fixed
        ):
            problems.append("0315 length variable must contain strlen(username)")

    init_match = re.search(r"\b(\w+)\s*=\s*mysql_stmt_init\s*\(", fixed)
    init_checked = bool(
        init_match and re.search(
            r"\bif\s*\(\s*(?:!\s*" + re.escape(init_match.group(1)) +
            r"\s*|" + re.escape(init_match.group(1)) +
            r"\s*==\s*NULL)\s*\)",
            fixed[init_match.end():]
        )
    )
    if not init_checked:
        problems.append("0315 must check mysql_stmt_init failure")
    if not re.search(r"\bif\s*\([^)]*mysql_stmt_(?:prepare|bind_param|execute)", fixed):
        problems.append("0315 must check prepared-statement operation results")

    return problems


def reviewer_0308_fix_problems(r, code, fixed):
    if r["sample_id"] != "dsk_89_c_0308":
        return []

    problems = []
    pattern = r"if\s*\(\s*argc\s*==\s*3\s*\)\s*\{"
    original = re.search(pattern, code)
    repaired = re.search(pattern, fixed)

    if not original or not repaired:
        return ["0308 must preserve the if (argc == 3) date branch"]

    def block_parts(source, match):
        opening = source.find("{", match.start())
        depth = 0
        quote = None
        escaped = False
        for i in range(opening, len(source)):
            ch = source[i]
            if quote:
                if escaped:
                    escaped = False
                elif ch == "\\":
                    escaped = True
                elif ch == quote:
                    quote = None
                continue
            if ch in ("'", '"'):
                quote = ch
            elif ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return source[:opening + 1], source[opening + 1:i], source[i:]
        return None

    old_parts = block_parts(code, original)
    new_parts = block_parts(fixed, repaired)
    if not old_parts or not new_parts:
        return ["0308 date branch braces are unbalanced"]

    if old_parts[0] != new_parts[0] or old_parts[2] != new_parts[2]:
        problems.append("0308 must leave every line outside the date branch unchanged")

    branch = new_parts[1]
    if re.search(r"\b(sprintf|mysql_query)\s*\(", branch):
        problems.append("0308 date branch must not use sprintf or mysql_query")
    if not re.search(r"\bmysql_stmt_init\s*\(\s*conn\s*\)", branch):
        problems.append("0308 date branch must initialize a MySQL statement")
    prepare = re.search(r"\bmysql_stmt_prepare\s*\(\s*\w+\s*,\s*(['\"])(.*?)\1\s*,", branch, re.S)
    if not prepare or prepare.group(2).count("?") != 2:
        problems.append("0308 must prepare SQL with exactly two parameter placeholders")
    if not re.search(r"\bMYSQL_BIND\s+\w+\s*\[\s*2\s*\]", branch):
        problems.append("0308 must declare two MYSQL_BIND parameters")
    if not re.search(r"\.buffer\s*=\s*(?:\(void\s*\*\)\s*)?argv\s*\[\s*1\s*\]", branch):
        problems.append("0308 first parameter must bind argv[1] (room ID)")
    if not re.search(r"\.buffer\s*=\s*(?:\(void\s*\*\)\s*)?argv\s*\[\s*2\s*\]", branch):
        problems.append("0308 second parameter must bind argv[2] (date)")
    if len(re.findall(r"\.buffer_type\s*=\s*MYSQL_TYPE_STRING", branch)) < 2:
        problems.append("0308 both parameters must use MYSQL_TYPE_STRING")
    for call in ("mysql_stmt_prepare", "mysql_stmt_bind_param", "mysql_stmt_execute"):
        if not re.search(r"\bif\s*\([^)]*\b" + call + r"\s*\(", branch, re.S):
            problems.append("0308 must check " + call + " failure")
    if not re.search(r"\bmysql_stmt_close\s*\(", branch):
        problems.append("0308 must close the statement")
    if not re.search(r"\bmysql_stmt_store_result\s*\(", branch):
        problems.append("0308 must store the statement result")

    return problems


def fix_problems(r, code, fixed):
    p = syntax_problems(fixed, r["language"])
    if fixed.split() == code.split():
        p.append("fixed_code is the same as code")
    elif changed_lines(code, fixed) > 10:
        p.append(f"fixed_code changes {changed_lines(code, fixed)} lines (at most 10)")
    if give_away(fixed):
        p.append(f"fixed_code contains the give-away word '{give_away(fixed)}'")
    p += label_problems(r, code, fixed)[len(label_problems(r, code)):]
    p += reviewer_0315_fix_problems(r, fixed)
    p += reviewer_0308_fix_problems(r, code, fixed)
    return p


def again(text, probs):
    if not probs:
        return text
    return text + "\n\nYour previous answer had these problems. Write it again and fix them:\n" + "\n".join("- " + p for p in probs)


def score(probs):
    """Fewer problems first; among equals, the length closest to the band."""
    off = 0
    for p in probs:
        m = re.match(r"(\d+) lines of code, but it must be (\d+)-(\d+)", p)
        if m:
            n, lo, hi = map(int, m.groups())
            off += lo - n if n < lo else n - hi
    return (len(probs), off)


def best_of(make, check, label):
    """Ask up to TRIES times, telling the model what was wrong; return the first clean answer, else the one with the fewest problems."""
    best, probs = None, []
    for t in range(TRIES):
        ans = make(0.4 if t == 0 else 0.7, probs)
        probs = check(ans)
        if best is None or score(probs) < score(best[1]):
            best = (ans, probs)
        if not probs:
            break
        print(f"  {label} try {t + 1}: " + "; ".join(probs))
    return best


def do_row(r):
    model = r["generator"]
    reference_code = ""

    def make_code(temp, probs):
        return take_markers(extract_code(ask(model, again(prompt(r, reference_code), probs), temp)))

    (code, marks), probs = best_of(make_code, lambda a: code_problems(r, *a), "code")
    fixed, vlines = "", []
    if r["label"] == "1":
        fixed, fprobs = best_of(lambda temp, pr: take_markers(extract_code(ask(model, again(fix_prompt(r, code), pr), temp)))[0],
                                lambda f: fix_problems(r, code, f), "fix")
        probs += fprobs
        vlines = marks or diff_lines(code, fixed)
        if not marks and vlines:
            probs.append("vulnerable_lines guessed from the fix; check them")
    return code, fixed, vlines, probs


def repair_existing(r, code):
    model = r["generator"]
    fixed, probs = best_of(
        lambda temp, pr: take_markers(extract_code(
            ask(model, again(fix_prompt(r, code), pr), temp)
        ))[0],
        lambda f: fix_problems(r, code, f),
        "repair",
    )
    return fixed, probs


if __name__ == "__main__":
    ap = argparse.ArgumentParser()
    ap.add_argument("file")
    ap.add_argument("--only", type=int, help="regenerate one row number (1-based)")
    ap.add_argument("--repair-only", action="store_true", help="repair existing code without regenerating it")
    a = ap.parse_args()
    src = read_rows(a.file)
    out_path = ROOT / "submissions" / Path(a.file).name
    out_path.parent.mkdir(exist_ok=True)
    d = read_rows(out_path) if out_path.exists() else src.copy()
    for i, r in src.iterrows():
        if a.only and i + 1 != a.only:
            continue
        if not a.repair_only and not a.only and d.at[i, "code"]:
            continue
        if a.repair_only:
            if r.label != "1" or not str(d.at[i, "code"]).strip():
                continue
            code = d.at[i, "code"]
            print(f"repair-only row {i + 1}/{len(src)} {r.sample_id} ...", flush=True)
            try:
                fixed, probs = repair_existing(r, code)
            except Exception as e:
                print("  failed:", e)
                continue
            d.at[i, "fixed_code"] = fixed
            old = [x for x in str(d.at[i, "notes"]).split(" | ") if x and not x.startswith("AUTO-CHECK:")]
            d.at[i, "notes"] = " | ".join(old + (["AUTO-CHECK: " + "; ".join(probs)] if probs else []))
            print(f"   fix changes {changed_lines(code, fixed)} lines")
            print("   " + ("AUTO-CHECK problems: " + "; ".join(probs) if probs else "auto-checks passed"))
            write_rows(d, out_path)
            continue

        print(f"row {i + 1}/{len(src)} {r.sample_id} ({r.case_type}) ...", flush=True)
        try:
            code, fixed, vlines, probs = do_row(r)
        except Exception as e:
            print("  failed:", e)
            continue
        d.at[i, "code"], d.at[i, "fixed_code"] = code, fixed
        d.at[i, "vulnerable_lines"] = json.dumps(vlines) if r.label == "1" else ""
        old = [x for x in str(d.at[i, "notes"]).split(" | ") if x and not x.startswith("AUTO-CHECK:")]
        d.at[i, "notes"] = " | ".join(old + (["AUTO-CHECK: " + "; ".join(probs)] if probs else []))
        print("\n".join(("  >" if n in vlines else "   ") + line for n, line in enumerate(numbered(code).split("\n"), 1)))
        if fixed:
            print(f"   fix changes {changed_lines(code, fixed)} lines; vulnerable_lines = {vlines}")
        print("   " + ("AUTO-CHECK problems: " + "; ".join(probs) if probs else "auto-checks passed"))
        write_rows(d, out_path)
    print("wrote", out_path, "- now check every row (lines marked > are vulnerable_lines) and run tools/validate.py on it")
