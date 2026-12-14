#!/usr/bin/env python3
"""Generate the requirement -> test traceability matrix (Test Plan section 4).

Reads these and writes one Markdown file; nothing is edited by hand:

  * the requirement table of docs/requirements-analysis.md (ID, priority,
    primary verification method);
  * the annotations `// Verifies: R-020.1, R-020.7` in the Go tests, each on the
    doc comment of the test function it describes (Test Plan section 3);
  * the annotations `# Verifies: R-013` in the `expected` file of a case of the
    validator corpus (schema/examples/invalid/NN-name/): the case is a subtest
    of TestS1InvalidCases, so each case verifies its own requirements;
  * optionally the output of `go test -json` (--results, repeatable), for the
    result of each annotated test on the last run.

State of a requirement (Test Plan section 4):

  covered    at least one test annotated `Verifies:` passed
  partial    only tests annotated `Verifies-part:` passed: they show a part of the
             verification (typically the unit-test half of a requirement whose
             primary method is T-I or T-S); the requirement is not yet covered
  red        at least one annotated test failed (it fails the pipeline)
  uncovered  no annotated test, or none of them ran (skipped, not in the results)
  withdrawn  the requirement is listed in section 9 "Withdrawn requirements"

Exit status: 0 ok; 1 if a requirement is red, or an annotation is wrong (unknown
requirement, not on a test function); 2 on usage or input errors. `uncovered`
is only reported, unless --fail-on-uncovered-must-in-scope is given (the switch
that Test Plan section 4 turns on at M5).

Standard library only, so that it runs anywhere CI has Python.
"""

from __future__ import annotations

import argparse
import json
import re
import sys
from dataclasses import dataclass, field
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
RA = "docs/requirements-analysis.md"
PLAN = "docs/project-plan.md"

# Cases of the validator corpus (Test Plan suite S1): the `expected` file of
# case NN-name is annotated, and the case runs as the subtest
# TestS1InvalidCases/L1-VALID-0NN/NN-name of this package.
CASES_DIR = "schema/examples/invalid"
CASES_PACKAGE = "internal/validate"
CASES_TEST = "TestS1InvalidCases"

ID = r"R-\d{3}(?:\.\d+)?"
RA_ROW = re.compile(
    rf"^\|\s*\**(?P<id>{ID})\**\s*\|\s*(?P<scope>[GU])\s*\|\s*(?P<type>[FN])\s*\|"
    r"\s*(?P<pri>[MSC])\s*\|(?P<rest>.*)\|\s*$"
)
METHOD = re.compile(r"\*\*(T-[A-Z]|I|A)\*\*")
VERIFIES = re.compile(r"^\s*//\s*Verifies(?P<part>-part)?:\s*(?P<ids>.+?)\s*$")
FUNC = re.compile(r"^func\s+(?P<name>Test\w*)\s*\(")
IDS_IN_TEXT = re.compile(ID)


@dataclass
class Requirement:
    id: str
    scope: str
    pri: str
    method: str
    in_release: bool = False  # in the 0.1 scope of the project plan, section 2.2
    withdrawn: bool = False
    tests: list["TestRef"] = field(default_factory=list)


@dataclass(frozen=True)
class TestRef:
    package_dir: str  # directory of the test file, relative to the root, forward slashes
    name: str  # function name, or Func/sub/name for a subtest
    test_id: str = ""  # L1-VALID-007 for a corpus case
    part: bool = False  # annotated `Verifies-part:`

    def label(self) -> str:
        if self.test_id:
            return f"{self.test_id} ({self.name.rsplit('/', 1)[-1]})"
        return f"{self.package_dir}: {self.name}"


@dataclass
class Problem:
    where: str
    text: str


def read_requirements(ra_text: str) -> dict[str, Requirement]:
    """The requirement table, in document order."""
    reqs: dict[str, Requirement] = {}
    for line in ra_text.splitlines():
        m = RA_ROW.match(line)
        if not m:
            continue
        method = METHOD.search(m.group("rest").rsplit("|", 1)[-1])
        reqs[m.group("id")] = Requirement(
            id=m.group("id"),
            scope=m.group("scope"),
            pri=m.group("pri"),
            method=method.group(1) if method else "?",
        )
    return reqs


def withdrawn_ids(ra_text: str) -> set[str]:
    """Requirement IDs listed in section 9 (v1 IDs are not R- IDs and are ignored)."""
    m = re.search(r"^## 9\. Withdrawn requirements\n(.*?)(?=^## )", ra_text, re.S | re.M)
    if not m:
        return set()
    ids: set[str] = set()
    for line in m.group(1).splitlines():
        if line.startswith("|"):
            # first column only: the reason column mentions the requirements that replaced it
            ids.update(IDS_IN_TEXT.findall(line.strip().strip("|").split("|")[0]))
    return ids


def release_scope(plan_text: str, order: list[str]) -> set[str]:
    """The requirements in the 0.1 scope table (project plan 2.2); a range
    `R-014.1–R-014.5` covers the requirements between its ends in RA order."""
    m = re.search(r"^### 2\.2 .*?\n(.*?)(?=^### |^## )", plan_text, re.S | re.M)
    if not m:
        return set()
    found: set[str] = set()
    for line in m.group(1).splitlines():
        cells = [c.strip() for c in line.strip().strip("|").split("|")]
        if len(cells) < 3 or not line.startswith("|") or not IDS_IN_TEXT.search(cells[1]):
            continue
        cell = re.sub(r"\([^)]*\)", "", cells[1])
        for rng in re.finditer(rf"({ID})\s*[–-]\s*({ID})", cell):
            a, b = rng.group(1), rng.group(2)
            if a in order and b in order and order.index(a) <= order.index(b):
                found.update(order[order.index(a) : order.index(b) + 1])
        cell = re.sub(rf"({ID})\s*[–-]\s*({ID})", "", cell)
        found.update(IDS_IN_TEXT.findall(cell))
    return found


def scan_annotations(root: Path, known: set[str]) -> tuple[dict[str, list[TestRef]], list[Problem]]:
    """Find `// Verifies:` in *_test.go files. The annotation belongs to the
    test function that follows it in the same comment block."""
    by_req: dict[str, list[TestRef]] = {}
    problems: list[Problem] = []
    for path in sorted(root.rglob("*_test.go")):
        rel = path.relative_to(root)
        if any(part in {".git", "vendor", "node_modules", "site", ".site-src"} for part in rel.parts):
            continue
        lines = path.read_text(encoding="utf-8").splitlines()
        i = 0
        while i < len(lines):
            m = VERIFIES.match(lines[i])
            if not m:
                i += 1
                continue
            where = f"{rel}:{i + 1}"
            # The comment block continues until a line that is not a comment.
            j = i
            while j < len(lines) and lines[j].lstrip().startswith("//"):
                j += 1
            f = FUNC.match(lines[j]) if j < len(lines) else None
            ids = [t for t in re.split(r"[,\s]+", m.group("ids")) if t]
            if not f:
                problems.append(Problem(where, "a Verifies annotation must be in the comment block of a Test function"))
                i = j
                continue
            ref = TestRef(rel.parent.as_posix(), f.group("name"), part=bool(m.group("part")))
            for rid in ids:
                if not re.fullmatch(ID, rid):
                    problems.append(Problem(where, f"{rid!r} is not a requirement ID (R-NNN or R-NNN.M)"))
                elif rid not in known:
                    problems.append(Problem(where, f"{rid} is not in the requirements analysis"))
                else:
                    by_req.setdefault(rid, [])
                    if ref not in by_req[rid]:
                        by_req[rid].append(ref)
            i += 1  # the same block may hold a `Verifies:` and a `Verifies-part:` line
    return by_req, problems


def scan_cases(root: Path, known: set[str]) -> tuple[dict[str, list[TestRef]], list[Problem]]:
    """`# Verifies:` in the `expected` files of the invalid corpus."""
    by_req: dict[str, list[TestRef]] = {}
    problems: list[Problem] = []
    for path in sorted((root / CASES_DIR).glob("*/expected")):
        case = path.parent.name
        m = re.match(r"^(\d{2})-", case)
        if not m:
            problems.append(Problem(f"{CASES_DIR}/{case}", "a case directory is named NN-name"))
            continue
        test_id = f"L1-VALID-0{m.group(1)}"
        for n, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            v = re.match(r"^#\s*Verifies(-part)?:\s*(.+?)\s*$", line)
            if not v:
                continue
            ref = TestRef(CASES_PACKAGE, f"{CASES_TEST}/{test_id}/{case}", test_id, part=bool(v.group(1)))
            where = f"{CASES_DIR}/{case}/expected:{n}"
            for rid in [t for t in re.split(r"[,\s]+", v.group(2)) if t]:
                if not re.fullmatch(ID, rid):
                    problems.append(Problem(where, f"{rid!r} is not a requirement ID (R-NNN or R-NNN.M)"))
                elif rid not in known:
                    problems.append(Problem(where, f"{rid} is not in the requirements analysis"))
                else:
                    by_req.setdefault(rid, [])
                    if ref not in by_req[rid]:
                        by_req[rid].append(ref)
    return by_req, problems


def module_path(root: Path) -> str:
    for line in (root / "go.mod").read_text(encoding="utf-8").splitlines():
        if line.startswith("module "):
            return line.split(None, 1)[1].strip()
    raise SystemExit("go.mod has no module line")


def read_results(files: list[Path], module: str) -> dict[tuple[str, str], str]:
    """(package dir, test name, subtests as Func/sub) -> pass | fail | skip, from `go test -json`."""
    out: dict[tuple[str, str], str] = {}
    for f in files:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            line = line.strip()
            if not line.startswith("{"):
                continue
            try:
                ev = json.loads(line)
            except json.JSONDecodeError:
                raise SystemExit(f"{f}:{n}: not a go test -json line")
            test, action, pkg = ev.get("Test"), ev.get("Action"), ev.get("Package", "")
            if not test or action not in {"pass", "fail", "skip"}:
                continue
            d = pkg[len(module) :].lstrip("/") if pkg.startswith(module) else pkg
            key = (d or ".", test)
            # a failing run wins over an earlier pass (go test -count=2)
            if out.get(key) != "fail":
                out[key] = action
    return out


def classify(req: Requirement, results: dict[tuple[str, str], str] | None) -> tuple[str, list[tuple[TestRef, str]]]:
    if req.withdrawn:
        return "withdrawn", []
    shown: list[tuple[TestRef, str]] = []
    for t in req.tests:
        if results is None:
            shown.append((t, "not run"))
        else:
            shown.append((t, {"pass": "pass", "fail": "FAIL", "skip": "skipped"}.get(results.get((t.package_dir, t.name)), "not run")))
    if not shown:
        return "uncovered", shown
    verdicts = {v for _, v in shown}
    if "FAIL" in verdicts:
        return "red", shown
    passed = [t for t, v in shown if v == "pass" or results is None]
    if any(not t.part for t in passed):
        return "covered", shown
    if passed:
        return "partial", shown
    return "uncovered", shown


def render(reqs: dict[str, Requirement], results, problems: list[Problem], sources: str) -> tuple[str, dict[str, int], int]:
    rows = []
    counts = {"covered": 0, "partial": 0, "red": 0, "uncovered": 0, "withdrawn": 0}
    must_scope = must_scope_covered = 0
    for r in reqs.values():
        state, shown = classify(r, results)
        counts[state] += 1
        if r.in_release and r.pri == "M" and not r.withdrawn:
            must_scope += 1
            must_scope_covered += state == "covered"
        tests = "<br>".join(f"`{t.label()}` ({v}{', part' if t.part else ''})" for t, v in shown) or "—"
        rows.append((r, state, tests))
    uncovered_must_scope = must_scope - must_scope_covered
    out = [
        "# Traceability matrix",
        "",
        "<!-- Generated by scripts/traceability.py; do not edit (Test Plan section 4). -->",
        "",
        f"Sources: {sources}.",
    ]
    if results is None:
        out += ["", "> **No test results were given:** annotated tests are listed as `not run` and counted as covered. The CI job always gives them."]
    out += [
        "",
        "| State | Requirements |",
        "|---|---|",
        f"| covered | {counts['covered']} |",
        f"| partial | {counts['partial']} |",
        f"| red | {counts['red']} |",
        f"| uncovered | {counts['uncovered']} |",
        f"| withdrawn | {counts['withdrawn']} |",
        "",
        f"Release 0.1 scope, Must: {must_scope_covered} of {must_scope} covered"
        + (f", {uncovered_must_scope} uncovered (reported only until M5, Test Plan section 4)." if uncovered_must_scope else "."),
        "",
    ]
    if problems:
        out += ["## Annotation problems", "", "| Where | Problem |", "|---|---|"]
        out += [f"| `{p.where}` | {p.text} |" for p in problems]
        out.append("")
    out += ["## Requirements", "", "| ID | Pri | 0.1 | Method | State | Tests (last result) |", "|---|---|---|---|---|---|"]
    for r, state, tests in rows:
        flag = {"red": "**red**", "covered": "covered", "partial": "partial", "uncovered": "uncovered", "withdrawn": "withdrawn"}[state]
        out.append(f"| {r.id} | {r.pri} | {'yes' if r.in_release else ''} | {r.method} | {flag} | {tests} |")
    out.append("")
    return "\n".join(out), counts, uncovered_must_scope


def build(root: Path, results_files: list[Path]):
    ra_text = (root / RA).read_text(encoding="utf-8")
    reqs = read_requirements(ra_text)
    if not reqs:
        raise SystemExit(f"{RA}: no requirement rows found")
    gone = withdrawn_ids(ra_text)
    for rid in gone & reqs.keys():
        reqs[rid].withdrawn = True
    plan = root / PLAN
    in_scope = release_scope(plan.read_text(encoding="utf-8"), list(reqs)) if plan.exists() else set()
    for rid in in_scope & reqs.keys():
        reqs[rid].in_release = True
    by_req, problems = scan_annotations(root, set(reqs))
    case_req, case_problems = scan_cases(root, set(reqs))
    problems += case_problems
    for source in (by_req, case_req):
        for rid, tests in source.items():
            reqs[rid].tests += [t for t in tests if t not in reqs[rid].tests]
    results = read_results(results_files, module_path(root)) if results_files else None
    sources = f"`{RA}`, the `// Verifies:` annotations of the Go tests and of the corpus cases, " + (
        "`go test -json` results" if results is not None else "no test results"
    )
    return render(reqs, results, problems, sources), problems


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("--root", type=Path, default=ROOT)
    ap.add_argument("--results", type=Path, action="append", default=[], help="output of go test -json (repeatable)")
    ap.add_argument("--output", type=Path, help="write the matrix here (default: stdout)")
    ap.add_argument("--fail-on-uncovered-must-in-scope", action="store_true", help="exit 1 if a Must requirement of the 0.1 scope is uncovered (M5 gate)")
    args = ap.parse_args(argv)
    try:
        (text, counts, uncovered_must), problems = build(args.root, args.results)
    except FileNotFoundError as e:
        print(f"traceability: {e}", file=sys.stderr)
        return 2
    if args.output:
        args.output.parent.mkdir(parents=True, exist_ok=True)
        args.output.write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    status = 0
    if counts["red"]:
        print(f"traceability: {counts['red']} requirement(s) red: an annotated test fails", file=sys.stderr)
        status = 1
    for p in problems:
        print(f"::error file={p.where.split(':')[0]}::{p.text}" if ":" in p.where else p.text, file=sys.stderr)
        status = 1
    if args.fail_on_uncovered_must_in_scope and uncovered_must:
        print(f"traceability: {uncovered_must} Must requirement(s) of the 0.1 scope are uncovered", file=sys.stderr)
        status = 1
    print(
        f"traceability: {counts['covered']} covered, {counts['partial']} partial, {counts['red']} red, {counts['uncovered']} uncovered, {counts['withdrawn']} withdrawn",
        file=sys.stderr,
    )
    return status


if __name__ == "__main__":
    sys.exit(main())
