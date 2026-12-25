#!/usr/bin/env python3
"""Tests of scripts/traceability.py: python3 -m unittest scripts/test_traceability.py"""

import contextlib
import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import traceability as t  # noqa: E402

RA = """# RA

## 6. Requirements

| ID | Scope | Type | Pri | Quality | Requirement | Verification |
|---|---|---|---|---|---|---|
| **R-001** | G | F | M | – | Forward. | **T-I** – netns. |
| R-001.1 | G | F | M | – | Forward v4. | **T-I** – veth. |
| R-001.2 | G | F | S | – | Forward v4 logical. | **T-I** – vlan. |
| **R-002** | G | F | M | – | Validate. | **T-U** – corpus. |
| R-003 | G | N | C | Perf | Fast. | **T-P** – bench. |
| R-004 | G | F | M | – | Old. | **I** – review. |

## 9. Withdrawn requirements

| v1 ID | Reason |
|---|---|
| R-004 | Merged into R-001, see R-001.1. |

## 10. Next
"""

PLAN = """# Plan

### 2.2 MVP 0.1 — scope decision

| Area | Requirements | Notes |
|---|---|---|
| Forwarding | R-001–R-001.2 | all of them |
| Validate | R-002 | one |

### 2.3 Later
| x | R-003 | y |
"""

GO_MOD = "module example.com/m\n\ngo 1.26\n"


def go_test(*blocks):
    return "package p\n\n" + "\n".join(blocks)


_FIXTURES = []


def tearDownModule():
    for tmp in _FIXTURES:
        tmp.cleanup()


class Fixture:
    def __init__(self, files):
        self.tmp = tempfile.TemporaryDirectory()
        _FIXTURES.append(self.tmp)
        self.root = Path(self.tmp.name)
        base = {"docs/requirements-analysis.md": RA, "docs/project-plan.md": PLAN, "go.mod": GO_MOD}
        for name, text in {**base, **files}.items():
            p = self.root / name
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text, encoding="utf-8")

    def results(self, *events):
        p = self.root / "results.json"
        p.write_text("\n".join(json.dumps(e) for e in events), encoding="utf-8")
        return p

    def run(self, *args):
        err, out = io.StringIO(), io.StringIO()
        with contextlib.redirect_stderr(err), contextlib.redirect_stdout(out):
            code = t.main(["--root", str(self.root), *args])
        return code, out.getvalue(), err.getvalue()


def ev(pkg, test, action):
    return {"Action": action, "Package": f"example.com/m/{pkg}", "Test": test}


class RequirementTable(unittest.TestCase):
    def test_rows_priorities_methods(self):
        reqs = t.read_requirements(RA)
        self.assertEqual(list(reqs), ["R-001", "R-001.1", "R-001.2", "R-002", "R-003", "R-004"])
        self.assertEqual([reqs[i].pri for i in reqs], ["M", "M", "S", "M", "C", "M"])
        self.assertEqual([reqs[i].method for i in reqs], ["T-I", "T-I", "T-I", "T-U", "T-P", "I"])

    def test_withdrawn_reads_the_first_column_only(self):
        self.assertEqual(t.withdrawn_ids(RA), {"R-004"})  # R-001.1 is only mentioned in the reason

    def test_release_scope_expands_a_range_in_document_order(self):
        order = list(t.read_requirements(RA))
        self.assertEqual(t.release_scope(PLAN, order), {"R-001", "R-001.1", "R-001.2", "R-002"})


class Annotations(unittest.TestCase):
    def test_annotation_on_the_test_that_follows(self):
        f = Fixture({"a/a_test.go": go_test("// Verifies: R-002, R-001.1\nfunc TestA(t *testing.T) {}\n")})
        by_req, problems = t.scan_annotations(f.root, {"R-001.1", "R-002"})
        self.assertEqual(problems, [])
        self.assertEqual(by_req["R-002"], [t.TestRef("a", "TestA")])
        self.assertEqual(by_req["R-001.1"], [t.TestRef("a", "TestA")])

    def test_annotation_inside_a_longer_comment(self):
        f = Fixture({"a/a_test.go": go_test("// TestA does a thing.\n//\n// Verifies: R-002\n// More text.\nfunc TestA(t *testing.T) {}\n")})
        by_req, problems = t.scan_annotations(f.root, {"R-002"})
        self.assertEqual((problems, list(by_req)), ([], ["R-002"]))

    def test_problems_are_reported_with_file_and_line(self):
        f = Fixture(
            {
                "a/a_test.go": go_test(
                    "// Verifies: R-999\nfunc TestUnknown(t *testing.T) {}\n",
                    "// Verifies: R-002\nfunc helper() {}\n",
                    "// Verifies: banana\nfunc TestTypo(t *testing.T) {}\n",
                )
            }
        )
        _, problems = t.scan_annotations(f.root, {"R-002"})
        texts = [(p.where, p.text) for p in problems]
        self.assertEqual(len(texts), 3, texts)
        self.assertTrue(texts[0][0].startswith("a/a_test.go:3") and "R-999" in texts[0][1])
        self.assertIn("Test function", texts[1][1])
        self.assertIn("banana", texts[2][1])

    def test_only_test_files_are_read(self):
        f = Fixture({"a/a.go": go_test("// Verifies: R-002\nfunc TestX(t *testing.T) {}\n")})
        by_req, problems = t.scan_annotations(f.root, {"R-002"})
        self.assertEqual((by_req, problems), ({}, []))


class CorpusCases(unittest.TestCase):
    FILES = {
        "schema/examples/invalid/07-nested-group/expected": "# header\n# Verifies: R-002, R-001.1\nx.yaml dangling-ref -\n",
        "schema/examples/invalid/08-other/expected": "x.yaml dangling-ref -\n",
    }

    def test_case_annotations_become_subtests_of_the_corpus_test(self):
        f = Fixture(self.FILES)
        by_req, problems = t.scan_cases(f.root, {"R-002", "R-001.1"})
        self.assertEqual(problems, [])
        ref = by_req["R-002"][0]
        self.assertEqual(ref.name, "TestS1InvalidCases/L1-VALID-007/07-nested-group")
        self.assertEqual(ref.label(), "L1-VALID-007 (07-nested-group)")
        self.assertEqual(sorted(by_req), ["R-001.1", "R-002"])

    def test_the_result_of_the_case_is_the_result_of_its_subtest(self):
        f = Fixture(self.FILES)
        sub = "TestS1InvalidCases/L1-VALID-007/07-nested-group"
        code, out, _ = f.run("--results", str(f.results(ev("internal/validate", sub, "pass"))))
        row = [line for line in out.splitlines() if line.startswith("| R-002 ")][0]
        self.assertIn("| covered |", row)
        self.assertIn("`L1-VALID-007 (07-nested-group)` (pass)", row)
        self.assertEqual(code, 0)
        code, out, _ = f.run("--results", str(f.results(ev("internal/validate", sub, "fail"))))
        self.assertEqual(code, 1)
        self.assertIn("| **red** |", [line for line in out.splitlines() if line.startswith("| R-002 ")][0])

    def test_unknown_requirement_in_an_expected_file(self):
        f = Fixture({"schema/examples/invalid/09-x/expected": "# Verifies: R-999\n"})
        _, problems = t.scan_cases(f.root, {"R-002"})
        self.assertEqual(len(problems), 1)
        self.assertEqual(problems[0].where, "schema/examples/invalid/09-x/expected:1")


class States(unittest.TestCase):
    TEST = go_test("// Verifies: R-002\nfunc TestOne(t *testing.T) {}\n", "// Verifies: R-001.1\nfunc TestTwo(t *testing.T) {}\n")

    def matrix(self, f, *events):
        code, out, err = f.run("--results", str(f.results(*events)))
        return code, out, err

    def test_covered_red_uncovered_withdrawn(self):
        f = Fixture({"a/a_test.go": self.TEST})
        code, out, err = self.matrix(f, ev("a", "TestOne", "pass"), ev("a", "TestTwo", "fail"))
        row = {line.split("|")[1].strip(): line for line in out.splitlines() if line.startswith("| R-")}
        self.assertIn("| covered |", row["R-002"])
        self.assertIn("| **red** |", row["R-001.1"])
        self.assertIn("| uncovered |", row["R-001"])
        self.assertIn("| withdrawn |", row["R-004"])
        self.assertEqual(code, 1, "a red requirement fails the run")
        self.assertIn("red", err)

    def test_a_part_is_partial_and_does_not_count_as_covered(self):
        f = Fixture({"a/a_test.go": go_test(
            "// Verifies-part: R-001\nfunc TestPart(t *testing.T) {}\n",
            "// Verifies-part: R-001.1\n// Verifies: R-002\nfunc TestMixed(t *testing.T) {}\n",
        ), "schema/examples/invalid/05-x/expected": "# Verifies-part: R-001.2\n"})
        code, out, _ = self.matrix(f, ev("a", "TestPart", "pass"), ev("a", "TestMixed", "pass"),
                                   ev("internal/validate", "TestS1InvalidCases/L1-VALID-005/05-x", "pass"))
        row = {line.split("|")[1].strip(): line for line in out.splitlines() if line.startswith("| R-")}
        self.assertIn("| partial |", row["R-001"])
        self.assertIn("(pass, part)", row["R-001"])
        self.assertIn("| partial |", row["R-001.2"])
        self.assertIn("| covered |", row["R-002"])
        self.assertEqual(code, 0)

    def test_a_part_that_fails_is_red_and_one_that_did_not_run_is_uncovered(self):
        f = Fixture({"a/a_test.go": go_test("// Verifies-part: R-001\nfunc TestPart(t *testing.T) {}\n")})
        code, out, _ = self.matrix(f, ev("a", "TestPart", "fail"))
        self.assertEqual(code, 1)
        code, out, _ = self.matrix(f, ev("a", "Other", "pass"))
        self.assertIn("| uncovered |", [line for line in out.splitlines() if line.startswith("| R-001 ")][0])

    def test_all_green_exits_zero_and_uncovered_is_only_reported(self):
        f = Fixture({"a/a_test.go": self.TEST})
        code, out, _ = self.matrix(f, ev("a", "TestOne", "pass"), ev("a", "TestTwo", "pass"))
        self.assertEqual(code, 0)
        self.assertIn("2 of 3 covered", out.replace("Release 0.1 scope, Must: ", ""))  # R-001, R-001.1, R-002 are Must in scope

    def test_a_test_that_was_skipped_or_did_not_run_does_not_cover(self):
        f = Fixture({"a/a_test.go": self.TEST})
        _, out, _ = self.matrix(f, ev("a", "TestOne", "skip"))
        rows = {line.split("|")[1].strip(): line for line in out.splitlines() if line.startswith("| R-")}
        self.assertIn("| uncovered |", rows["R-002"])
        self.assertIn("(skipped)", rows["R-002"])
        self.assertIn("(not run)", rows["R-001.1"])

    def test_one_passing_test_covers_even_if_another_did_not_run(self):
        f = Fixture({"a/a_test.go": go_test("// Verifies: R-002\nfunc TestOne(t *testing.T) {}\n", "// Verifies: R-002\nfunc TestTwo(t *testing.T) {}\n")})
        _, out, _ = self.matrix(f, ev("a", "TestOne", "pass"))
        self.assertIn("| covered |", [line for line in out.splitlines() if line.startswith("| R-002 ")][0])

    def test_a_failure_wins_over_an_earlier_pass(self):
        f = Fixture({"a/a_test.go": self.TEST})
        code, _, _ = self.matrix(f, ev("a", "TestOne", "pass"), ev("a", "TestOne", "fail"))
        self.assertEqual(code, 1)

    def test_subtests_are_not_counted_as_tests(self):
        f = Fixture({"a/a_test.go": self.TEST})
        _, out, _ = self.matrix(f, ev("a", "TestOne/sub", "pass"))
        self.assertIn("| uncovered |", [line for line in out.splitlines() if line.startswith("| R-002 ")][0])

    def test_without_results_the_tests_are_assumed_green_and_it_says_so(self):
        f = Fixture({"a/a_test.go": self.TEST})
        code, out, _ = f.run()
        self.assertEqual(code, 0)
        self.assertIn("No test results were given", out)
        self.assertIn("(not run)", out)

    def test_annotation_problem_fails_the_run(self):
        f = Fixture({"a/a_test.go": go_test("// Verifies: R-777\nfunc TestX(t *testing.T) {}\n")})
        code, out, err = f.run("--results", str(f.results(ev("a", "TestX", "pass"))))
        self.assertEqual(code, 1)
        self.assertIn("Annotation problems", out)
        self.assertIn("R-777", err)

    def test_m5_gate_is_off_by_default_and_on_with_the_flag(self):
        f = Fixture({"a/a_test.go": self.TEST})
        res = str(f.results(ev("a", "TestOne", "pass"), ev("a", "TestTwo", "pass")))
        self.assertEqual(f.run("--results", res)[0], 0)
        self.assertEqual(f.run("--results", res, "--fail-on-uncovered-must-in-scope")[0], 1)  # R-001 has no test

    def test_output_file(self):
        f = Fixture({"a/a_test.go": self.TEST})
        code, out, _ = f.run("--output", str(f.root / "out" / "matrix.md"))
        self.assertEqual((code, out), (0, ""))
        self.assertTrue((f.root / "out" / "matrix.md").read_text().startswith("# Traceability matrix"))


class ThisRepository(unittest.TestCase):
    """The real tree: the requirement table parses, and every annotation is valid."""

    def test_annotations_of_the_repository_are_valid(self):
        reqs = t.read_requirements((t.ROOT / t.RA).read_text(encoding="utf-8"))
        self.assertGreater(len(reqs), 100)
        _, problems = t.scan_annotations(t.ROOT, set(reqs))
        self.assertEqual([(p.where, p.text) for p in problems], [])

    def test_corpus_cases_resolve_to_the_subtests_that_the_go_suite_runs(self):
        """The constants of the script and the names in corpus_test.go must agree,
        otherwise every annotated case would silently show `not run`."""
        go = (t.ROOT / t.CASES_PACKAGE / "corpus_test.go").read_text(encoding="utf-8")
        self.assertIn(f"func {t.CASES_TEST}(", go)
        self.assertIn('id := "L1-VALID-0" + m[1]', go)
        self.assertIn('t.Run(id+"/"+c.Name()', go)
        reqs = t.read_requirements((t.ROOT / t.RA).read_text(encoding="utf-8"))
        by_req, problems = t.scan_cases(t.ROOT, set(reqs))
        self.assertEqual([(p.where, p.text) for p in problems], [])
        self.assertGreater(len(by_req), 5)

    def test_release_scope_is_what_the_project_plan_states(self):
        ra = (t.ROOT / t.RA).read_text(encoding="utf-8")
        order = list(t.read_requirements(ra))
        scope = t.release_scope((t.ROOT / t.PLAN).read_text(encoding="utf-8"), order)
        self.assertEqual(len(scope), 42)
        self.assertEqual(len([r for r in scope if t.read_requirements(ra)[r].pri == "M"]), 40)


if __name__ == "__main__":
    unittest.main()
