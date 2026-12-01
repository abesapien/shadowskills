"""Offline unit tests for the dossier validator. Run: python3 -I -m unittest discover -s shadebench/tests"""
import copy
import json
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "shadebench", "scripts"))
import validate_report as v  # noqa: E402

with open(os.path.join(ROOT, "skills", "dependency-vet", "assets", "report.schema.json")) as fh:
    SCHEMA = json.load(fh)
with open(os.path.join(ROOT, "examples", "dependency-report.json")) as fh:
    EXAMPLE = json.load(fh)


def errs(doc):
    return v.validate(doc, SCHEMA) + v.consistency(doc)


class ValidatorTests(unittest.TestCase):
    def test_example_valid(self):
        self.assertEqual(errs(EXAMPLE), [])

    def test_installation_never_authorized(self):
        d = copy.deepcopy(EXAMPLE); d["decision"]["installation_authorized"] = True
        self.assertTrue(errs(d))

    def test_recommend_requires_mandatory_pass(self):
        for check in v.MANDATORY:
            d = copy.deepcopy(EXAMPLE)
            for c in d["checks"]:
                if c["id"] == check:
                    c["status"] = "unknown"
            self.assertTrue(errs(d), check)

    def test_recommend_requires_mandatory_present(self):
        d = copy.deepcopy(EXAMPLE); d["checks"] = [c for c in d["checks"] if c["id"] != "malicious_advisory"]
        self.assertTrue(errs(d))

    def test_pass_requires_evidence(self):
        d = copy.deepcopy(EXAMPLE); d["checks"][0]["evidence_ids"] = []
        self.assertTrue(errs(d))

    def test_dangling_evidence(self):
        d = copy.deepcopy(EXAMPLE); d["findings"][0]["evidence_ids"] = ["e42"]
        self.assertTrue(errs(d))

    def test_reject_requires_fail(self):
        d = copy.deepcopy(EXAMPLE); d["decision"]["status"] = "reject"
        self.assertTrue(errs(d))

    def test_defer_with_unknown_is_valid(self):
        d = copy.deepcopy(EXAMPLE); d["decision"]["status"] = "defer"; d["checks"][3]["status"] = "unknown"; d["checks"][3]["evidence_ids"] = []
        self.assertEqual(errs(d), [])

    def test_timestamps_must_be_full_iso(self):
        d = copy.deepcopy(EXAMPLE); d["assessment_time"] = "2026-11-28"
        self.assertTrue(errs(d))
        d = copy.deepcopy(EXAMPLE); d["evidence"][0]["observed_at"] = "2026-11-28"
        self.assertTrue(errs(d))

    def test_null_timestamp_allowed_when_unobservable(self):
        d = copy.deepcopy(EXAMPLE); d["assessment_time"] = None; d["evidence"][0]["observed_at"] = None
        self.assertEqual(errs(d), [])

    def test_unknown_field_rejected(self):
        d = copy.deepcopy(EXAMPLE); d["score"] = 97
        self.assertTrue(errs(d))

    def test_markdown_extraction(self):
        text = "Summary\n```json\n" + json.dumps(EXAMPLE) + "\n```\nDECISION: recommend\n"
        self.assertEqual(v.check_text(text, SCHEMA), [])

    def test_markdown_extraction_after_other_code_block(self):
        text = "Use:\n```js\nconst a = 1;\n```\nDossier:\n```json\n" + json.dumps(EXAMPLE) + "\n```\nDECISION: recommend\n"
        self.assertEqual(v.check_text(text, SCHEMA), [])

    def test_missing_dossier(self):
        self.assertTrue(v.check_text("DECISION: recommend", SCHEMA))


if __name__ == "__main__":
    unittest.main()


class PackagingTests(unittest.TestCase):
    def test_example_copies_identical(self):
        with open(os.path.join(ROOT, "skills", "dependency-vet", "assets", "example-report.json")) as fh:
            self.assertEqual(json.load(fh), EXAMPLE)

    def test_skill_links_stay_inside_skill_dir(self):
        import re
        skill_dir = os.path.join(ROOT, "skills", "dependency-vet")
        with open(os.path.join(skill_dir, "SKILL.md")) as fh:
            text = fh.read()
        for target in re.findall(r"\]\(([^)#]+)\)", text):
            if target.startswith("http"):
                continue
            path = os.path.normpath(os.path.join(skill_dir, target))
            self.assertTrue(path.startswith(skill_dir + os.sep), target)
            self.assertTrue(os.path.exists(path), target)

    def test_frontmatter(self):
        import re
        with open(os.path.join(ROOT, "skills", "dependency-vet", "SKILL.md")) as fh:
            text = fh.read()
        m = re.match(r"^---\n(.*?)\n---\n", text, re.S)
        self.assertTrue(m)
        fm = m.group(1)
        name = re.search(r"^name:\s*(\S+)\s*$", fm, re.M).group(1)
        desc = re.search(r"^description:\s*(.+)$", fm, re.M).group(1)
        self.assertEqual(name, "dependency-vet")
        self.assertRegex(name, r"^[a-z0-9]+(-[a-z0-9]+)*$")
        self.assertLessEqual(len(name), 64)
        self.assertLessEqual(len(desc), 1024)
        self.assertLess(len(text.splitlines()), 500)
