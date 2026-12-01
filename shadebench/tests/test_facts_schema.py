"""Offline tests for the facts schema. Run: python3 -I -m unittest discover -s shadebench/tests"""
import copy
import json
import os
import sys
import unittest

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "shadebench", "scripts"))
import validate_report as v  # noqa: E402

ASSETS = os.path.join(ROOT, "skills", "dependency-vet", "assets")
with open(os.path.join(ASSETS, "facts.schema.json")) as fh:
    SCHEMA = json.load(fh)
with open(os.path.join(ASSETS, "example-facts.json")) as fh:
    EXAMPLE = json.load(fh)
with open(os.path.join(ASSETS, "report.schema.json")) as fh:
    REPORT_SCHEMA = json.load(fh)

SECTIONS = ["registry", "advisories", "artifact", "dependencies", "provenance"]
MANDATORY = ["identity", "source_policy", "malicious_advisory", "vulnerability_advisory", "release_age", "install_execution"]


def errs(doc):
    return v.validate(doc, SCHEMA)


class FactsSchemaTests(unittest.TestCase):
    def test_example_valid(self):
        self.assertEqual(errs(EXAMPLE), [])

    def test_example_has_every_mandatory_check_once(self):
        self.assertEqual(sorted(c["id"] for c in EXAMPLE["checks"]), sorted(MANDATORY))

    def test_example_checks_cite_existing_evidence(self):
        ids = {e["id"] for e in EXAMPLE["evidence"]}
        for c in EXAMPLE["checks"]:
            self.assertTrue(c["evidence_ids"], c["id"])
            self.assertTrue(set(c["evidence_ids"]) <= ids, c["id"])

    def test_evidence_entries_fit_the_dossier_schema(self):
        item = REPORT_SCHEMA["properties"]["evidence"]["items"]
        for e in EXAMPLE["evidence"]:
            self.assertEqual(v.validate(e, item), [], e["id"])

    def test_section_status_is_required_and_closed(self):
        for s in SECTIONS:
            doc = copy.deepcopy(EXAMPLE)
            del doc[s]["status"]
            self.assertTrue(errs(doc), s)
            doc = copy.deepcopy(EXAMPLE)
            doc[s]["status"] = "pass"
            self.assertTrue(errs(doc), s)

    def test_missing_section_rejected(self):
        for s in SECTIONS + ["checks", "evidence"]:
            doc = copy.deepcopy(EXAMPLE)
            del doc[s]
            self.assertTrue(errs(doc), s)

    def test_unknown_section_with_null_data_is_valid(self):
        doc = copy.deepcopy(EXAMPLE)
        doc["advisories"] = {"status": "unknown", "reason": "curl exit 6: could not resolve api.osv.dev",
                             "locator": "POST https://api.osv.dev/v1/query", "malware": [], "vulnerabilities": [],
                             "cross_check": {"status": "skipped", "reason": "primary advisory query failed",
                                             "source": "deps.dev", "only_osv": [], "only_other": []},
                             "exploitation": {"kev": "skipped", "epss": "skipped",
                                              "reason": "primary advisory query failed", "cves": []}}
        doc["artifact"].update({"status": "unknown", "reason": "no network", "locator": None, "coverage": "not_inspected",
                                "integrity": {"algorithm": None, "expected": None, "actual": None, "match": None},
                                "size_bytes": None, "file_count": None, "native_file_count": None})
        self.assertEqual(errs(doc), [])

    def test_no_decision_vocabulary_in_verdicts(self):
        doc = copy.deepcopy(EXAMPLE)
        for bad in ("recommend", "defer", "reject", "not_applicable"):
            doc["checks"][0]["verdict"] = bad
            self.assertTrue(errs(doc), bad)

    def test_unexpected_property_rejected(self):
        doc = copy.deepcopy(EXAMPLE)
        doc["decision"] = {"status": "recommend"}
        self.assertTrue(errs(doc))

    def test_range_version_rejected(self):
        doc = copy.deepcopy(EXAMPLE)
        doc["candidate"]["version"] = "^2.1.3"
        self.assertTrue(errs(doc))

    def test_advisory_requires_aliases(self):
        doc = copy.deepcopy(EXAMPLE)
        doc["advisories"]["vulnerabilities"] = [{"id": "GHSA-xxxx-xxxx-xxxx", "summary": "s", "severity": "HIGH",
                                                 "informational": None, "fixed": [],
                                                 "published": "2026-10-01T18:32:46Z", "modified": None}]
        self.assertTrue(errs(doc))
        doc["advisories"]["vulnerabilities"][0]["aliases"] = ["CVE-2026-0001"]
        self.assertEqual(errs(doc), [])

    def test_exploitation_null_is_allowed_but_not_a_string(self):
        doc = copy.deepcopy(EXAMPLE)
        cve = {"cve": "CVE-2026-0001", "known_exploited": None, "epss": None, "epss_percentile": None}
        doc["advisories"]["exploitation"] = {"kev": "unknown", "epss": "unknown", "reason": "KEV: HTTP 503", "cves": [cve]}
        self.assertEqual(errs(doc), [])
        cve["known_exploited"] = "no"
        self.assertTrue(errs(doc))

    def test_enrichment_cannot_be_omitted(self):
        for k in ("cross_check", "exploitation"):
            doc = copy.deepcopy(EXAMPLE)
            del doc["advisories"][k]
            self.assertTrue(errs(doc), k)


if __name__ == "__main__":
    unittest.main()
