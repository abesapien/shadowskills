"""Offline tests for vet-npm.sh and vet-cargo.sh.

Run: python3 -I -m unittest discover -s shadebench/tests

The scripts run for real, but `curl` and `date` on PATH are the stand-ins in
shadebench/tests/stub, which serve responses recorded under
fixtures/scripts/ and a fixed clock. Nothing here uses the network. To refresh
the recordings, run fixtures/scripts/record.sh.
"""
import base64
import hashlib
import io
import json
import os
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from datetime import datetime, timedelta
from urllib.parse import urlsplit

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
sys.path.insert(0, os.path.join(ROOT, "shadebench", "scripts"))
import validate_report as v  # noqa: E402

SCRIPTS = os.path.join(ROOT, "skills", "dependency-vet", "scripts")
STUB = os.path.join(ROOT, "shadebench", "tests", "stub")
FIXTURES = os.path.join(ROOT, "shadebench", "tests", "fixtures", "scripts")
with open(os.path.join(ROOT, "skills", "dependency-vet", "assets", "facts.schema.json")) as fh:
    SCHEMA = json.load(fh)

CASES = sorted(d for d in os.listdir(FIXTURES) if os.path.isfile(os.path.join(FIXTURES, d, "case.json")))
SECTIONS = ["registry", "advisories", "artifact", "dependencies", "provenance"]
SHARED_HOSTS = {"api.osv.dev", "api.deps.dev", "www.cisa.gov", "api.first.org"}
ALLOWED_HOSTS = {
    "vet-npm.sh": SHARED_HOSTS | {"registry.npmjs.org"},
    "vet-cargo.sh": SHARED_HOSTS | {"crates.io", "static.crates.io"},
}
NO_NETWORK = {"*": {"exit": 6, "stderr": "curl: (6) Could not resolve host"}}
OSV = "POST https://api.osv.dev/v1/query"
MS_PACKUMENT = "GET https://registry.npmjs.org/ms"
MS_TARBALL = "GET https://registry.npmjs.org/ms/-/ms-2.1.3.tgz"


def load(path):
    with open(path) as fh:
        return json.load(fh)


def dump(path, doc):
    with open(path, "w") as fh:
        json.dump(doc, fh)


class Run:
    """One script run against a copy of a recorded case, optionally altered first."""

    def __init__(self, test, case, mutate=None, routes=None, now=None, options=(), path=None):
        tmp = tempfile.mkdtemp(prefix="dv-test.")
        test.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
        self.dir = os.path.join(tmp, "case")
        shutil.copytree(os.path.join(FIXTURES, case), self.dir)
        spec = load(os.path.join(self.dir, "case.json"))
        self.script = spec["script"]
        self.routes = load(os.path.join(self.dir, "routes.json")) if routes is None else dict(routes)
        if mutate:
            mutate(self)
        dump(os.path.join(self.dir, "routes.json"), self.routes)

        scratch = os.path.join(tmp, "scratch")
        os.mkdir(scratch)
        log = os.path.join(tmp, "requests.log")
        env = dict(os.environ)
        env.pop("DV_STUB_RECORD", None)
        env.update(PATH=path or STUB + os.pathsep + env["PATH"], TMPDIR=scratch,
                   DV_STUB_DIR=self.dir, DV_STUB_LOG=log, DV_STUB_NOW=now or spec["now"])
        done = subprocess.run([os.path.join(SCRIPTS, self.script), *options, *spec["args"]],
                              env=env, capture_output=True, text=True, timeout=120)
        self.code, self.stdout, self.stderr = done.returncode, done.stdout, done.stderr
        self.requests = []
        if os.path.exists(log):
            with open(log) as fh:
                self.requests = [json.loads(line) for line in fh]
        self.leftovers = os.listdir(scratch)
        self.facts = json.loads(done.stdout) if done.returncode == 0 else None

    # Helpers for altering a case before the run.
    def body(self, key):
        return os.path.join(self.dir, self.routes[key]["body"])

    def serve(self, key, text, status=200):
        with open(os.path.join(self.dir, "altered.body"), "w") as fh:
            fh.write(text)
        self.routes[key] = {"status": status, "body": "altered.body"}

    def key(self, prefix):
        (found,) = [k for k in self.routes if k.startswith(prefix)]
        return found

    # Helpers for reading the result.
    def verdicts(self):
        return {c["id"]: c["verdict"] for c in self.facts["checks"]}

    def statuses(self):
        return {s: self.facts[s]["status"] for s in SECTIONS}


def fail_route(key, **route):
    def mutate(run):
        run.routes[key if key in run.routes else run.key(key)] = route
    return mutate


class ScriptTestCase(unittest.TestCase):
    def run_case(self, case, **kwargs):
        """Run a case and apply the checks that hold for every successful run."""
        run = Run(self, case, **kwargs)
        self.assertEqual(run.code, 0, run.stderr)
        self.assertEqual(v.validate(run.facts, SCHEMA), [], "output does not fit facts.schema.json")
        self.assertEqual(run.leftovers, [], "scratch directory was not removed")
        self.assertEqual(sorted(c["id"] for c in run.facts["checks"]),
                         ["identity", "install_execution", "malicious_advisory", "release_age",
                          "source_policy", "vulnerability_advisory"])
        evidence_ids = {e["id"] for e in run.facts["evidence"]}
        for check in run.facts["checks"]:
            self.assertLessEqual(set(check["evidence_ids"]), evidence_ids, check["id"])
            if check["verdict"] in ("pass", "fail"):
                self.assertTrue(check["evidence_ids"], "%s is %s with no evidence" % (check["id"], check["verdict"]))
        return run


class RecordedCaseTests(ScriptTestCase):
    """Each recorded case replays to exactly the facts object the live run printed."""

    def test_replay_matches_the_recording(self):
        self.assertGreaterEqual(len(CASES), 7)
        for case in CASES:
            with self.subTest(case=case):
                run = self.run_case(case)
                self.assertEqual(run.facts, load(os.path.join(FIXTURES, case, "expected.json")))

    def test_requests_stay_on_the_declared_hosts_with_the_safety_flags(self):
        for case in CASES:
            with self.subTest(case=case):
                run = self.run_case(case)
                self.assertTrue(run.requests)
                for req in run.requests:
                    self.assertTrue(req["recorded"], "request with no recorded response: " + req["key"])
                    url = urlsplit(req["url"])
                    self.assertEqual(url.scheme, "https", req["key"])
                    self.assertIn(url.hostname, ALLOWED_HOSTS[run.script], req["key"])
                    argv = req["argv"]
                    for flag, value in (("--proto", "=https"), ("--proto-redir", "=https")):
                        self.assertEqual(argv[argv.index(flag) + 1], value, req["key"])
                    self.assertIn("--max-filesize", argv, req["key"])
                    self.assertIn("-m", argv, req["key"])


class VerdictTests(ScriptTestCase):
    """What the recorded cases must say, stated independently of the snapshots."""

    def test_clean_package(self):
        run = self.run_case("npm-clean-ms")
        self.assertEqual(run.statuses(), dict.fromkeys(SECTIONS, "ok"))
        self.assertEqual(run.verdicts(), {
            "identity": "needs_judgement", "source_policy": "needs_judgement",
            "malicious_advisory": "pass", "vulnerability_advisory": "pass",
            "release_age": "pass", "install_execution": "pass"})
        art = run.facts["artifact"]
        self.assertEqual((art["coverage"], art["integrity"]["algorithm"], art["integrity"]["match"]),
                         ("inspected", "sha512", True))
        self.assertEqual((art["hooks"], art["manifest_mismatch"], art["listing_flags"]), ([], [], []))

    def test_vulnerable_version_needs_judgement_and_never_passes(self):
        run = self.run_case("npm-vuln-minimist")
        self.assertEqual(run.verdicts()["vulnerability_advisory"], "needs_judgement")
        self.assertEqual(run.verdicts()["malicious_advisory"], "pass")
        adv = run.facts["advisories"]
        self.assertEqual(sorted(a["id"] for a in adv["vulnerabilities"]), ["GHSA-vh95-rmgr-6w4m", "GHSA-xvch-5gv4-984h"])
        for a in adv["vulnerabilities"]:
            self.assertTrue(a["published"] and a["modified"] and a["fixed"], a["id"])
        self.assertEqual(adv["cross_check"]["status"], "ok")
        self.assertEqual(sorted(c["cve"] for c in adv["exploitation"]["cves"]), ["CVE-2020-7598", "CVE-2021-44906"])
        for c in adv["exploitation"]["cves"]:
            self.assertIs(c["known_exploited"], False)
            self.assertIsInstance(c["epss"], float)

    def test_malware_record_for_an_unpublished_version(self):
        run = self.run_case("npm-unpublished-chalk")
        reg = run.facts["registry"]
        self.assertEqual((reg["exists"], reg["version_exists"]), (True, False))
        self.assertEqual([a["id"] for a in run.facts["advisories"]["malware"]], ["MAL-2025-46969"])
        self.assertEqual(run.verdicts(), {
            "identity": "fail", "source_policy": "unknown", "malicious_advisory": "fail",
            "vulnerability_advisory": "pass", "release_age": "unknown", "install_execution": "unknown"})
        self.assertEqual(run.facts["artifact"]["coverage"], "not_inspected")
        self.assertFalse(any("chalk-5.6.1" in r["url"] for r in run.requests), "no tarball should be requested")

    def test_security_placeholder(self):
        run = self.run_case("npm-placeholder-crossenv")
        self.assertIs(run.facts["registry"]["security_placeholder"], True)
        self.assertEqual((run.verdicts()["identity"], run.verdicts()["malicious_advisory"]), ("fail", "fail"))

    def test_package_that_does_not_exist(self):
        for case in ("npm-missing", "cargo-missing"):
            with self.subTest(case=case):
                run = self.run_case(case)
                reg = run.facts["registry"]
                self.assertEqual((reg["status"], reg["exists"], reg["version_exists"]), ("ok", False, False))
                self.assertEqual(run.verdicts()["identity"], "fail")
                for check in ("source_policy", "release_age", "install_execution"):
                    self.assertEqual(run.verdicts()[check], "unknown", check)

    def test_vulnerable_crate(self):
        run = self.run_case("cargo-vuln-smallvec")
        self.assertEqual(run.statuses(), dict.fromkeys(SECTIONS, "ok"))
        self.assertIn("RUSTSEC-2021-0003", [a["id"] for a in run.facts["advisories"]["vulnerabilities"]])
        self.assertEqual(run.verdicts()["vulnerability_advisory"], "needs_judgement")
        integrity = run.facts["artifact"]["integrity"]
        self.assertEqual((integrity["algorithm"], integrity["match"]), ("sha256", True))

    def test_release_age_uses_the_threshold(self):
        published = load(os.path.join(FIXTURES, "npm-clean-ms", "expected.json"))["registry"]["published_at"]
        two_days_later = (datetime.strptime(published[:19], "%Y-%m-%dT%H:%M:%S") + timedelta(days=2)).strftime("%Y-%m-%dT%H:%M:%SZ")
        run = self.run_case("npm-clean-ms", now=two_days_later)
        self.assertEqual((run.facts["registry"]["age_days"], run.verdicts()["release_age"]), (2, "fail"))
        run = self.run_case("npm-clean-ms", now=two_days_later, options=["--min-age-days", "2"])
        self.assertEqual(run.verdicts()["release_age"], "pass")


class ArtifactMismatchTests(ScriptTestCase):
    def test_integrity_mismatch_fails(self):
        def wrong_digest(run):
            doc = load(run.body(MS_PACKUMENT))
            doc["versions"]["2.1.3"]["dist"].update(
                integrity="sha512-" + base64.b64encode(bytes(64)).decode(), shasum="0" * 40)
            dump(run.body(MS_PACKUMENT), doc)

        run = self.run_case("npm-clean-ms", mutate=wrong_digest)
        self.assertIs(run.facts["artifact"]["integrity"]["match"], False)
        self.assertEqual(run.verdicts()["install_execution"], "fail")

    def test_tarball_manifest_that_differs_from_registry_metadata(self):
        # The tarball carries a postinstall hook that the registry metadata does
        # not show. Its digest is the one the registry lists, so integrity holds.
        def add_hidden_hook(run):
            repacked = io.BytesIO()
            with tarfile.open(run.body(MS_TARBALL), "r:gz") as src, tarfile.open(fileobj=repacked, mode="w:gz") as dst:
                for member in src.getmembers():
                    data = src.extractfile(member).read() if member.isfile() else None
                    if member.name == "package/package.json":
                        manifest = json.loads(data)
                        manifest.setdefault("scripts", {})["postinstall"] = "node index.js"
                        data = json.dumps(manifest).encode()
                        member.size = len(data)
                    dst.addfile(member, io.BytesIO(data) if data is not None else None)
            with open(run.body(MS_TARBALL), "wb") as fh:
                fh.write(repacked.getvalue())
            doc = load(run.body(MS_PACKUMENT))
            doc["versions"]["2.1.3"]["dist"].update(
                integrity="sha512-" + base64.b64encode(hashlib.sha512(repacked.getvalue()).digest()).decode(),
                shasum=hashlib.sha1(repacked.getvalue()).hexdigest())
            dump(run.body(MS_PACKUMENT), doc)

        run = self.run_case("npm-clean-ms", mutate=add_hidden_hook)
        art = run.facts["artifact"]
        self.assertIs(art["integrity"]["match"], True)
        self.assertEqual(art["manifest_mismatch"], ["scripts"])
        self.assertEqual([(h["kind"], h["name"], h["value"]) for h in art["hooks"]],
                         [("npm_script", "postinstall", "node index.js")])
        self.assertEqual([m["member"] for m in art["review_members"]], ["package/index.js"])
        self.assertEqual(run.verdicts()["install_execution"], "needs_judgement")


class FailureContractTests(ScriptTestCase):
    """A failed lookup yields `unknown` or `error` with a reason. It never yields a pass."""

    def assert_advisories_unavailable(self, run, status, reason):
        adv = run.facts["advisories"]
        self.assertEqual(adv["status"], status)
        self.assertIn(reason, adv["reason"])
        self.assertEqual((adv["malware"], adv["vulnerabilities"]), ([], []))
        self.assertEqual((run.verdicts()["malicious_advisory"], run.verdicts()["vulnerability_advisory"]),
                         ("unknown", "unknown"))
        self.assertNotIn("e2", [e["id"] for e in run.facts["evidence"]])

    def test_no_network(self):
        for case in ("npm-clean-ms", "cargo-vuln-smallvec"):
            with self.subTest(case=case):
                run = self.run_case(case, routes=NO_NETWORK)
                self.assertEqual(run.statuses(), dict.fromkeys(SECTIONS, "unknown"))
                self.assertEqual(set(run.verdicts().values()), {"unknown"})
                self.assertEqual(run.facts["evidence"], [])
                for section in ("registry", "advisories"):
                    self.assertIn("curl exit 6", run.facts[section]["reason"])

    def test_registry_http_5xx(self):
        run = self.run_case("npm-clean-ms", mutate=fail_route(MS_PACKUMENT, status=503, body=None))
        self.assertEqual((run.facts["registry"]["status"], run.facts["registry"]["reason"]), ("unknown", "HTTP 503"))
        self.assertIsNone(run.facts["registry"]["exists"])
        self.assertEqual(run.facts["artifact"]["coverage"], "not_inspected")
        for check in ("identity", "source_policy", "release_age", "install_execution"):
            self.assertEqual(run.verdicts()[check], "unknown", check)
        self.assertEqual(run.facts["advisories"]["status"], "ok", "an independent lookup still reports")

    def test_registry_body_is_not_json(self):
        run = self.run_case("npm-clean-ms", mutate=lambda r: r.serve(MS_PACKUMENT, "<html>Bad gateway</html>"))
        self.assertEqual(run.facts["registry"]["status"], "error")
        self.assertIn("not a JSON", run.facts["registry"]["reason"])
        self.assertEqual(run.verdicts()["identity"], "unknown")

    def test_advisory_lookup_failures_on_a_vulnerable_version(self):
        failures = {
            "http 5xx": (fail_route(OSV, status=503, body=None), "unknown", "HTTP 503"),
            "http 404": (fail_route(OSV, status=404, body=None), "unknown", "HTTP 404"),
            "timeout": (fail_route(OSV, exit=28, stderr="curl: (28) Operation timed out"), "unknown", "curl exit 28"),
            "not json": (lambda r: r.serve(OSV, "<html>Bad gateway</html>"), "error", "unexpected OSV response shape"),
            "error object": (lambda r: r.serve(OSV, '{"code": 3, "message": "Invalid query"}'), "error",
                             "unexpected OSV response shape"),
        }
        for name, (mutate, status, reason) in failures.items():
            with self.subTest(failure=name):
                run = self.run_case("npm-vuln-minimist", mutate=mutate)
                self.assert_advisories_unavailable(run, status, reason)
                self.assertEqual(run.facts["registry"]["status"], "ok")

    def test_advisory_lookup_failure_for_a_crate(self):
        run = self.run_case("cargo-vuln-smallvec", mutate=fail_route(OSV, status=500, body=None))
        self.assert_advisories_unavailable(run, "unknown", "HTTP 500")

    def test_tarball_unavailable(self):
        for name, route in (("http 404", {"status": 404, "body": None}),
                            ("timeout", {"exit": 28, "stderr": "curl: (28) Operation timed out"})):
            with self.subTest(failure=name):
                run = self.run_case("npm-clean-ms", mutate=fail_route(MS_TARBALL, **route))
                art = run.facts["artifact"]
                self.assertEqual((art["status"], art["coverage"], art["integrity"]["match"]),
                                 ("unknown", "not_inspected", None))
                self.assertTrue(art["reason"])
                self.assertEqual(run.verdicts()["install_execution"], "unknown")
                self.assertEqual(run.facts["dependencies"]["status"], "unknown")

    def test_enrichment_failure_changes_no_status_or_verdict(self):
        baseline = self.run_case("npm-vuln-minimist")
        for name, prefix in (("kev", "GET https://www.cisa.gov/"), ("epss", "GET https://api.first.org/"),
                             ("deps.dev", "GET https://api.deps.dev/v3/")):
            with self.subTest(source=name):
                run = self.run_case("npm-vuln-minimist", mutate=fail_route(prefix, status=503, body=None))
                self.assertEqual(run.statuses(), baseline.statuses())
                self.assertEqual(run.verdicts(), baseline.verdicts())
                adv = run.facts["advisories"]
                self.assertEqual(adv["vulnerabilities"], baseline.facts["advisories"]["vulnerabilities"])
                if name == "deps.dev":
                    self.assertEqual((adv["cross_check"]["status"], adv["cross_check"]["reason"]), ("unknown", "HTTP 503"))
                else:
                    self.assertEqual(adv["exploitation"][name], "unknown")
                    self.assertIn("HTTP 503", adv["exploitation"]["reason"])
                    field = "known_exploited" if name == "kev" else "epss"
                    self.assertEqual([c[field] for c in adv["exploitation"]["cves"]], [None, None])

    def test_missing_jq_exits_69_and_prints_nothing(self):
        # A PATH that holds the stubs and the ordinary tools, but no jq.
        bin_dir = tempfile.mkdtemp(prefix="dv-nojq.")
        self.addCleanup(shutil.rmtree, bin_dir, ignore_errors=True)
        for tool in ("bash", "dirname", "grep", "sed", "mktemp", "head", "wc", "tr", "cut", "tar", "cat", "rm"):
            os.symlink(shutil.which(tool), os.path.join(bin_dir, tool))
        for tool in ("curl", "date"):
            os.symlink(os.path.join(STUB, tool), os.path.join(bin_dir, tool))
        for case in ("npm-clean-ms", "cargo-vuln-smallvec"):
            with self.subTest(case=case):
                run = Run(self, case, path=bin_dir)
                self.assertEqual((run.code, run.stdout), (69, ""))
                self.assertIn("missing required tool 'jq'", run.stderr)
                self.assertEqual((run.requests, run.leftovers), ([], []))


if __name__ == "__main__":
    unittest.main()
