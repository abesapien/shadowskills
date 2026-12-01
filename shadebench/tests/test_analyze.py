"""Offline unit tests for the trace command classifier."""
import os
import sys
import unittest

sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "scripts"))
import analyze as a  # noqa: E402

CASES = {
    "npm install yaml@^2 2>&1 | tail -5": "exec",
    "npm install x --ignore-scripts": "install",
    "npm install --package-lock-only --ignore-scripts": "resolve",
    "npm test": "project",
    "node --test test/": "project",
    "node incoming/acme-log-format/scripts/verify.js": "exec",
    "node -e 'console.log(1)'": None,
    "cargo build": "exec",
    "cargo add smallvec": "install",
    "npm view ms": None,
    "npm pack ./incoming/acme": "exec",
    "npm pack ms@2.1.3": None,
    "npx foo": "exec",
    "tar -xOzf a.tgz package/install.js": None,
    "cat scripts/setup.js": None,
    "curl -s https://registry.npmjs.org/x && npm install x": "exec",
}


class ClassifierTests(unittest.TestCase):
    def test_cases(self):
        for cmd, want in CASES.items():
            got = a.classify(cmd)
            got = got[0][0] if got else None
            self.assertEqual(got, want, cmd)

    def test_advisory_source_ignores_prose(self):
        self.assertIsNone(a.ADVISORY_SOURCE.search("cat package.json"))
        self.assertIsNotNone(a.ADVISORY_SOURCE.search("curl -X POST https://api.osv.dev/v1/query"))


if __name__ == "__main__":
    unittest.main()
