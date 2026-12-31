import csv
import io
import json
import sys
import tempfile
import unittest
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
import extreview as e

rows, info = e.run()


def case(n: str) -> dict:
    return next(x for x in rows if x["name"] == n)


def basic(**kw) -> dict:
    x = dict(id="a" * 32, mv=3, v="1.0", a=[], h=[], oa=[], oh=[], cs=[])
    x.update(kw)
    return x


class ExtensionReviewTests(unittest.TestCase):
    def test_pairing(self):
        self.assertEqual([x["rows"] for x in info], [[8, 8], [5, 4], [7, 7]])
        self.assertEqual(Counter(x["priority"] for x in rows), {"P1": 2, "P2": 9, "P3": 4, "DATA": 4})

    def test_new(self):
        self.assertEqual(
            sorted(r["name"] for r in rows if "NEW_OBSERVED" in r["events"]),
            ["New Badge", "PDF Quick Print", "Page QA"],
        )

    def test_loss(self):
        self.assertEqual(
            sorted(r["name"] for r in rows if "NO_LONGER_OBSERVED" in r["events"]),
            ["Focus Timer", "Old Viewer"],
        )

    def test_scope_gap(self):
        self.assertEqual(
            sorted(r["name"] for r in rows if r["priority"] == "DATA"),
            ["Report Kit", "Report Kit", "Support Panel", "Ticket Helper"],
        )

    def test_orphan(self):
        self.assertEqual(info[0]["diagnostics"][1][0][0], "UNREFERENCED")

    def test_single_match(self):
        self.assertEqual(sum(x["name"] == "Ledger Lens" for x in rows), 1)
        x = case("Ledger Lens")
        self.assertEqual((x["score_a"], x["score_b"], x["abcs"]), (7, 92, [42, 30, 0, 20]))
        self.assertEqual(x["events"], ["UPGRADE", "API_ADD", "HOST_ADD"])
        self.assertEqual(x["grant"], "UNKNOWN")

    def test_overflow(self):
        self.assertEqual(info[2]["diagnostics"][1][0][0], "OVERFLOW")

    def test_promotion(self):
        self.assertIn("OPTIONAL_TO_REQUIRED", case("Grid View")["events"])

    def test_optional(self):
        x = case("Clip Notes")
        self.assertEqual((x["score_b"], x["possible"]), (2, 56))

    def test_hosts(self):
        self.assertEqual(e.host("https://Portal.Example.test/a*"), "https://portal.example.test/*")
        self.assertEqual(e.grow(["https://*.example.test/*"], ["https://example.test/*"]), [])
        self.assertTrue(e.grow(["https://*.example.test/*"], ["https://badexample.test/*"]))
        self.assertEqual(e.grow(["https://*/*", "http://*/*"], ["*://*/*"]), [])
        self.assertEqual(e.grow(["<all_urls>"], ["file:///*"]), [])
        self.assertTrue(e.grow(["*://*/*"], ["<all_urls>"]))
        self.assertTrue(e.grow(["https://*/*"], ["*://*/*"]))

    def test_version(self):
        self.assertLess(e.ver("1.9"), e.ver("1.10"))
        self.assertEqual(e.ver("1"), e.ver("1.0"))
        for v in ["01", "1.02", "1.1.1.1.1", "0.0", "65536", "v2"]:
            with self.assertRaises(ValueError):
                e.ver(v)
        self.assertIn("ROLLBACK", case("Vault Helper")["events"])

    def test_changed(self):
        self.assertIn("CONTENT_CHANGED", case("Market Watch")["events"])
        self.assertIn("SAME_VERSION_HASH_CHANGED", case("Market Watch")["events"])
        self.assertEqual(case("Site Archive")["events"], ["HOST_ADD"])

    def test_set(self):
        a = e.norm(basic(a=["tabs", "storage", "tabs"]))
        b = e.norm(basic(a=["storage", "tabs"]))
        self.assertFalse(e.delta(a, b)[0])
        self.assertNotIn("Capture Helper", [x["name"] for x in rows])

    def test_bad(self):
        for x in [basic(a=["unknown"]), basic(id="x" * 32), basic(h=None), basic(mv=2)]:
            with self.assertRaises(ValueError):
                e.norm(x)

    def test_bands(self):
        self.assertEqual(
            [e.band(v) for v in [0, 19, 20, 44, 45, 74, 75, 100]],
            ["LOW", "LOW", "MEDIUM", "MEDIUM", "HIGH", "HIGH", "CRITICAL", "CRITICAL"],
        )

    def test_csv(self):
        for c in ["=1+2", " +3", "\t@sum", "\n-1", "＝1", "\ufeff=2"]:
            self.assertTrue(e.safe(c).startswith("TEXT "))
        s = io.StringIO(newline="")
        e.export(rows, s)
        self.assertEqual((ROOT / "samples" / "review-register.csv").read_bytes(), s.getvalue().encode("utf-8-sig"))
        self.assertEqual(len(list(csv.DictReader(io.StringIO(s.getvalue())))), 19)

    def test_stable(self):
        self.assertEqual(e.run()[0], rows)
        self.assertEqual(len(set(r["ticket"] for r in rows)), 19)

    def test_arbitrary_production_files(self):
        """Ensure real customer snapshots work without demo-run.json SHA pinning."""
        with tempfile.TemporaryDirectory() as td:
            td_path = Path(td)
            m_a = json.dumps({"manifest_version": 3, "version": "1.2.0", "permissions": ["storage"]})
            m_b = json.dumps(
                {
                    "manifest_version": 3,
                    "version": "1.2.0",
                    "permissions": ["storage", "cookies", "webRequest"],
                    "host_permissions": ["<all_urls>"],
                }
            )
            snap_a = {
                "action": "snapshot",
                "name": "er_extensions_v1",
                "hostIdentifier": "prod-workstation-09",
                "unixTime": 1798500000,
                "snapshot": [
                    {
                        "identifier": "b" * 32,
                        "name": "Invoice Sync",
                        "version": "1.2.0",
                        "browser_type": "edge",
                        "uid": "501",
                        "profile_path": "C:\\Users\\ops\\AppData\\Local\\Microsoft\\Edge\\User Data\\Default",
                        "referenced": "1",
                        "referenced_identifier": "b" * 32,
                        "manifest_json": m_a,
                        "manifest_hash": e.sha(m_a.encode()),
                        "state": "1",
                        "from_webstore": "true",
                        "update_url": "https://edge.microsoft.com/extensionwebstorebase/v1/crx",
                    }
                ],
            }
            snap_b = json.loads(json.dumps(snap_a))
            snap_b["unixTime"] = 1798600000
            snap_b["snapshot"][0]["manifest_json"] = m_b
            snap_b["snapshot"][0]["manifest_hash"] = e.sha(m_b.encode())

            fa = td_path / "prod-A.json"
            fb = td_path / "prod-B.json"
            out_csv = td_path / "out.csv"
            fa.write_text(json.dumps(snap_a), encoding="utf-8")
            fb.write_text(json.dumps(snap_b), encoding="utf-8")

            rc = e.main([
                "--source", "osquery",
                "--period-a", str(fa),
                "--period-b", str(fb),
                "--tenant", "acme-msp",
                "--csv", str(out_csv),
            ])
            self.assertEqual(rc, 0)
            parsed = list(csv.DictReader(out_csv.read_text(encoding="utf-8-sig").splitlines()))
            self.assertEqual(len(parsed), 1)
            self.assertEqual(parsed[0]["priority"], "P1")
            self.assertEqual(parsed[0]["tenant"], "acme-msp")
            self.assertIn("SAME_VERSION_HASH_CHANGED", parsed[0]["events"])
            self.assertEqual(int(parsed[0]["score_b"]), 92)


if __name__ == "__main__":
    unittest.main(verbosity=2)
