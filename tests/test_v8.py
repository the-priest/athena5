"""v8.0 regression tests — the `tricks` cheat-sheet engine and its bridge wiring.

Run:  python3 -m unittest tests.test_v8 -q
"""

import json
import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

from athena_ext import tricks as T


class TestRevshell(unittest.TestCase):
    def test_bash_payload_substitutes_host_and_port(self):
        r = T.revshell("10.0.0.5", 4444, "bash")
        self.assertTrue(r["ok"])
        self.assertIn("10.0.0.5", r["payloads"][0]["payload"])
        self.assertIn("4444", r["payloads"][0]["payload"])
        self.assertIn("4444", r["listener"])

    def test_every_advertised_language_builds(self):
        langs = T.revshell(list_all=True)["languages"]
        self.assertGreaterEqual(len(langs), 10)
        for lang in langs:
            r = T.revshell("10.0.0.5", 9001, lang)
            self.assertTrue(r["ok"], lang)
            self.assertTrue(r["payloads"], lang)

    def test_unknown_language_fails_soft_with_suggestions(self):
        r = T.revshell("10.0.0.5", 4444, "cobol")
        self.assertFalse(r["ok"])
        self.assertIn("suggest", r)

    def test_host_quotes_are_stripped(self):
        r = T.revshell("10.0.0.5';id", 4444, "bash")
        self.assertNotIn("';id", r["payloads"][0]["payload"].split(">")[0])


class TestGtfobin(unittest.TestCase):
    def test_vim_suid_recipe(self):
        r = T.gtfobin("/usr/bin/vim")
        self.assertTrue(r["ok"])
        self.assertEqual(r["binary"], "vim")
        self.assertIn(":!/bin/sh", r["entries"][0]["cmd"])

    def test_sudo_flag_changes_prefix(self):
        r = T.gtfobin("find", sudo=True)
        self.assertTrue(any(e["cmd"].startswith("sudo find") for e in r["entries"]))

    def test_versioned_binary_resolves(self):
        r = T.gtfobin("python3.11")
        self.assertTrue(r["ok"])
        self.assertEqual(r["binary"], "python3")

    def test_mode_filter_and_all(self):
        r = T.gtfobin("cat", mode="shell")
        self.assertEqual(r["entries"], [])          # cat only reads
        r = T.gtfobin("cat", mode="all")
        self.assertTrue(r["entries"])

    def test_unknown_binary_fails_soft(self):
        r = T.gtfobin("definitely-not-a-binary")
        self.assertFalse(r["ok"])
        self.assertIn("gtfobins.github.io", r["hint"])

    def test_empty_input(self):
        self.assertFalse(T.gtfobin("")["ok"])


class TestLolbin(unittest.TestCase):
    def test_no_tool_lists_all(self):
        r = T.lolbin("")
        self.assertTrue(r["ok"])
        self.assertIn("powershell", r["tools"])

    def test_powershell_substitutes_host(self):
        r = T.lolbin("powershell", host="192.168.56.1", port=9001)
        self.assertTrue(r["ok"])
        # every entry whose template carries {host} must be substituted
        host_rows = [row for row in T._LOL["powershell"] if "{host}" in row["cmd"]]
        self.assertTrue(host_rows)
        for row in host_rows:
            match = next(e for e in r["entries"]
                         if e["how"] == row["how"])
            self.assertIn("192.168.56.1", match["cmd"])
            self.assertNotIn("{host}", match["cmd"])

    def test_unknown_tool_fails_soft(self):
        self.assertFalse(T.lolbin("msedge-nope")["ok"])


class TestHashMode(unittest.TestCase):
    def test_mode_numbers(self):
        self.assertEqual(T.hash_mode("ntlm")["mode"], 1000)
        self.assertEqual(T.hash_mode("krb5tgs")["mode"], 13100)
        self.assertEqual(T.hash_mode("asrep")["mode"], 18200)
        self.assertEqual(T.hash_mode("sha512crypt")["mode"], 1800)

    def test_command_contains_mode_and_files(self):
        r = T.hash_mode("ntlm", hash_file="h.txt", wordlist="w.txt", rules="best64.rule")
        self.assertIn("-m 1000", r["command"])
        self.assertIn("h.txt", r["command"])
        self.assertIn("w.txt", r["command"])
        self.assertIn("-r best64.rule", r["command"])
        self.assertIn("--show", r["show_cracked"])

    def test_empty_lists_types_and_unknown_fails_soft(self):
        self.assertTrue(T.hash_mode("")["types"])
        self.assertFalse(T.hash_mode("not-a-hash")["ok"])


class TestProbeAndComms(unittest.TestCase):
    def test_capability_probe_shape(self):
        r = T.capability_probe(["python3", "definitely-not-a-tool"])
        self.assertTrue(r["ok"])
        self.assertIn("python3", r["present"])
        self.assertIn("definitely-not-a-tool", r["missing"])
        self.assertEqual(r["installed_count"] + r["missing_count"], 2)

    def test_comms_modes(self):
        for mode in ("listener", "pivot", "tunnel", "forward", "relay"):
            r = T.comms("10.0.0.2", 4444, "10.0.0.9", 8080, mode)
            self.assertTrue(r["ok"], mode)
            self.assertTrue(r["commands"], mode)
        r = T.comms(mode="all")
        self.assertEqual(sorted(r["modes"]),
                         ["forward", "listener", "pivot", "relay", "tunnel"])

    def test_comms_unknown_mode_fails_soft(self):
        self.assertFalse(T.comms(mode="teleport")["ok"])


class TestBridgeWiring(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import athena
        for n in athena.EXT_MODULES:
            athena._ext(n)
        cls.athena = athena

    def _call(self, args):
        return self.athena.run_pure_tool(None, "tricks", json.dumps(args))

    def test_tricks_is_registered_and_in_ext_modules(self):
        self.assertIn("tricks", self.athena.PURE_TOOL_DISPATCH)
        self.assertIn("tricks", self.athena.EXT_MODULES)

    def test_dispatch_ops(self):
        cases = [
            {"op": "revshell", "lang": "python", "host": "10.1.1.1", "port": 4444},
            {"op": "gtfobin", "binary": "vim"},
            {"op": "lolbin", "name": "certutil"},
            {"op": "hash_mode", "type": "ntlmv2"},
            {"op": "capability_probe", "tools": ["python3"]},
            {"op": "comms", "mode": "listener", "local_port": 5555},
        ]
        for c in cases:
            out, err = self._call(c)
            self.assertIsNone(err, c)
            self.assertTrue(json.loads(out)["ok"], c)

    def test_dispatch_unknown_op_reports_ok_false(self):
        out, err = self._call({"op": "nope"})
        self.assertIsNone(err)
        self.assertFalse(json.loads(out)["ok"])

    def test_prompt_spec_mentions_tricks(self):
        self.assertIn("tricks", self.athena.PURE_TOOL_SPEC)


if __name__ == "__main__":
    unittest.main()
