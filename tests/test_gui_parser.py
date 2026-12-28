"""v8.1 parser tests — the GUI must read the boxes the CLI really prints.

Every sample below is produced by calling athena.py's own render functions,
so the tests break the moment either side of the protocol drifts.

Run:  python3 -m unittest tests.test_gui_parser -q
"""

import os
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import athena
import athena_gui as G


def events_for(text: str):
    return G.parse_capture(text)


def panels(events):
    return [e for e in events if e.get("type") == "panel"]


class TestPanelParser(unittest.TestCase):
    def test_turn_box_parses_with_right_version(self):
        ev = panels(events_for(athena.turn_box(
            3, "192.168.1.10", "recon", "groq/openai/gpt-oss-120b",
            1, 2, 4, "n7")))
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["title"], "TURN 3")
        self.assertEqual(ev[0]["right"], "v" + athena.VERSION)
        self.assertIn("target 192.168.1.10", ev[0]["body"])
        self.assertIn("node n7", ev[0]["body"])
        self.assertIn("ATT&CK ×4", ev[0]["body"])
        self.assertIn("RECON SPECIALIST", ev[0]["body"])

    def test_thought_card_parses(self):
        ev = panels(events_for(athena.thought_card(
            "Scan the two web ports before anything else.", "web")))
        self.assertEqual(len(ev), 1)
        self.assertEqual(ev[0]["title"], "THOUGHT")
        self.assertEqual(ev[0]["right"], "")
        self.assertIn("Scan the two web ports", ev[0]["body"])
        # the ▎ marker survives so ThoughtCard can strip it (or not)
        self.assertIn("▎", ev[0]["body"])

    def test_command_card_conf_and_attack_in_right(self):
        ev = panels(events_for(athena.command_card(
            "nmap -sV -p 80,443 192.168.1.10", conf="green",
            attack_id="T1046", attack_name="Network Service Discovery")))
        self.assertEqual(len(ev), 1)
        e = ev[0]
        self.assertEqual(e["title"], "COMMAND")
        self.assertTrue(e["right"].startswith("T1046"), e["right"])
        self.assertIn("nmap -sV", e["body"])
        self.assertRegex(e["body"], r"conf:\s+GREEN")

    def test_verification_card_title(self):
        ev = panels(events_for(athena.command_card(
            "curl -s http://192.168.1.10/flag.txt", conf="yellow", verify=True)))
        self.assertEqual(ev[0]["title"], "VERIFICATION")
        self.assertRegex(ev[0]["body"], r"conf:\s+YELLOW")

    def test_result_box_parses(self):
        ev = panels(events_for(athena.result_box(
            "PORT   STATE SERVICE\n22/tcp open  ssh\n80/tcp open  http")))
        self.assertEqual(ev[0]["title"], "RESULT")
        self.assertIn("22/tcp open  ssh", ev[0]["body"])

    def test_findings_card_parses(self):
        ev = panels(events_for(athena.findings_card(
            2, ["🌐  ip           192.168.1.10 T1046",
                "🔌  port         22/tcp ssh"])))
        self.assertEqual(ev[0]["title"], "FINDINGS +2")
        self.assertIn("192.168.1.10", ev[0]["body"])
        self.assertIn("22/tcp ssh", ev[0]["body"])

    def test_manual_playbook_single_dash_border(self):
        ev = panels(events_for(athena.panel(
            "MANUAL PLAYBOOK", ["1. Try default creds", "2. Check .git"])))
        self.assertEqual(ev[0]["title"], "MANUAL PLAYBOOK")
        self.assertEqual(ev[0]["right"], "")
        self.assertIn("1. Try default creds", ev[0]["body"])
        self.assertIn("2. Check .git", ev[0]["body"])

    def test_dispatch_card_parses(self):
        ev = panels(events_for(athena.dispatch_card(
            "nmap", "nmap -sV 192.168.1.10", attack_id="T1046",
            attack_name="Network Service Discovery")))
        self.assertEqual(ev[0]["title"], "DISPATCH")
        self.assertTrue(ev[0]["right"].startswith("T1046"))
        self.assertIn("nmap →", ev[0]["body"])

    def test_error_alert_parses(self):
        ev = panels(events_for(athena.error_alert(
            "TOOL DISPATCH FAILED", "command not found", hint="retry once")))
        self.assertEqual(len(ev), 1)
        self.assertIn("TOOL DISPATCH FAILED", ev[0]["title"])
        self.assertIn("command not found", ev[0]["body"])
        self.assertIn("retry once", ev[0]["body"])

    def test_in_process_panel_parses(self):
        ev = panels(events_for(athena.panel(
            "IN-PROCESS · pentest_plan", ["step one", "step two"], color="36")))
        self.assertEqual(ev[0]["title"], "IN-PROCESS · pentest_plan")
        self.assertIn("step one", ev[0]["body"])

    def test_ansi_is_stripped_not_leaked(self):
        raw = athena.command_card("id", conf="green")
        self.assertIn("\033[", raw)                 # the CLI really colours it
        ev = panels(events_for(raw))
        for field in ("title", "right", "body"):
            self.assertNotIn("\033", ev[0][field])
            self.assertNotIn("[0m", ev[0][field])

    def test_classify_matches_the_title(self):
        cases = {
            "MANUAL PLAYBOOK": "manual",
            "THOUGHT": "thought",
            "DISPATCH": "dispatch",
            "COMMAND": "command",
            "VERIFICATION": "verify",
            "RESULT": "result",
            "FINDINGS +3": "findings",
            "⛔ TOOL DISPATCH FAILED": "error",
            "TURN 1": "turn",
            "IN-PROCESS · tricks": "info",
        }
        for title, kind in cases.items():
            self.assertEqual(G.classify_panel_title(title), kind, title)


class TestStatusAndPrompts(unittest.TestCase):
    def test_status_bar_parsed(self):
        line = athena.status_bar("192.168.1.10", "web", "groq/gpt-oss", 3, 5, 7, True)
        evs = events_for(line)
        self.assertEqual(len(evs), 1)
        self.assertEqual(evs[0]["type"], "status")
        st = G.parse_status(evs[0]["text"])
        self.assertEqual(st["target"], "192.168.1.10")
        self.assertEqual(st["agent"], "web")
        self.assertIn("groq/gpt-oss", st["model"])
        self.assertEqual(st["verified"], "3")
        self.assertEqual(st["unverified"], "5")
        self.assertEqual(st["techniques"], "7")
        self.assertEqual(st["scope_on"], "1")

    def test_status_scope_off(self):
        st = G.parse_status(G.parse_status(
            events_for(athena.status_bar("t", "a", "m", 0, 0, 0, False)
                       )[0]["text"])["raw"])
        self.assertEqual(st["scope_on"], "0")

    def test_priest_prompt_detected(self):
        evs = events_for("\x1b[35m\x1b[1m  ⚔ priest \x1b[0m\x1b[35m›\x1b[0m ")
        types = [e["type"] for e in evs]
        self.assertIn("prompt_text", types)
        pe = [e for e in evs if e["type"] == "prompt_text"][0]
        self.assertEqual(pe["kind"], "priest")

    def test_ynq_prompt_detected(self):
        evs = events_for("   y run   n skip   q quit  › ")
        self.assertEqual(evs[-1]["type"], "prompt_ynq")

    def test_field_prompt_detected(self):
        evs = events_for("   IP / CIDR range : ")
        self.assertEqual(evs[-1]["type"], "prompt_text")
        self.assertEqual(evs[-1]["kind"], "field")

    def test_password_prompt_detected(self):
        evs = events_for("   sudo password: ")
        self.assertEqual(evs[-1]["type"], "prompt_password")

    def test_pty_echo_of_our_own_input_is_not_text(self):
        text = ("── New Engagement ──\n"
                "   IP / CIDR range : 10.0.0.5\r\n"
                "  ⚔ priest › enumerate the web app\r\n"
                "   ⚔ RECON SPECIALIST  working\n")
        evs = events_for(text)
        texts = [e["text"] for e in evs if e["type"] == "text"]
        self.assertFalse(any("⚔ priest › enumerate" in t for t in texts), texts)
        self.assertTrue(any("RECON SPECIALIST" in t for t in texts), texts)


class TestFullTranscript(unittest.TestCase):
    """A whole session the way the pty delivers it, every panel type once."""

    def build_transcript(self) -> str:
        parts = [
            "ATHENA v8.0", "",
            "   voices:  ⚔ priest you  ◈ ATHENA framework",
            athena.turn_box(1, "192.168.1.10", "recon",
                            "groq/openai/gpt-oss-120b", 0, 0, 0, "n1"),
            athena.thought_card("I will enumerate open ports first.", "recon"),
            athena.dispatch_card("nmap", "nmap -sV 192.168.1.10",
                                 attack_id="T1046",
                                 attack_name="Network Service Discovery"),
            athena.command_card("nmap -sV -p- 192.168.1.10 -oN scan.txt",
                                conf="green", attack_id="T1046",
                                attack_name="Network Service Discovery"),
            athena.result_box("PORT   STATE SERVICE\n22/tcp open  ssh\n80/tcp open  http"),
            athena.findings_card(2, ["🌐  ip           192.168.1.10 T1046",
                                     "🔌  port         22/tcp ssh"]),
            athena.panel("MANUAL PLAYBOOK", ["1. Open the login page",
                                             "2. Try admin:admin"]),
            athena.error_alert("TOOL DISPATCH FAILED", "no such tool",
                               hint="rephrase"),
            athena.panel("IN-PROCESS · pentest_plan", ["plan line"], color="36"),
            athena.status_bar("192.168.1.10", "recon", "groq/gpt-oss", 2, 0, 1, True),
            "\x1b[35m\x1b[1m  ⚔ priest \x1b[0m\x1b[35m›\x1b[0m ",
        ]
        return "\n".join(parts)

    def test_every_panel_kind_appears(self):
        evs = events_for(self.build_transcript())
        kinds = {G.classify_panel_title(e["title"]) for e in panels(evs)}
        for want in ("turn", "thought", "dispatch", "command", "result",
                     "findings", "manual", "error", "info"):
            self.assertIn(want, kinds, f"missing panel kind {want}: {kinds}")
        self.assertIn("status", [e["type"] for e in evs])
        self.assertIn("prompt_text", [e["type"] for e in evs])

    def test_no_panel_falls_back_to_empty_title(self):
        evs = events_for(self.build_transcript())
        for e in panels(evs):
            self.assertTrue(e["title"].strip(), e)
            self.assertTrue(e["body"].strip(), e)
            self.assertNotIn("│", e["body"])

    def test_recorded_session_log_replays(self):
        """~/.athena/logs/session_*.txt is the CLI's plain-text log (no boxes);
        it must replay without crashing and produce text events."""
        import glob
        logs = sorted(glob.glob(os.path.join(G.LOG_DIR, "session_*.txt")))
        if not logs:
            self.skipTest("no recorded session logs on this machine")
        with open(logs[-1], errors="replace") as f:
            text = f.read()
        evs = events_for(text)
        self.assertTrue(any(e["type"] == "text" for e in evs))


if __name__ == "__main__":
    unittest.main()
