"""v8.1 GUI behaviour — cards, scroll, shell, settings save.

Runs headless: the window needs a display for its widgets, so the shell test
runs under `xvfb-run` when no DISPLAY is set (the test skips itself if no
display can be had).  Everything else has no display requirement.

Run:  xvfb-run -a python3 -m unittest tests.test_gui_behaviour -q
"""

import os
import sys
import tempfile
import unittest
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import athena_gui as G


class TestCommandCardMeta(unittest.TestCase):
    """The command must come back whole from a wrapped COMMAND box, conf and
    ATT&CK split off — including a command line that contains the word
    EXECUTE (the old extractor dropped the whole first line whenever it did)."""

    BODY = (
        "   nmap -sV -sC -p- -T4 192.168.1.10 -oN recon_full.txt --min-rate  \n"
        "   2000 --max-retries 1 -Pn                                         \n"
        "                                                                    \n"
        "   conf:  GREEN ▶                                                   "
    )

    def test_wrapped_command_is_rejoined(self):
        conf, attack, cmd = G.CommandCard._extract_meta(
            self.BODY, "T1046 Network Service Discovery")
        self.assertEqual(conf, "green")
        self.assertEqual(attack, "T1046 Network Service Discovery")
        self.assertEqual(
            cmd,
            "nmap -sV -sC -p- -T4 192.168.1.10 -oN recon_full.txt --min-rate "
            "2000 --max-retries 1 -Pn")

    def test_conf_line_never_becomes_part_of_the_command(self):
        _conf, _attack, cmd = G.CommandCard._extract_meta(self.BODY)
        self.assertNotIn("conf:", cmd)
        self.assertNotIn("GREEN", cmd)

    def test_first_line_kept_when_it_mentions_execute(self):
        body = ("   echo 'EXECUTE' && nmap -sV 10.0.0.5\n"
                "\n"
                "   conf:  YELLOW ·")
        conf, attack, cmd = G.CommandCard._extract_meta(body)
        self.assertEqual(conf, "yellow")
        self.assertIsNone(attack)
        self.assertTrue(cmd.startswith("echo 'EXECUTE'"), cmd)

    def test_red_confidence(self):
        conf, _a, cmd = G.CommandCard._extract_meta(
            "   id\n\n   conf:  RED ✕")
        self.assertEqual(conf, "red")
        self.assertEqual(cmd, "id")

    def test_attack_taken_from_right_when_body_has_none(self):
        conf, attack, _cmd = G.CommandCard._extract_meta(
            "   whoami\n\n   conf:  GREEN ▶", "T1033 System Owner/User Discovery")
        self.assertEqual(conf, "green")
        self.assertTrue(attack.startswith("T1033"))

    def test_version_suffix_is_not_part_of_the_attack(self):
        _c, attack, _cmd = G.CommandCard._extract_meta(
            "   ls\n\n   conf:  GREEN ▶", "T1083 File and Directory v8.1")
        self.assertEqual(attack, "T1083 File and Directory")

    def test_legacy_inline_format_still_understood(self):
        conf, _a, cmd = G.CommandCard._extract_meta(
            "GREEN ▶ EXECUTE\nnmap -sV 10.0.0.5")
        self.assertEqual(conf, "green")
        self.assertEqual(cmd, "nmap -sV 10.0.0.5")


class TestFindingLine(unittest.TestCase):
    def test_finding_card_line(self):
        f = G.parse_finding_line(
            "  ● 🌐  ip             192.168.1.10 [n1] T1046")
        self.assertTrue(f["verified"])
        self.assertEqual(f["ftype"], "ip")
        self.assertEqual(f["value"], "192.168.1.10")
        self.assertEqual(f["node"], "n1")
        self.assertEqual(f["attack"], "T1046")

    def test_findings_card_line_without_node(self):
        f = G.parse_finding_line("  ○ 🔌  port           22/tcp ssh")
        self.assertFalse(f["verified"])
        self.assertEqual(f["ftype"], "port")
        self.assertEqual(f["value"], "22/tcp ssh")
        self.assertEqual(f["node"], "")
        self.assertEqual(f["attack"], "")

    def test_not_a_finding(self):
        self.assertIsNone(G.parse_finding_line("just some output"))


class TestSettingsSave(unittest.TestCase):
    """Save writes settings.json (0600), exports the key to the environment,
    and touches ~/.bashrc / ~/.zshrc at most once per key."""

    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.home = self.tmp.name
        self.settings_path = os.path.join(self.home, "settings.json")
        self.bashrc = os.path.join(self.home, ".bashrc")
        self.zshrc = os.path.join(self.home, ".zshrc")
        with open(self.bashrc, "w") as _f: _f.write("# existing\n")
        with open(self.zshrc, "w") as _f: _f.write("# existing zsh\n")
        self._patches = [
            mock.patch.object(G, "ATHENA_HOME", self.home),
            mock.patch.object(G, "SETTINGS_PATH", self.settings_path),
            mock.patch.object(G, "CONFIG_PATH", os.path.join(self.home, "config.json")),
            mock.patch.dict(os.environ, {}, clear=False),
        ]
        for p in self._patches:
            p.start()
        os.environ.pop("GROQ_API_KEY", None)
        os.environ.pop("OPENROUTER_API_KEY", None)

    def tearDown(self):
        for p in reversed(self._patches):
            p.stop()
        self.tmp.cleanup()

    def test_persist_shell_rc_line_appends_once(self):
        home = self.home
        with mock.patch.dict(os.environ, {"HOME": home}):
            ok1 = G.persist_shell_rc_line("GROQ_API_KEY", "gsk_test")
            self.assertTrue(ok1)
            self.assertFalse(G.persist_shell_rc_line("GROQ_API_KEY", "gsk_test"))
        with open(self.bashrc) as _f: bash = _f.read()
        self.assertEqual(bash.count("GROQ_API_KEY"), 1)
        self.assertIn("export GROQ_API_KEY=gsk_test", bash)
        self.assertIn("# existing", bash)

    def test_persist_does_not_strip_other_provider_keys(self):
        with mock.patch.dict(os.environ, {"HOME": self.home}):
            G.persist_shell_rc_line("OPENROUTER_API_KEY", "sk-or-1")
            G.persist_shell_rc_line("GROQ_API_KEY", "gsk_test")
            G.persist_shell_rc_line("GROQ_API_KEY", "gsk_test")
        with open(self.bashrc) as _f: bash = _f.read()
        self.assertIn("OPENROUTER_API_KEY", bash)
        self.assertEqual(bash.count("GROQ_API_KEY"), 1)

    def test_persist_updates_changed_value_in_place(self):
        with mock.patch.dict(os.environ, {"HOME": self.home}):
            G.persist_shell_rc_line("GROQ_API_KEY", "gsk_one")
            G.persist_shell_rc_line("GROQ_API_KEY", "gsk_two")
        with open(self.bashrc) as _f: bash = _f.read()
        self.assertEqual(bash.count("GROQ_API_KEY"), 1)
        self.assertIn("gsk_two", bash)
        self.assertNotIn("gsk_one", bash)

    def test_save_settings_file_is_0600(self):
        ok = G.save_settings({"provider_keys": {"groq": "gsk_x"},
                              "temperature": 0.2})
        self.assertTrue(ok)
        self.assertEqual(os.stat(self.settings_path).st_mode & 0o777, 0o600)


class TestWindowShell(unittest.TestCase):
    """Builds the real window; no athena.py is spawned.  When no display is
    set the class starts its own Xvfb for the duration of the test."""

    @classmethod
    def setUpClass(cls):
        import gi
        gi.require_version("Gtk", "4.0")
        gi.require_version("Adw", "1")
        from gi.repository import Adw, Gio, Gtk
        cls._xvfb = None
        if not (os.environ.get("DISPLAY") or os.environ.get("WAYLAND_DISPLAY")):
            import shutil
            import subprocess
            xvfb = shutil.which("Xvfb")
            if not xvfb:
                raise unittest.SkipTest("no display and no Xvfb")
            r, w = os.pipe()
            cls._xvfb = subprocess.Popen(
                [xvfb, "-screen", "0", "1280x800x24", "-displayfd", str(w)],
                stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                pass_fds=(w,))
            os.close(w)
            with os.fdopen(r) as rf:
                disp = rf.readline().strip()
            os.environ["DISPLAY"] = f":{disp}"
        cls.tmp = tempfile.TemporaryDirectory()
        cls._patches = [
            mock.patch.object(G, "ATHENA_HOME", cls.tmp.name),
            mock.patch.object(G, "SETTINGS_PATH",
                              os.path.join(cls.tmp.name, "settings.json")),
            mock.patch.object(G, "CONFIG_PATH",
                              os.path.join(cls.tmp.name, "config.json")),
        ]
        for p in cls._patches:
            p.start()
        cls.app = Adw.Application(
            application_id="io.thepriest.AthenaTestShell",
            flags=Gio.ApplicationFlags.NON_UNIQUE)
        try:
            cls.app.register(None)
        except Exception:
            pass
        G.load_css()
        cls.win = G.AthenaWindow(application=cls.app)
        cls.Adw = Adw
        cls.Gtk = Gtk

    @classmethod
    def tearDownClass(cls):
        try:
            cls.win._process and cls.win._process.stop()
        except Exception:
            pass
        for p in reversed(cls._patches):
            p.stop()
        cls.tmp.cleanup()
        if getattr(cls, "_xvfb", None) is not None:
            cls._xvfb.terminate()
            try:
                cls._xvfb.wait(timeout=3)
            except Exception:
                cls._xvfb.kill()

    def test_navigation_split_view_is_the_shell(self):
        self.assertIsInstance(self.win.split, self.Adw.NavigationSplitView)
        sidebar = self.win.split.get_sidebar()
        content = self.win.split.get_content()
        self.assertIsInstance(sidebar, self.Adw.NavigationPage)
        self.assertIsInstance(content, self.Adw.NavigationPage)

    def test_every_page_exists(self):
        for key in ("session", "overview", "findings", "engines",
                    "models", "settings", "logs"):
            self.assertIn(key, self.win._page_pairs, key)
            self.assertIn(key, self.win._nav_rows, key)

    def test_switching_pages_sets_the_content_toolbar_view(self):
        for key in ("overview", "findings", "engines", "models", "logs",
                    "settings", "session"):
            self.win._show_page(key)
            self.assertEqual(self.win._current_page, key)
            child = self.win._content_page.get_child()
            self.assertIsInstance(child, self.Adw.ToolbarView)

    def test_session_page_is_the_default(self):
        self.win._show_page("session")
        self.assertIs(self.win._content_page.get_child(), self.win._session_tb)

    def test_header_has_window_title_and_activity_dot(self):
        self.assertIsNotNone(self.win._activity_dot)
        self.assertIn("status-dot", self.win._activity_dot.get_css_classes())

    def test_status_bar_reaches_the_overview(self):
        text = ("192.168.1.10 │ web │ groq/openai/gpt-oss-120b │ "
                "✓3/?5 │ ATT&CK ×7 │ ●SCOPE")
        self.win._update_status_pills(text)
        self.assertIn("192.168.1.10", self.win._overview._kv["target"].get_label())
        self.assertEqual(self.win._overview._tile_labels["verified"].get_label(), "3")
        self.assertEqual(self.win._overview._tile_labels["turns"].get_label(), "0")
        self.assertIn("SCOPE ON", self.win._overview._kv["scope"].get_label())

    def test_feed_renders_a_command_card_and_shows_the_decision_bar(self):
        self.win._conversation.clear()
        self.win._conversation.handle_event({
            "type": "panel", "title": "COMMAND",
            "right": "T1046 Network Service Discovery",
            "body": "   nmap -sV 10.0.0.5\n\n   conf:  GREEN ▶"})
        cards = self.win._conversation.cards
        self.assertTrue(cards)
        cmd = cards[-1]
        self.assertIsInstance(cmd, G.CommandCard)
        self.assertEqual(cmd.command, "nmap -sV 10.0.0.5")
        self.assertFalse(cmd._decision_bar.get_visible())
        self.win._conversation.handle_event({"type": "prompt_ynq", "text": "y run"})
        self.assertTrue(cmd._decision_bar.get_visible())

    def test_feed_renders_every_panel_kind(self):
        self.win._conversation.clear()
        for title, body in (
                ("TURN 1", "  target x\n  🔍 RECON SPECIALIST"),
                ("THOUGHT", "▎ think"),
                ("DISPATCH", "nmap →\n  nmap -sV x"),
                ("COMMAND", "   id\n\n   conf:  GREEN ▶"),
                ("RESULT", "  ok"),
                ("FINDINGS +1", "  ● 🌐  ip  1.2.3.4 T1046"),
                ("MANUAL PLAYBOOK", "1. step one"),
                ("⛔ TOOL DISPATCH FAILED", "  boom")):
            self.win._conversation.handle_event(
                {"type": "panel", "title": title, "right": "", "body": body})
        kinds = [type(c).__name__ for c in self.win._conversation.cards]
        for want in ("TurnHeader", "ThoughtCard", "DispatchCard", "CommandCard",
                     "ResultCard", "FindingsCard", "ManualPlaybookCard",
                     "ErrorCard"):
            self.assertIn(want, kinds, kinds)

    def test_result_card_keeps_every_line_behind_the_expander(self):
        self.win._conversation.clear()
        body = "\n".join(f"  line {i}" for i in range(60))
        self.win._conversation.handle_event(
            {"type": "panel", "title": "RESULT", "right": "", "body": body})
        card = self.win._conversation.cards[-1]
        self.assertIsInstance(card, G.ResultCard)
        self.assertEqual(card._hidden, 60 - G.ResultCard.PREVIEW_LINES)
        hidden_lbl = card._revealer.get_child()
        self.assertIn("line 59", hidden_lbl.get_label())
        self.assertIn("line 14", hidden_lbl.get_label())

    def test_thought_card_is_collapsed_and_toggles(self):
        self.win._conversation.clear()
        self.win._conversation.handle_event(
            {"type": "panel", "title": "THOUGHT", "right": "",
             "body": "▎ long reasoning here"})
        card = self.win._conversation.cards[-1]
        self.assertIsInstance(card, G.ThoughtCard)
        self.assertFalse(card._revealer.get_reveal_child())
        card.toggle()
        self.assertTrue(card._revealer.get_reveal_child())

    def test_findings_feed_into_the_findings_page(self):
        self.win._findings_page._findings.clear()
        self.win._conversation.handle_event({
            "type": "panel", "title": "FINDINGS +1", "right": "",
            "body": "  ● 🌐  ip             192.168.1.10 [n1] T1046"})
        self.assertEqual(self.win._findings_page.count(), 1)

    def test_wizard_start_disabled_until_a_target(self):
        wiz = G.EngagementWizard.__new__(G.EngagementWizard)
        wiz._dlg = None
        wiz._ip = self.Gtk.Entry()
        wiz._dom = self.Gtk.Entry()
        self.assertFalse(wiz.is_valid())
        wiz._ip.set_text("10.0.0.5")
        self.assertTrue(wiz.is_valid())
        wiz._ip.set_text("")
        wiz._dom.set_text("example.com")
        self.assertTrue(wiz.is_valid())


if __name__ == "__main__":
    unittest.main()
