"""v7.9 regression tests for what was fixed in this release.

Run:  python3 -m unittest tests.test_release -q
"""

import io
import os
import re
import sys
import unittest
from contextlib import redirect_stdout
from unittest import mock

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import athena                                   # noqa: E402
from athena_ext import providers as P           # noqa: E402


# ── model ranking / fallback ──────────────────────────────────────────

class TestModelChain(unittest.TestCase):
    def test_rank_prefers_gpt_oss_over_refusing_qwen(self):
        ranked = P.rank_models(["allam-2-7b", "qwen/qwen3.8-27b",
                                "openai/gpt-oss-120b"])
        self.assertEqual(ranked[0], "openai/gpt-oss-120b")
        self.assertEqual(ranked[-1], "allam-2-7b")

    def test_pin_puts_model_at_chain_head(self):
        st = P.pin({}, "groq", "openai/gpt-oss-120b")
        self.assertEqual(st["active_model"], "groq/openai/gpt-oss-120b")
        chain = P.build_chain(st, live=False)
        self.assertEqual(chain[0][0], "openai/gpt-oss-120b")
        self.assertEqual(chain[0][2], "groq")


class _FakeMsg:
    def __init__(self, content="", reasoning_content=""):
        self.content = content
        self.reasoning_content = reasoning_content
        self.reasoning = reasoning_content


class _FakeChoice:
    def __init__(self, msg, finish_reason="stop"):
        self.message = msg
        self.finish_reason = finish_reason


class _FakeCompletion:
    def __init__(self, msg, finish_reason="stop"):
        self.choices = [_FakeChoice(msg, finish_reason)]


class _FakeCreate:
    """Serves canned results or raises canned errors, recording calls."""

    def __init__(self, script):
        self.script = list(script)
        self.calls = []

    def __call__(self, **kw):
        self.calls.append(kw)
        item = self.script.pop(0)
        if isinstance(item, Exception):
            raise item
        return item


class _FakeChat:
    def __init__(self, create):
        self.completions = type("C", (), {"create": staticmethod(create)})()


class _FakeClient:
    def __init__(self, create):
        self.chat = _FakeChat(create)


def _session_with_client(create, settings=None):
    s = athena.AthenaSession.__new__(athena.AthenaSession)
    s.settings = settings or {"temperature": 0.2, "max_tokens": 4096}
    s.clients = {"groq": _FakeClient(create)}
    return s


class TestCallProvider(unittest.TestCase):
    def test_otpm_too_large_retries_same_model_with_smaller_budget(self):
        err = RuntimeError(
            "Error code: 429 - Request too large for model `qwen/qwen3.8-27b` "
            "... on output tokens per minute (OTPM): Limit 1000, Requested 1220")
        create = _FakeCreate([err, _FakeCompletion(_FakeMsg("OK"))])
        s = _session_with_client(create)
        out = s._call_provider([{"role": "user", "content": "hi"}],
                               "qwen/qwen3.8-27b", "groq", 4096)
        self.assertEqual(out, "OK")
        self.assertEqual(len(create.calls), 2)
        self.assertEqual(create.calls[0]["max_tokens"], 4096)
        self.assertLess(create.calls[1]["max_tokens"], 4096)
        self.assertEqual(create.calls[1]["model"], "qwen/qwen3.8-27b")

    def test_non_limit_error_is_not_retried(self):
        create = _FakeCreate([RuntimeError("HTTP 401 Invalid API Key")])
        s = _session_with_client(create)
        with self.assertRaises(RuntimeError):
            s._call_provider([{"role": "user", "content": "hi"}],
                             "openai/gpt-oss-120b", "groq", 4096)
        self.assertEqual(len(create.calls), 1)

    def test_reasoning_content_recovered_when_content_empty(self):
        create = _FakeCreate([_FakeCompletion(
            _FakeMsg(content="", reasoning_content="[THOUGHT]x[/THOUGHT]"),
            finish_reason="length")])
        s = _session_with_client(create)
        out = s._call_provider([{"role": "user", "content": "hi"}],
                               "openai/gpt-oss-120b", "groq", 16)
        self.assertIn("[THOUGHT]", out)

    def test_truly_empty_completion_raises(self):
        create = _FakeCreate([_FakeCompletion(_FakeMsg("", ""), "stop")])
        s = _session_with_client(create)
        with self.assertRaises(RuntimeError):
            s._call_provider([{"role": "user", "content": "hi"}],
                             "openai/gpt-oss-120b", "groq", 64)


# ── REPL dispatch ─────────────────────────────────────────────────────

class _DispatchSession(athena.AthenaSession):
    """An AthenaSession whose REPL dependencies are stubbed so that a single
    line of input can be pushed through the real dispatch chain."""

    def __init__(self, line):
        self._line = line
        self.called = []
        self.target_info = {"ip": "10.0.0.5", "domain": "", "notes": ""}
        self.current_agent = "recon"
        self.ptt = athena.PTT(goal="t")
        self.attack_techniques_used = set()
        self.scope = athena.ScopeConfig()
        self.logfile = None
        self.history = []
        self.command_history = []

    def _current_model_name(self):
        return "test"

    def _log(self, *_a, **_k):
        pass

    def _generate_report(self):
        pass

    def show_help(self):
        pass

    def set_target(self):
        pass

    def show_memory(self, ui):
        self.called.append(("memory", ui))

    def run_zday(self, ui):
        self.called.append(("zday", ui))

    def run_codescan(self, ui):
        self.called.append(("codescan", ui))

    def _agent_loop(self, ui, workflow_key=None):
        self.called.append(("agent", ui))


class TestReplDispatch(unittest.TestCase):
    def _run(self, line):
        s = _DispatchSession(line)
        with mock.patch("builtins.input", side_effect=[line, EOFError]), \
                mock.patch.object(athena.time, "sleep", lambda *_a: None), \
                mock.patch.object(athena, "boot_sequence_lines", lambda: []):
            buf = io.StringIO()
            with redirect_stdout(buf):
                s.repl()
        return s.called

    def test_zday_with_path_reaches_run_zday(self):
        called = self._run("zday /tmp/somecode")
        self.assertEqual(called, [("zday", "zday /tmp/somecode")])

    def test_codescan_with_path_reaches_run_codescan(self):
        called = self._run("codescan ./src")
        self.assertEqual(called, [("codescan", "codescan ./src")])

    def test_memory_with_query_reaches_show_memory(self):
        called = self._run("memory target ports")
        self.assertEqual(called, [("memory", "memory target ports")])

    def test_bare_commands_still_work(self):
        self.assertEqual(self._run("zday")[0][0], "zday")
        self.assertEqual(self._run("sast")[0][0], "codescan")
        self.assertEqual(self._run("mem")[0][0], "memory")

    def test_plain_objective_still_goes_to_agent(self):
        called = self._run("enumerate the web app")
        self.assertEqual(called, [("agent", "enumerate the web app")])


# ── GUI stylesheet ────────────────────────────────────────────────────

class TestWizardStyles(unittest.TestCase):
    def test_wizard_classes_are_defined(self):
        with open(os.path.join(ROOT, "athena_gui.py"), encoding="utf-8") as fh:
            src = fh.read()
        css = re.search(r'CSS = """(.*?)"""', src, re.S).group(1)
        for cls in ("wizard-entry", "wizard-label", "wizard-sub"):
            self.assertIn("." + cls, css, f"{cls} has no CSS rule")


if __name__ == "__main__":
    unittest.main()
