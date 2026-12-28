#!/usr/bin/env python3
# ╔══════════════════════════════════════════════════════════════════╗
# ║       ATHENA GUI — Mission console · v8.1                        ║
# ║                                                                  ║
# ║   libadwaita workstation for the confirmation-gated Athena agent.║
# ║                                                                  ║
# ║   · NavigationSplitView shell: Session · Overview · Findings ·   ║
# ║     Engines · Models · Settings · Logs                           ║
# ║   · Panel parser that reads the real CLI boxes (ANSI, one-dash   ║
# ║     titles, right-hand metadata)                                 ║
# ║   · Cards: command (conf pill, ATT&CK, Run/Skip/Quit), result    ║
# ║     (expandable), thought (collapsed), findings (clickable)      ║
# ║   · Settings as a PreferencesPage — providers, live models,      ║
# ║     generation, opt-in engines, Save + Restart toast             ║
# ║   · Engagement wizard with validation                            ║
# ║   · One token block; libadwaita card primitive; no gradients     ║
# ║   · Drives the unmodified athena.py over a pty                   ║
# ╚══════════════════════════════════════════════════════════════════╝

from __future__ import annotations

import os
import sys
import re
import json
import pty
import fcntl
import termios
import struct
import signal
import subprocess
import shlex
import threading
import time
from typing import Callable, Optional, List, Dict, Any, Tuple

import gi

gi.require_version("Gtk", "4.0")
gi.require_version("Adw", "1")

from gi.repository import Adw, Gdk, Gio, GLib, GObject, Gtk, Pango


# ═════════════════════════════════════════════════════════════════════
# CONSTANTS
# ═════════════════════════════════════════════════════════════════════

APP_ID = "io.thepriest.Athena"
VERSION = "8.1"

ATHENA_HOME = os.path.expanduser("~/.athena")
LOG_DIR = os.path.join(ATHENA_HOME, "logs")
CONFIG_PATH = os.path.join(ATHENA_HOME, "config.json")
SETTINGS_PATH = os.path.join(ATHENA_HOME, "settings.json")

SCRIPT_CANDIDATES = [
    os.environ.get("ATHENA_SCRIPT", ""),
    "/opt/athena5/athena.py",
    os.path.expanduser("~/.local/share/athena5/athena.py"),
    os.path.expanduser("~/Documents/athena5/athena.py"),
    os.path.expanduser("~/athena5/athena.py"),
    os.path.join(os.path.dirname(os.path.abspath(__file__)), "athena.py"),
]


def find_athena_script() -> Optional[str]:
    for c in SCRIPT_CANDIDATES:
        if c and os.path.isfile(c):
            return c
    return None


# ═════════════════════════════════════════════════════════════════════
# CONFIG — persistent settings, survives across launches
# ═════════════════════════════════════════════════════════════════════

class Config:
    DEFAULTS: Dict[str, Any] = {
        "groq_api_key": "",
        "last_target":  {"ip": "", "domain": "", "notes": "", "goal": ""},
    }

    @classmethod
    def load(cls) -> Dict[str, Any]:
        os.makedirs(ATHENA_HOME, exist_ok=True)
        data = dict(cls.DEFAULTS)
        try:
            with open(CONFIG_PATH) as f:
                data.update(json.load(f))
        except (OSError, json.JSONDecodeError):
            pass
        return data

    @classmethod
    def save(cls, data: Dict[str, Any]) -> None:
        os.makedirs(ATHENA_HOME, exist_ok=True)
        try:
            tmp = CONFIG_PATH + ".tmp"
            with open(tmp, "w") as f:
                json.dump(data, f, indent=2)
            os.replace(tmp, CONFIG_PATH)
            os.chmod(CONFIG_PATH, 0o600)
        except OSError:
            pass

    @classmethod
    def get(cls, key: str) -> Any:
        return cls.load().get(key, cls.DEFAULTS.get(key))

    @classmethod
    def set(cls, key: str, value: Any) -> None:
        data = cls.load()
        data[key] = value
        cls.save(data)


# ═════════════════════════════════════════════════════════════════════
# SHARED SETTINGS  (~/.athena/settings.json — same file athena.py uses)
# ═════════════════════════════════════════════════════════════════════

def load_settings() -> Dict[str, Any]:
    try:
        if os.path.exists(SETTINGS_PATH):
            with open(SETTINGS_PATH) as f:
                d = json.load(f)
            if isinstance(d, dict):
                return d
    except (OSError, json.JSONDecodeError):
        pass
    return {}


def save_settings(data: Dict[str, Any]) -> bool:
    os.makedirs(ATHENA_HOME, exist_ok=True)
    try:
        tmp = SETTINGS_PATH + ".tmp"
        with open(tmp, "w") as f:
            json.dump(data, f, indent=2)
        os.replace(tmp, SETTINGS_PATH)
        os.chmod(SETTINGS_PATH, 0o600)
        return True
    except OSError:
        return False


def load_providers_module():
    """Import athena_ext.providers from the install dir, or None.

    Keeps the GUI DRY (one provider registry) without making the GUI depend on
    the CLI starting first.  Fail-soft: None just means a static provider list.
    """
    script = find_athena_script()
    if script:
        d = os.path.dirname(script)
        if d and d not in sys.path:
            sys.path.insert(0, d)
    try:
        from athena_ext import providers as _p   # type: ignore
        return _p
    except Exception:
        return None


def load_bridge_module():
    """Import athena_ext.bridge (the in-process engine registry), or None."""
    script = find_athena_script()
    if script:
        d = os.path.dirname(script)
        if d and d not in sys.path:
            sys.path.insert(0, d)
    try:
        from athena_ext import bridge as _b   # type: ignore
        return _b
    except Exception:
        return None


# Static fallback so the Settings page still works if athena_ext is missing.
STATIC_PROVIDERS = [
    ("groq", "Groq", "GROQ_API_KEY", True),
    ("cerebras", "Cerebras (free)", "CEREBRAS_API_KEY", True),
    ("siliconflow", "SiliconFlow", "SILICONFLOW_API_KEY", False),
    ("openrouter", "OpenRouter (free tiers)", "OPENROUTER_API_KEY", True),
    ("together", "Together AI", "TOGETHER_API_KEY", True),
    ("mistral", "Mistral (free tier)", "MISTRAL_API_KEY", True),
    ("deepseek", "DeepSeek", "DEEPSEEK_API_KEY", False),
    ("google", "Google Gemini", "GEMINI_API_KEY", True),
    ("openai", "OpenAI", "OPENAI_API_KEY", False),
    ("xai", "xAI Grok", "XAI_API_KEY", False),
    ("ollama", "Ollama (local)", "", True),
]

# Opt-in engines (sensitive — off by default), as shown on the Settings page.
OPTIN_ENGINES = (
    ("skills_enabled", "Skills (sandboxed code)",
     "Let Athena write & run helper scripts in the bubblewrap sandbox."),
    ("mcp_enabled", "MCP servers",
     "Connect stdio MCP servers from ~/.athena/mcp.json."),
    ("reach_enabled", "Reach (semantic web/GitHub)",
     "External search surface; output is webshield-sanitised."),
)


def plain_markup(widget) -> None:
    """Adw titles/subtitles/descriptions are parsed as Pango markup unless
    told otherwise; a provider label or target with `&` or `<` would then be
    dropped with a warning.  Call on every Adw row/group we build."""
    for setter in ("set_use_markup",):
        fn = getattr(widget, setter, None)
        if fn is not None:
            try:
                fn(False)
            except Exception:
                pass
    for getter_setter in (("get_title", "set_title"),
                          ("get_subtitle", "set_subtitle"),
                          ("get_description", "set_description")):
        getter, setter = getter_setter
        if hasattr(widget, getter) and hasattr(widget, setter):
            try:
                text = getattr(widget, getter)()
                if text:
                    getattr(widget, setter)(text)
            except Exception:
                pass


def esc_markup(text: Any) -> str:
    """Escape text for Adw titles/descriptions when use-markup can't be turned off."""
    return (str(text).replace("&", "&amp;").replace("<", "&lt;")
            .replace(">", "&gt;"))


def provider_rows() -> List[Dict[str, Any]]:
    """[{provider,label,env,free}] — from the live registry when possible."""
    mod = load_providers_module()
    if mod is not None:
        try:
            rows = []
            for p in mod.ORDER:
                meta = mod.REGISTRY.get(p, {})
                rows.append({"provider": p, "label": meta.get("label", p),
                             "env": meta.get("env", ""), "free": meta.get("free", False)})
            if rows:
                return rows
        except Exception:
            pass
    return [{"provider": p, "label": l, "env": e, "free": f}
            for (p, l, e, f) in STATIC_PROVIDERS]


def persist_shell_rc_line(name: str, value: str) -> bool:
    """Append `export NAME=value` to ~/.bashrc / ~/.zshrc once.

    Append-only: an existing line for the SAME variable is replaced only when
    it differs from what we'd write, any other variable is left untouched, and
    a second save with the same key does not rewrite the file at all (mtime
    stays the same).  Returns True if a file changed.
    """
    line = f"export {name}={shlex.quote(value)}"
    var_re = re.compile(r"^\s*export\s+" + re.escape(name) + r"=")
    changed = False
    for rc in ("~/.bashrc", "~/.zshrc"):
        p = os.path.expanduser(rc)
        if not os.path.exists(p):
            continue
        try:
            with open(p) as f:
                body = f.read()
        except OSError:
            continue
        lines = body.splitlines()
        if line in lines and sum(1 for l in lines if var_re.match(l)) == 1:
            continue                      # already there, exactly once
        kept: List[str] = []
        inserted = False
        for l in lines:
            if var_re.match(l):
                if not inserted:
                    kept.append(line)
                    inserted = True
                # drop duplicates of the same variable
                continue
            kept.append(l)
        if not inserted:
            kept.append(line)
        new_body = "\n".join(kept) + "\n"
        if new_body == body:
            continue
        try:
            with open(p, "w") as f:
                f.write(new_body)
            changed = True
        except OSError:
            pass
    return changed


# ═════════════════════════════════════════════════════════════════════
# CSS — one token block, libadwaita card primitive, no gradients
# ═════════════════════════════════════════════════════════════════════
#
# The palette is declared twice on purpose:
#   · the @athena_* tokens are the design system of this app;
#   · the libadwaita @window_bg_color / @card_bg_color / @accent_* names are
#     pointed at the same values so every stock widget (PreferencesPage,
#     dialogs, toasts, popovers, spin rows) picks up the same violet-dark set
#     instead of clashing with stock Adwaita.
#
# Text pairs (checked by tests/test_gui_css.py, all >= 4.5:1):
#   ink #0b0914 on violet #a855f7 4.99 · on emerald #34d399 10.3 ·
#   on amber #fbbf24 11.8 · on rose #fb7185 7.34
#   text #ece7f7 on card #15112a 15.1 · text2 #b9afd6 8.9 · text3 #8f86ab 5.4

CSS = """
@define-color athena_bg        #0a0814;
@define-color athena_surface   #110e1f;
@define-color athena_card      #15112a;
@define-color athena_raised    #19142e;
@define-color athena_input     #08060f;
@define-color athena_line      #261e3d;
@define-color athena_line_hi   #3a2f5c;
@define-color athena_text      #ece7f7;
@define-color athena_text2     #b9afd6;
@define-color athena_text3     #8f86ab;
@define-color athena_violet    #a855f7;
@define-color athena_violet_hi #c084fc;
@define-color athena_magenta   #e879f9;
@define-color athena_cyan      #22d3ee;
@define-color athena_emerald   #34d399;
@define-color athena_amber     #fbbf24;
@define-color athena_rose      #fb7185;
@define-color athena_slate     #94a3b8;
@define-color athena_ink       #0b0914;
@define-color athena_ok_bg     #0f2e22;
@define-color athena_ok_fg     #6ee7b7;
@define-color athena_ok_line   #155e3f;
@define-color athena_warn_bg   #2e2408;
@define-color athena_warn_fg   #fcd34d;
@define-color athena_warn_line #5a4409;
@define-color athena_err_bg    #2e0f15;
@define-color athena_err_fg    #fda4af;
@define-color athena_err_line  #5a1b26;
@define-color athena_free_bg   #12301c;
@define-color athena_free_fg   #6ee59a;
@define-color athena_key_bg    #141830;
@define-color athena_key_fg    #9ab4ff;
@define-color athena_chip_bg   #1e1638;
@define-color athena_chip_fg   #c4b5fd;
@define-color athena_cmd_bg    #05040c;

@define-color window_bg_color      @athena_bg;
@define-color window_fg_color      @athena_text;
@define-color view_bg_color        @athena_surface;
@define-color view_fg_color        @athena_text;
@define-color headerbar_bg_color   @athena_surface;
@define-color headerbar_fg_color   @athena_text;
@define-color headerbar_border_color @athena_line;
@define-color sidebar_bg_color     @athena_surface;
@define-color sidebar_fg_color     @athena_text;
@define-color sidebar_backdrop_color @athena_surface;
@define-color sidebar_border_color @athena_line;
@define-color card_bg_color        @athena_card;
@define-color card_fg_color        @athena_text;
@define-color card_shade_color     @athena_line;
@define-color popover_bg_color     @athena_card;
@define-color popover_fg_color     @athena_text;
@define-color dialog_bg_color      @athena_card;
@define-color dialog_fg_color      @athena_text;
@define-color accent_color         @athena_violet;
@define-color accent_bg_color      @athena_violet;
@define-color accent_fg_color      @athena_ink;
@define-color destructive_color    @athena_rose;
@define-color destructive_bg_color @athena_rose;
@define-color destructive_fg_color @athena_ink;
@define-color success_color        @athena_emerald;
@define-color warning_color        @athena_amber;
@define-color error_color          @athena_rose;
@define-color shade_color          rgba(0, 0, 0, 0.36);
@define-color scrollbar_outline_color @athena_bg;

/* ── window / background ─────────────────────────────────────────── */
window, .background {
    background-color: @athena_bg;
    color: @athena_text;
}
window.background {
    background-color: @athena_bg;
}
.sidebar-bg, .navigation-sidebar {
    background-color: @athena_surface;
}
headerbar {
    min-height: 46px;
    box-shadow: none;
    border-bottom: 1px solid @athena_line;
}
headerbar button {
    border-radius: 9px;
    color: @athena_text2;
}
headerbar button:hover { background: @athena_raised; color: @athena_text; }

/* ── header widgets ──────────────────────────────────────────────── */
.app-title {
    color: @athena_text;
    font-size: 15px;
    font-weight: 800;
    letter-spacing: 5px;
}
.version-pill {
    background: @athena_chip_bg;
    border: 1px solid @athena_line_hi;
    color: @athena_violet_hi;
    border-radius: 999px;
    font-size: 9px;
    font-weight: 700;
    letter-spacing: 1px;
    padding: 1px 7px;
}
.status-dot {
    min-width: 9px;
    min-height: 9px;
    border-radius: 999px;
    background: @athena_line_hi;
}
.status-dot.st-idle      { background: #4b4266; }
.status-dot.st-thinking  { background: @athena_violet; box-shadow: 0 0 10px @athena_violet; }
.status-dot.st-executing { background: @athena_cyan; box-shadow: 0 0 10px @athena_cyan; }
.status-dot.st-await     { background: @athena_amber; box-shadow: 0 0 10px @athena_amber; }
.status-dot.st-done      { background: @athena_emerald; box-shadow: 0 0 10px @athena_emerald; }

.headerbar-target {
    color: @athena_ok_fg;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11px;
}
.headerbar-agent {
    color: @athena_text3;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10px;
}

/* ── page navigation (sidebar list) ──────────────────────────────── */
.nav-list { padding: 8px 0 0 0; }
.nav-list row {
    padding: 10px 14px;
    min-height: 44px;
    color: @athena_text2;
    border-radius: 10px;
    margin: 1px 8px;
}
.nav-list row:hover { background: @athena_raised; color: @athena_text; }
.nav-list row:selected { background: @athena_chip_bg; color: @athena_text; }
.nav-list row:selected label { color: @athena_violet_hi; font-weight: 700; }
.nav-count {
    background: @athena_raised;
    border: 1px solid @athena_line;
    color: @athena_text2;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 700;
    padding: 1px 8px;
    min-width: 22px;
}
.nav-count.hot {
    background: @athena_free_bg;
    border-color: @athena_ok_line;
    color: @athena_ok_fg;
}
.nav-brand { margin: 14px 18px 2px 18px; }

/* ── feed ───────────────────────────────────────────────────────── */
.feed { background: transparent; }
.feed-inner { padding: 6px 8px 96px 8px; }

/* ── cards (libadwaita card primitive) ───────────────────────────── */
.card {
    background-color: @athena_card;
    border: 1px solid @athena_line;
    border-radius: 14px;
    padding: 12px 14px;
    margin: 5px 2px;
    box-shadow: none;
}
.card:hover { border-color: @athena_line_hi; }
.card-title {
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1.8px;
    color: @athena_text3;
    margin-bottom: 4px;
}
.card-body { color: @athena_text; font-size: 14px; }

/* type accents — colour only, no per-type backgrounds */
.card.thought   { border-left: 3px solid @athena_violet; }
.card.command   { border-left: 3px solid @athena_cyan; }
.card.verify    { border-left: 3px solid @athena_amber; }
.card.result    { border-left: 3px solid @athena_slate; }
.card.findings  { border-left: 3px solid @athena_emerald; }
.card.error     { border-left: 3px solid @athena_rose; }
.card.manual    { border-left: 3px solid @athena_amber; }
.card.welcome   { border-left: 3px solid @athena_violet; padding: 20px 18px; }

.thought .card-title  { color: @athena_violet_hi; }
.command .card-title  { color: @athena_cyan; }
.verify  .card-title  { color: @athena_amber; }
.result  .card-title  { color: @athena_slate; }
.findings .card-title { color: @athena_ok_fg; }
.error   .card-title  { color: @athena_err_fg; }
.manual  .card-title  { color: @athena_amber; }

.thought .card-body { font-style: italic; color: @athena_text2; }

/* ── welcome ────────────────────────────────────────────────────── */
.welcome-mark {
    color: @athena_magenta;
    font-size: 11px;
    font-weight: 800;
    letter-spacing: 4px;
    margin-bottom: 4px;
}
.welcome-title {
    color: @athena_text;
    font-size: 24px;
    font-weight: 800;
    letter-spacing: 0.2px;
    margin-bottom: 6px;
}
.welcome-sub { color: @athena_text2; font-size: 13px; margin-bottom: 14px; }
.welcome-chips { margin-bottom: 14px; }
.chip {
    background: @athena_chip_bg;
    border: 1px solid @athena_line_hi;
    color: @athena_chip_fg;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.6px;
    padding: 4px 10px;
}
.welcome-btn {
    background-color: @athena_violet;
    color: @athena_ink;
    border: none;
    border-radius: 12px;
    padding: 14px;
    min-height: 52px;
    font-weight: 800;
    font-size: 14px;
    letter-spacing: 0.4px;
}
.welcome-btn:hover { background-color: @athena_violet_hi; color: @athena_ink; }

/* ── command ────────────────────────────────────────────────────── */
.cmd-code {
    background-color: @athena_cmd_bg;
    border: 1px solid @athena_line;
    border-left: 2px solid @athena_cyan;
    border-radius: 9px;
    padding: 12px 14px;
    color: @athena_text;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 13px;
}

.conf-pill {
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1.2px;
    color: @athena_ink;
}
.conf-green  { background: @athena_emerald; color: @athena_ink; }
.conf-yellow { background: @athena_amber; color: @athena_ink; }
.conf-red    { background: @athena_rose; color: @athena_ink; }
.attack-pill {
    padding: 3px 10px;
    border-radius: 999px;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 0.8px;
    background: @athena_chip_bg;
    color: @athena_chip_fg;
    border: 1px solid @athena_line_hi;
}

.decision-bar { margin-top: 12px; border-top: 1px solid @athena_line; padding-top: 12px; }
.btn-run, .btn-skip, .btn-quit {
    padding: 13px 12px;
    border-radius: 11px;
    font-weight: 800;
    font-size: 14px;
    letter-spacing: 0.4px;
    min-height: 50px;
    border: none;
    box-shadow: none;
}
.btn-run  { background-color: @athena_emerald; color: @athena_ink; }
.btn-skip { background-color: @athena_amber; color: @athena_ink; }
.btn-quit { background-color: @athena_rose; color: @athena_ink; }
.btn-run:hover  { background-color: #5eead4; color: @athena_ink; }
.btn-skip:hover { background-color: #fcd34d; color: @athena_ink; }
.btn-quit:hover { background-color: #fda4af; color: @athena_ink; }

.decision-done {
    padding: 8px 14px;
    border-radius: 999px;
    background: @athena_ok_bg;
    color: @athena_ok_fg;
    font-size: 11px;
    font-weight: 700;
    border: 1px solid @athena_ok_line;
}
.decision-done.skipped { background: @athena_warn_bg; color: @athena_warn_fg; border-color: @athena_warn_line; }
.decision-done.quit    { background: @athena_err_bg; color: @athena_err_fg; border-color: @athena_err_line; }

/* ── result ─────────────────────────────────────────────────────── */
.result-output {
    background-color: @athena_cmd_bg;
    border: 1px solid @athena_line;
    border-radius: 9px;
    padding: 11px 13px;
    color: @athena_text2;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
}

/* ── findings ───────────────────────────────────────────────────── */
.finding-row {
    padding: 7px 6px;
    color: @athena_ok_fg;
    font-size: 13px;
    border-bottom: 1px solid @athena_line;
    min-height: 34px;
}
.finding-row:last-child { border-bottom: none; }
.finding-row:hover { background: @athena_raised; }
.finding-meta { color: @athena_text3; font-size: 12px; }
.finding-value {
    color: @athena_text;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
}

/* ── manual playbook ────────────────────────────────────────────── */
.manual-step {
    background: @athena_warn_bg;
    border: 1px solid @athena_warn_line;
    border-left: 2px solid @athena_amber;
    border-radius: 7px;
    padding: 10px 12px;
    margin: 4px 0;
    color: @athena_warn_fg;
    font-size: 13px;
}

/* ── dispatch / executing / turn / plain ───────────────────────── */
.dispatch, .executing {
    background: transparent;
    border: none;
    padding: 4px 12px;
    margin: 2px 8px;
    box-shadow: none;
}
.dispatch .card-body, .executing .card-body {
    color: @athena_text3;
    font-size: 11px;
    letter-spacing: 1.2px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
}
.executing .card-body { color: @athena_cyan; }

.turn-header {
    color: @athena_violet_hi;
    font-size: 10px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    letter-spacing: 2px;
    font-weight: 800;
    margin: 14px 8px 0 8px;
}
.turn-meta {
    color: @athena_text3;
    font-size: 10px;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    margin: 0 8px 4px 8px;
}
.plain { background: transparent; border: none; box-shadow: none; padding: 4px 12px; }
.plain .card-body {
    color: @athena_text3;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
}

/* ── banner art ─────────────────────────────────────────────────── */
.banner {
    background-color: @athena_surface;
    border: 1px solid @athena_line_hi;
    border-radius: 14px;
    padding: 12px;
    margin: 6px 4px;
}
.banner-art {
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 10px;
    color: @athena_violet_hi;
}

/* ── input bar ──────────────────────────────────────────────────── */
.input-bar {
    background-color: @athena_surface;
    border-top: 1px solid @athena_line;
    padding: 10px 12px 12px 12px;
}
.input-entry {
    background-color: @athena_input;
    color: @athena_text;
    border: 1px solid @athena_line_hi;
    border-radius: 22px;
    padding: 11px 16px;
    font-size: 14px;
    min-height: 46px;
}
.input-entry:focus { border-color: @athena_violet; box-shadow: 0 0 0 3px @athena_chip_bg; }
.wizard-sub {
    font-size: 11.5px;
    color: @athena_text2;
    margin-bottom: 2px;
}
.wizard-label {
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1.3px;
    color: @athena_text3;
    margin-top: 9px;
}
.wizard-entry {
    background-color: @athena_input;
    color: @athena_text;
    border: 1px solid @athena_line_hi;
    border-radius: 10px;
    padding: 9px 12px;
    min-height: 40px;
    font-size: 13.5px;
}
.wizard-entry:focus {
    border-color: @athena_violet;
    box-shadow: 0 0 0 3px @athena_chip_bg;
    outline: none;
}
.wizard-entry > text > placeholder { color: @athena_text3; }
.send-button {
    background-color: @athena_violet;
    color: @athena_ink;
    border: none;
    border-radius: 22px;
    min-width: 46px;
    min-height: 46px;
    font-weight: 800;
}
.send-button:hover { background-color: @athena_violet_hi; color: @athena_ink; }
.input-hint {
    color: @athena_text3;
    font-size: 10px;
    letter-spacing: 1.2px;
    padding: 0 8px 6px;
}
.rescue-row { margin-top: 6px; }
.rescue-btn {
    background: @athena_raised;
    color: @athena_amber;
    border: 1px solid @athena_line_hi;
    border-radius: 9px;
    padding: 7px 12px;
    font-size: 11px;
    font-weight: 700;
}
.rescue-btn:hover { background: @athena_chip_bg; }
.search-entry {
    background-color: @athena_input;
    color: @athena_text;
    border: 1px solid @athena_line_hi;
    border-radius: 10px;
    min-height: 38px;
}
.search-entry:focus { border-color: @athena_violet; }

/* ── settings page ──────────────────────────────────────────────── */
.sheet-title { color: @athena_text; font-size: 17px; font-weight: 800; letter-spacing: 0.3px; }
.sheet-sub { color: @athena_text3; font-size: 12px; }
.section-rule { min-height: 1px; background: @athena_line; margin: 14px 0 4px 0; }
.field-label {
    color: @athena_violet_hi;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1.5px;
    margin-top: 8px;
}
.toggle-row {
    background: @athena_card;
    border: 1px solid @athena_line;
    border-radius: 11px;
    padding: 9px 13px;
    margin: 4px 0;
}
.toggle-title { color: @athena_text; font-size: 13px; font-weight: 700; }
.toggle-sub { color: @athena_text3; font-size: 11px; }
.provider-row {
    background-color: @athena_card;
    border: 1px solid @athena_line;
    border-left: 3px solid @athena_line_hi;
    border-radius: 11px;
    padding: 9px 11px;
    margin: 4px 0;
}
.provider-name { color: @athena_text; font-size: 13px; font-weight: 700; }
.model-count { color: @athena_ok_fg; font-size: 11px; }
.model-count.err { color: @athena_err_fg; }
.badge-free {
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 9px;
    font-weight: 800;
    letter-spacing: 1px;
    background: @athena_free_bg;
    color: @athena_free_fg;
    border: 1px solid @athena_ok_line;
}
.badge-key {
    padding: 2px 8px;
    border-radius: 999px;
    font-size: 9px;
    font-weight: 800;
    letter-spacing: 1px;
    background: @athena_key_bg;
    color: @athena_key_fg;
    border: 1px solid @athena_line_hi;
}
.primary-btn {
    background-color: @athena_violet;
    color: @athena_ink;
    border: none;
    border-radius: 11px;
    padding: 11px 18px;
    font-weight: 800;
}
.primary-btn:hover { background-color: @athena_violet_hi; color: @athena_ink; }
.danger-btn {
    background: @athena_err_bg;
    color: @athena_err_fg;
    border: 1px solid @athena_err_line;
    border-radius: 11px;
    padding: 9px 15px;
    font-weight: 700;
}
.icon-btn {
    background: transparent;
    border: none;
    color: @athena_text3;
    border-radius: 8px;
    padding: 4px;
}
.icon-btn:hover { background: @athena_raised; color: @athena_text; }
.link-btn {
    background: transparent;
    border: none;
    color: @athena_violet_hi;
    padding: 4px 6px;
    font-weight: 700;
}

/* ── page chrome (Overview / Engines / Models / Logs) ───────────── */
.page-scroll { background: transparent; }
.page-box { padding: 18px 20px 40px 20px; }
.page-title { color: @athena_text; font-size: 20px; font-weight: 800; }
.page-sub { color: @athena_text3; font-size: 12.5px; }
.tile {
    background-color: @athena_card;
    border: 1px solid @athena_line;
    border-radius: 14px;
    padding: 12px 14px;
    min-width: 150px;
}
.tile-value {
    color: @athena_text;
    font-size: 30px;
    font-weight: 800;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
}
.tile-label {
    color: @athena_text3;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1.6px;
}
.tile-value.accent-ok    { color: @athena_ok_fg; }
.tile-value.accent-warn  { color: @athena_amber; }
.tile-value.accent-rose  { color: @athena_rose; }
.tile-value.accent-cyan  { color: @athena_cyan; }
.tile-value.accent-violet { color: @athena_violet_hi; }
.kv-key {
    color: @athena_text3;
    font-size: 10px;
    font-weight: 800;
    letter-spacing: 1.4px;
}
.kv-value {
    color: @athena_text;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12.5px;
}
.engine-row {
    background: @athena_card;
    border: 1px solid @athena_line;
    border-radius: 10px;
    padding: 7px 11px;
}
.engine-name {
    color: @athena_text;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
}
.engine-tag {
    color: @athena_text3;
    font-size: 10px;
    font-weight: 700;
    letter-spacing: 1px;
}
.pill-ok   { color: @athena_ok_fg; font-size: 11px; font-weight: 700; }
.pill-off  { color: @athena_text3; font-size: 11px; font-weight: 700; }
.pill-warn { color: @athena_amber; font-size: 11px; font-weight: 700; }
.chain-rank {
    color: @athena_violet_hi;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12px;
    font-weight: 800;
    min-width: 22px;
}
.log-text {
    background-color: @athena_cmd_bg;
    border: 1px solid @athena_line;
    border-radius: 10px;
    padding: 12px;
    color: @athena_text2;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 11.5px;
}
.popover-title { color: @athena_text; font-size: 14px; font-weight: 800; }
.popover-value {
    color: @athena_ok_fg;
    font-family: "JetBrains Mono", "DejaVu Sans Mono", monospace;
    font-size: 12.5px;
}

/* ── misc widgets ───────────────────────────────────────────────── */
scrollbar slider { background: @athena_line; border-radius: 8px; min-width: 6px; min-height: 6px; }
scrollbar slider:hover { background: @athena_line_hi; }
dropdown > button {
    background-color: @athena_raised;
    border: 1px solid @athena_line;
    border-radius: 9px;
    color: @athena_text;
}
spinbutton {
    background-color: @athena_raised;
    border: 1px solid @athena_line;
    border-radius: 9px;
    color: @athena_text;
}
popover > contents {
    background-color: @athena_card;
    border: 1px solid @athena_line_hi;
    border-radius: 12px;
}
tooltip {
    background-color: @athena_raised;
    color: @athena_text;
    border: 1px solid @athena_line_hi;
}
"""


def load_css() -> None:
    """Compatible across GTK4 4.10+ (load_from_string) and older (load_from_data)."""
    css = Gtk.CssProvider()
    if hasattr(css, "load_from_string"):
        css.load_from_string(CSS)
    else:
        try:
            css.load_from_data(CSS, -1)
        except TypeError:
            css.load_from_data(CSS.encode())
    Gtk.StyleContext.add_provider_for_display(
        Gdk.Display.get_default(),
        css,
        Gtk.STYLE_PROVIDER_PRIORITY_APPLICATION,
    )


# ═════════════════════════════════════════════════════════════════════
# ANSI + LINE BUFFER
# ═════════════════════════════════════════════════════════════════════

ANSI_RE = re.compile(r"\x1B(?:[@-Z\\-_]|\[[0-?]*[ -/]*[@-~]|\][^\x07]*\x07)")


def strip_ansi(s: str) -> str:
    return ANSI_RE.sub("", s)


class LineBuffer:
    def __init__(self, on_line: Callable[[str], None],
                 on_partial: Callable[[str], None]):
        self._buf = bytearray()
        self._on_line = on_line
        self._on_partial = on_partial

    def feed(self, data: bytes) -> None:
        self._buf += data
        while True:
            idx = self._buf.find(b"\n")
            if idx < 0:
                break
            line_bytes = bytes(self._buf[:idx])
            del self._buf[: idx + 1]
            text = line_bytes.decode("utf-8", errors="replace").rstrip("\r")
            self._on_line(strip_ansi(text))
        if self._buf:
            text = self._buf.decode("utf-8", errors="replace")
            self._on_partial(strip_ansi(text))

# ═════════════════════════════════════════════════════════════════════
# PANEL PARSER
# ═════════════════════════════════════════════════════════════════════
#
# What the CLI really prints (athena.py v8.x), after ANSI is stripped:
#
#   turn_box      ╭─ TURN 1 ─────────────────────────────── v8.0 ─╮
#   thought_card  ╭─ THOUGHT ─────────────────────────────────────╮
#   command_card  ╭─ COMMAND ───────── T1046 Network Service Dis ─╮
#                 ╭─ VERIFICATION ────────────────────────────────╮
#   result_box    ╭─ RESULT ──────────────────────────────────────╮
#   findings      ╭─ FINDINGS +2 ─────────────────────────────────╮
#   error_alert   ╭─ ⛔ TOOL DISPATCH FAILED ──────────────────────╮
#   dispatch      ╭─ DISPATCH ─────── T1046 Network Service Dis ─╮
#   panel()       ╭──────── MANUAL PLAYBOOK ────────╮  (centred, no title_right)
#   panel()       ╭──── IN-PROCESS · pentest_plan ────╮
#
# Note the single `─` between the corner and the left title in _box(): the
# old TITLE_RE demanded two or more, so NO box matched and every panel fell
# into the generic "plain" branch.  TITLE_RE now accepts both forms and pulls
# the right-hand metadata (version / ATT&CK) out as a second field.

BOX_TOP_RE = re.compile(r"^\s*[╭┌][─━].*?[─━][╮┐]\s*$")
BOX_BOT_RE = re.compile(r"^\s*[╰└][─━].*?[─━][╯┘]\s*$")
# group 1 = left title, group 2 = right-hand metadata (may be empty)
TITLE_RE = re.compile(
    r"^\s*[╭┌][─━]+\s*([^─━╮┐]+?)\s*[─━]+\s*([^─━╮┐]*?)\s*[─━]*[╮┐]\s*$"
)
SIDE_RE = re.compile(r"^\s*│\s?(.*?)\s?│\s*$")
SIDE_ANY_RE = re.compile(r"^\s*│(.*)│\s*$")
STATUS_RE = re.compile(r"^\s*▍\s+(.+)$")
STATUS_RE_IND = re.compile(r"^\s*▍\s*(.+)$")

PROMPT_YNQ_HINT       = re.compile(r"y\s*run.*n\s*skip.*q\s*quit", re.IGNORECASE)
PROMPT_PRIEST_HINT    = re.compile(r"priest\s*[›>]")
PROMPT_TRAILING_COLON = re.compile(r":\s*$")
PROMPT_PASSWORD_HINT  = re.compile(r"\b(?:password|passphrase|sudo password)\b", re.IGNORECASE)
PROMPT_ECHO_RE        = re.compile(r"^\s*(?:⚔\s*)?priest\s*[›>]")


def parse_status(text: str) -> Dict[str, str]:
    """Split the CLI status bar into fields.

    `▍ 192.168.1.10 │ recon │ groq/gpt-oss │ ✓1/?2 │ ATT&CK ×3 │ ●SCOPE`
    Missing fields come back as empty strings; `scope_on` is "1" or "0".
    """
    out = {"target": "", "agent": "", "model": "", "verified": "",
           "unverified": "", "techniques": "", "scope_on": "0", "raw": text}
    parts = [p.strip() for p in text.split("│")]
    if len(parts) >= 1:
        out["target"] = parts[0].lstrip("▍").strip()
    if len(parts) >= 2:
        out["agent"] = parts[1]
    if len(parts) >= 3:
        out["model"] = parts[2]
    if len(parts) >= 4:
        m = re.search(r"✓\s*(\d+)\s*/\s*\?\s*(\d+)", parts[3])
        if m:
            out["verified"], out["unverified"] = m.group(1), m.group(2)
    if len(parts) >= 5:
        m = re.search(r"×\s*(\d+)", parts[4])
        if m:
            out["techniques"] = m.group(1)
    if len(parts) >= 6:
        out["scope_on"] = "1" if "●" in parts[5] else "0"
    return out


class PanelParser:
    """Turns the CLI's line stream into structured events.

    Events:
      {"type": "panel", "title": ..., "right": ..., "body": ...}
      {"type": "status", "text": ...}
      {"type": "text", "text": ...}
      {"type": "prompt_ynq" | "prompt_password" | "prompt_text", "text": ...}
      {"type": "fatal", "text": ...}
    """

    def __init__(self, on_event: Callable[[dict], None]):
        self._on = on_event
        self._in_box = False
        self._title: Optional[str] = None
        self._right: str = ""
        self._content: List[str] = []
        self._last_partial = ""

    # ── lines ──────────────────────────────────────────────────────
    def on_line(self, line: str) -> None:
        if self._in_box:
            if BOX_BOT_RE.match(line):
                self._flush_box()
                return
            m = SIDE_RE.match(line)
            if m:
                self._content.append(m.group(1))
                return
            m2 = SIDE_ANY_RE.match(line)
            if m2:
                self._content.append(m2.group(1).strip())
                return
            # A line inside a box that is not framed (long output, wrapped
            # panel line that overran the border) — keep it as-is.
            self._content.append(line.strip())
            return

        if BOX_TOP_RE.match(line):
            self._in_box = True
            tm = TITLE_RE.match(line)
            if tm:
                self._title = tm.group(1).strip()
                self._right = (tm.group(2) or "").strip()
            else:
                self._title = ""
                self._right = ""
            self._content = []
            return

        sm = STATUS_RE.match(line)
        if sm:
            self._on({"type": "status", "text": sm.group(1)})
            return
        sm2 = STATUS_RE_IND.match(line)
        if sm2:
            self._on({"type": "status", "text": sm2.group(1)})
            return

        if BOX_BOT_RE.match(line):
            return

        # The pty echoes what we typed after the `⚔ priest › ` prompt — that
        # is our own input coming back, not something Athena said.
        if PROMPT_ECHO_RE.match(line):
            return

        if line.strip():
            self._on({"type": "text", "text": line})

    # ── partial (prompt) lines ─────────────────────────────────────
    def on_partial(self, frag: str) -> None:
        if frag == self._last_partial:
            return
        self._last_partial = frag
        clean = frag.rstrip()
        if not clean:
            return
        if PROMPT_YNQ_HINT.search(clean):
            self._on({"type": "prompt_ynq", "text": clean})
            return
        if PROMPT_PASSWORD_HINT.search(clean) and PROMPT_TRAILING_COLON.search(clean):
            self._on({"type": "prompt_password", "text": clean})
            return
        if PROMPT_PRIEST_HINT.search(clean):
            self._on({"type": "prompt_text", "text": clean, "kind": "priest"})
            return
        if PROMPT_TRAILING_COLON.search(clean):
            self._on({"type": "prompt_text", "text": clean, "kind": "field"})

    def _flush_box(self) -> None:
        title = (self._title or "").strip()
        right = (self._right or "").strip()
        body = "\n".join(self._content).rstrip()
        self._on({"type": "panel", "title": title, "right": right, "body": body})
        self._in_box = False
        self._title = None
        self._right = ""
        self._content = []

    def reset(self) -> None:
        """Drop any half-read box (e.g. after the process died mid-panel)."""
        self._in_box = False
        self._title = None
        self._right = ""
        self._content = []
        self._last_partial = ""


def parse_capture(text: str) -> List[dict]:
    """Run a whole recorded terminal transcript (ANSI or not) through the
    parser and return every event.  Used by the tests and by nothing else."""
    events: List[dict] = []
    buf = LineBuffer(lambda l: parser.on_line(l),
                     lambda f: parser.on_partial(f))
    parser = PanelParser(events.append)
    buf.feed(text.encode("utf-8"))
    # LineBuffer.feed() already ran on_partial() on the leftover (that is
    # how a prompt with no newline shows up).  If the leftover is NOT a
    # prompt shape it produced no event — then it is a plain trailing line
    # (e.g. a panel that was cut off) and is passed as one.
    leftover = (bytes(buf._buf).decode("utf-8", errors="replace")
                if buf._buf else "")
    if leftover:
        last = events[-1] if events else None
        reported = (last is not None
                    and last.get("type") in ("prompt_ynq", "prompt_password",
                                             "prompt_text")
                    and last.get("text", "").strip() == strip_ansi(leftover).strip())
        if not reported:
            parser.on_line(strip_ansi(leftover))
    if parser._in_box:
        parser._flush_box()
    return events


# ═════════════════════════════════════════════════════════════════════
# ATHENA SUBPROCESS
# ═════════════════════════════════════════════════════════════════════

class AthenaProcess(GObject.Object):
    __gsignals__ = {
        "event":  (GObject.SignalFlags.RUN_FIRST, None, (object,)),
        "exited": (GObject.SignalFlags.RUN_FIRST, None, ()),
    }

    def __init__(self, script_path: str):
        super().__init__()
        self._script = script_path
        self._proc: Optional[subprocess.Popen] = None
        self._master_fd: Optional[int] = None
        self._buf = LineBuffer(self._on_line, self._on_partial)
        self._parser = PanelParser(self._emit_event)
        self._reader_id: Optional[int] = None

    def start(self) -> bool:
        master_fd, slave_fd = pty.openpty()
        try:
            fcntl.ioctl(slave_fd, termios.TIOCSWINSZ,
                        struct.pack("HHHH", 36, 100, 0, 0))
        except OSError:
            pass

        env = os.environ.copy()
        env["TERM"] = "xterm-256color"
        env["PYTHONUNBUFFERED"] = "1"

        try:
            self._proc = subprocess.Popen(
                ["/usr/bin/python3", "-u", self._script],
                stdin=slave_fd, stdout=slave_fd, stderr=slave_fd,
                env=env,
                close_fds=True,
                preexec_fn=os.setsid,
            )
        except OSError as e:
            os.close(master_fd); os.close(slave_fd)
            self._emit_event({"type": "fatal", "text": f"failed to spawn: {e}"})
            return False

        os.close(slave_fd)
        self._master_fd = master_fd

        flags = fcntl.fcntl(master_fd, fcntl.F_GETFL)
        fcntl.fcntl(master_fd, fcntl.F_SETFL, flags | os.O_NONBLOCK)

        self._reader_id = GLib.io_add_watch(
            master_fd, GLib.PRIORITY_DEFAULT,
            GLib.IOCondition.IN | GLib.IOCondition.HUP,
            self._on_readable,
        )
        return True

    def stop(self) -> None:
        if self._reader_id is not None:
            GLib.source_remove(self._reader_id)
            self._reader_id = None
        if self._proc and self._proc.poll() is None:
            try:
                os.killpg(os.getpgid(self._proc.pid), signal.SIGTERM)
            except (ProcessLookupError, PermissionError):
                pass
            try:
                self._proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                try:
                    os.killpg(os.getpgid(self._proc.pid), signal.SIGKILL)
                except (ProcessLookupError, PermissionError):
                    pass
        if self._master_fd is not None:
            try:
                os.close(self._master_fd)
            except OSError:
                pass
            self._master_fd = None

    def write(self, text: str) -> None:
        if self._master_fd is None:
            return
        try:
            os.write(self._master_fd, text.encode("utf-8"))
        except OSError:
            pass

    def writeln(self, text: str = "") -> None:
        # Newlines INSIDE the text would split the input into multiple
        # responses to athena's prompts — collapse them to spaces.
        clean = text.replace("\n", " ").replace("\r", " ")
        self.write(clean + "\n")

    def _on_readable(self, fd, condition):
        if condition & GLib.IOCondition.HUP and not (condition & GLib.IOCondition.IN):
            self.emit("exited")
            return False
        try:
            data = os.read(fd, 8192)
        except OSError:
            self.emit("exited")
            return False
        if not data:
            self.emit("exited")
            return False
        self._buf.feed(data)
        return True

    def _on_line(self, line: str) -> None:
        self._parser.on_line(line)

    def _on_partial(self, frag: str) -> None:
        self._parser.on_partial(frag)

    def _emit_event(self, ev: dict) -> None:
        self.emit("event", ev)


# ═════════════════════════════════════════════════════════════════════
# FINDING LINES — shared by the feed card and the Findings page
# ═════════════════════════════════════════════════════════════════════
#
# Lines come from athena.py's finding_card() / findings_card items:
#   "  ● 🌐  ip             192.168.1.10 [n1] T1046"
#   "  ○ 🔌  port           22/tcp ssh"
#   "  ● 🌐  ip            1.2.3.4 T1046"          (findings_card: no node)

FINDING_LINE_RE = re.compile(
    r"^\s*([●○])\s*(?P<icon>\S+)\s+(?P<ftype>\S+)\s+(?P<rest>.+?)\s*$"
)
FINDING_NODE_RE = re.compile(r"\s*\[(?P<node>[^\]\s]+)\]\s*$")
FINDING_ATTACK_RE = re.compile(r"\s*(?P<attack>T\d{4}(?:\.\d{3})?)\s*$")


def parse_finding_line(line: str) -> Optional[Dict[str, Any]]:
    """Parse one rendered finding row.  None when the line is not one."""
    if not line.strip():
        return None
    m = FINDING_LINE_RE.match(line)
    if not m:
        return None
    verified = m.group(1) == "●"
    rest = m.group("rest").strip()
    # rendering is `value [node] T1046` — peel the tag at the end first,
    # then the node, then what is left is the value.
    attack = ""
    am = FINDING_ATTACK_RE.search(rest)
    if am:
        attack = am.group("attack")
        rest = rest[: am.start()].rstrip()
    node = ""
    nm = FINDING_NODE_RE.search(rest)
    if nm:
        node = nm.group("node")
        rest = rest[: nm.start()].rstrip()
    value = rest.strip()
    return {
        "verified": verified,
        "icon": m.group("icon"),
        "ftype": m.group("ftype"),
        "value": value,
        "node": node,
        "attack": attack,
        "key": f"{m.group('ftype')}|{value}",
        "raw": line.strip(),
    }


# ═════════════════════════════════════════════════════════════════════
# CARDS
# ═════════════════════════════════════════════════════════════════════

class BaseCard(Gtk.Box):
    """Base for feed cards: keeps the signal handler ids so `teardown()`
    can drop them (and stop any spinner) when the feed trims old cards."""

    def __init__(self, spacing: int = 4):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=spacing)
        self._handlers: List[Tuple[GObject.Object, int]] = []

    def connect_owned(self, obj: GObject.Object, signal: str, cb) -> int:
        hid = obj.connect(signal, cb)
        self._handlers.append((obj, hid))
        return hid

    def teardown(self) -> None:
        for obj, hid in self._handlers:
            try:
                obj.disconnect(hid)
            except (TypeError, RuntimeError):
                pass
        self._handlers.clear()


def _card(title: str, css_class: str) -> Gtk.Box:
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
    box.add_css_class("card")
    box.add_css_class(css_class)
    if title:
        lbl = Gtk.Label(label=title.upper(), xalign=0)
        lbl.add_css_class("card-title")
        lbl.set_ellipsize(Pango.EllipsizeMode.END)
        box.append(lbl)
    return box


def _body_label(text: str) -> Gtk.Label:
    lbl = Gtk.Label(label=text, xalign=0)
    lbl.add_css_class("card-body")
    lbl.set_wrap(True)
    lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lbl.set_selectable(True)
    return lbl


def _mono_label(text: str, css: str) -> Gtk.Label:
    lbl = Gtk.Label(label=text, xalign=0)
    lbl.add_css_class(css)
    lbl.set_wrap(True)
    lbl.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
    lbl.set_selectable(True)
    return lbl


def _clear_box(box: Gtk.Box) -> None:
    c = box.get_first_child()
    while c is not None:
        nxt = c.get_next_sibling()
        box.remove(c)
        c = nxt


class WelcomeCard(BaseCard):
    def __init__(self, on_start: Callable[[], None]):
        super().__init__(spacing=4)
        card = _card("", "welcome")

        mark = Gtk.Label(label="◈  ATHENA  ·  v" + VERSION, xalign=0)
        mark.add_css_class("welcome-mark")
        card.append(mark)

        t = Gtk.Label(label="Offensive security, on tap", xalign=0)
        t.add_css_class("welcome-title")
        card.append(t)

        s = Gtk.Label(
            label="Give me a target and an objective.  I'll pick the "
                  "specialist, plan the path, and run every command through "
                  "your y/n gate — explaining each move as we go.",
            xalign=0)
        s.set_wrap(True)
        s.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        s.add_css_class("welcome-sub")
        card.append(s)

        chips = Gtk.FlowBox()
        chips.set_selection_mode(Gtk.SelectionMode.NONE)
        chips.set_column_spacing(6)
        chips.set_row_spacing(6)
        chips.set_max_children_per_line(4)
        chips.add_css_class("welcome-chips")
        for name in ("RECON", "WEB / API", "EXPLOITATION", "ACTIVE DIRECTORY",
                     "PRIVESC", "REPORTING"):
            c = Gtk.Label(label=name)
            c.add_css_class("chip")
            chips.append(c)
        card.append(chips)

        btn = Gtk.Button(label="▶  Start New Engagement")
        btn.add_css_class("welcome-btn")
        self.connect_owned(btn, "clicked", lambda _b: on_start())
        card.append(btn)
        self.append(card)


class ThoughtCard(BaseCard):
    """Collapsed by default — click the header to read Athena's reasoning."""

    def __init__(self, body: str, agent: str = ""):
        super().__init__(spacing=4)
        card = _card("", "thought")
        self._expanded = False

        head = Gtk.Button()
        head.add_css_class("flat")
        head.set_halign(Gtk.Align.FILL)
        hbox = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        title = "🧠 Athena thinking" + (f" · {agent}" if agent else "")
        tl = Gtk.Label(label=title.upper(), xalign=0)
        tl.add_css_class("card-title")
        tl.set_hexpand(True)
        hbox.append(tl)
        self._chev = Gtk.Image.new_from_icon_name("pan-end-symbolic")
        hbox.append(self._chev)
        head.set_child(hbox)
        self.connect_owned(head, "clicked", lambda _b: self.toggle())
        card.append(head)

        self._preview = Gtk.Label(label=self._one_line(body), xalign=0)
        self._preview.add_css_class("card-body")
        self._preview.set_ellipsize(Pango.EllipsizeMode.END)
        self._preview.set_max_width_chars(10)
        self._preview.set_wrap(False)
        card.append(self._preview)

        self._revealer = Gtk.Revealer()
        self._revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
        self._revealer.set_reveal_child(False)
        body_lbl = _body_label(self._clean(body))
        self._revealer.set_child(body_lbl)
        card.append(self._revealer)

        self.append(card)

    @staticmethod
    def _clean(body: str) -> str:
        # thought_card prefixes each line with "▎ " — drop the marker so the
        # text reads like a paragraph instead of a quote bar.
        lines = []
        for ln in body.splitlines():
            lines.append(re.sub(r"^\s*▎\s?", "", ln).strip())
        return "\n".join(l for l in lines if l)

    def _one_line(self, body: str) -> str:
        txt = " ".join(self._clean(body).split())
        if len(txt) > 120:
            txt = txt[:119] + "…"
        return txt or "(no reasoning produced)"

    def toggle(self) -> None:
        self._expanded = not self._expanded
        self._revealer.set_reveal_child(self._expanded)
        self._preview.set_visible(not self._expanded)
        self._chev.set_from_icon_name(
            "pan-down-symbolic" if self._expanded else "pan-end-symbolic")


class CommandCard(BaseCard):
    """Proposed command: confidence pill, ATT&CK tag, copy, Run / Skip / Quit."""

    def __init__(self, body: str, right: str = "", title: str = "COMMAND",
                 *, on_decision: Callable[[str], None]):
        super().__init__(spacing=4)
        self._on_decision = on_decision
        self._answered = False
        self.card_kind = "verify" if "VERIF" in title.upper() else "command"

        card = _card("⚡ Proposed verification" if self.card_kind == "verify"
                     else "⚡ Proposed command", self.card_kind)
        conf, attack, cmd_text = self._extract_meta(body, right)
        self._cmd_text = cmd_text

        meta = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        meta.set_margin_bottom(4)
        if conf:
            p = Gtk.Label(label=conf.upper())
            p.add_css_class("conf-pill")
            p.add_css_class(f"conf-{conf.lower()}")
            meta.append(p)
        if attack:
            p = Gtk.Label(label=attack)
            p.add_css_class("attack-pill")
            p.set_ellipsize(Pango.EllipsizeMode.END)
            p.set_tooltip_text(attack)
            meta.append(p)
        spacer = Gtk.Box()
        spacer.set_hexpand(True)
        meta.append(spacer)
        copy_btn = Gtk.Button.new_from_icon_name("edit-copy-symbolic")
        copy_btn.add_css_class("icon-btn")
        copy_btn.set_tooltip_text("Copy command")
        self.connect_owned(copy_btn, "clicked", lambda _b: self._copy_command())
        meta.append(copy_btn)
        card.append(meta)

        code = Gtk.Label(label=cmd_text, xalign=0)
        code.add_css_class("cmd-code")
        code.set_wrap(True)
        code.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        code.set_selectable(True)
        card.append(code)

        self._decision_bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._decision_bar.add_css_class("decision-bar")
        self._decision_bar.set_homogeneous(True)
        self._decision_bar.set_visible(False)

        self._btn_run  = self._make_button("✓ Run",  "btn-run",  "y")
        self._btn_skip = self._make_button("✗ Skip", "btn-skip", "n")
        self._btn_quit = self._make_button("✋ Quit", "btn-quit", "q")
        self._decision_bar.append(self._btn_run)
        self._decision_bar.append(self._btn_skip)
        self._decision_bar.append(self._btn_quit)

        self._chosen_pill = Gtk.Label(label="")
        self._chosen_pill.add_css_class("decision-done")
        self._chosen_pill.set_visible(False)
        self._chosen_pill.set_halign(Gtk.Align.START)
        self._chosen_pill.set_margin_top(8)

        card.append(self._decision_bar)
        card.append(self._chosen_pill)
        self.append(card)

    @property
    def command(self) -> str:
        return self._cmd_text

    def _copy_command(self) -> None:
        try:
            Gdk.Display.get_default().get_clipboard().set(self._cmd_text)
        except Exception:
            return
        root = self.get_root()
        if root is not None and hasattr(root, "toast"):
            try:
                root.toast("Command copied")
            except Exception:
                pass

    @staticmethod
    def _extract_meta(body: str, right: str = ""):
        """(confidence, attack, command) from a COMMAND box body.

        command_card() renders the command word-wrapped above an empty line
        and a `conf:  GREEN ▶` line.  The wrap broke the command at spaces,
        so the wrapped lines are re-joined with a single space; the conf line
        is taken out wherever it sits.  Only a line that IS the conf line is
        dropped — a command line that merely contains the word EXECUTE stays.
        """
        conf: Optional[str] = None
        cmd_lines: List[str] = []
        for raw in body.splitlines():
            s = raw.strip()
            m = re.match(r"^conf\s*:\s*(GREEN|YELLOW|RED)?(.*)$", s, re.IGNORECASE)
            if m:
                word = (m.group(1) or "").upper()
                rest = m.group(2).upper()
                if word == "GREEN" or "EXECUTE" in rest:
                    conf = "green"
                elif word == "YELLOW" or "CAUTION" in rest:
                    conf = "yellow"
                elif word == "RED" or "HOLD" in rest:
                    conf = "red"
                else:
                    conf = "green"
                continue
            cmd_lines.append(s)

        # drop leading/trailing blanks, keep interior structure
        while cmd_lines and not cmd_lines[0]:
            cmd_lines.pop(0)
        while cmd_lines and not cmd_lines[-1]:
            cmd_lines.pop()
        if conf is None:
            head = cmd_lines[0].upper() if cmd_lines else ""
            if "GREEN" in head and "EXECUTE" in head:
                conf, cmd_lines = "green", cmd_lines[1:]
            elif "YELLOW" in head and "CAUTION" in head:
                conf, cmd_lines = "yellow", cmd_lines[1:]
            elif "RED" in head and "HOLD" in head:
                conf, cmd_lines = "red", cmd_lines[1:]

        cmd = " ".join(l for l in cmd_lines if l).strip() or body.strip()

        attack = ""
        src = right or body
        am = re.search(r"\bT\d{4}(?:\.\d{3})?\b[^\n]*", src)
        if am:
            attack = am.group(0).strip()
            attack = re.sub(r"\s+v\d+(?:\.\d+)*\s*$", "", attack).strip()[:64]
        return conf, attack or None, cmd

    def _make_button(self, label: str, css: str, value: str) -> Gtk.Button:
        b = Gtk.Button(label=label)
        b.add_css_class(css)
        self.connect_owned(b, "clicked", lambda _b: self._on_clicked(value))
        return b

    def enable_decision(self) -> None:
        if not self._answered:
            self._decision_bar.set_visible(True)

    def _on_clicked(self, value: str) -> None:
        if self._answered:
            return
        self._answered = True
        self._decision_bar.set_visible(False)
        words = {"y": "✓ RUN", "n": "✗ SKIPPED", "q": "✋ QUIT"}
        css_map = {"y": "", "n": "skipped", "q": "quit"}
        self._chosen_pill.set_label(words.get(value, value))
        for c in ("skipped", "quit"):
            self._chosen_pill.remove_css_class(c)
        if css_map[value]:
            self._chosen_pill.add_css_class(css_map[value])
        self._chosen_pill.set_visible(True)
        self._on_decision(value)


class ResultCard(BaseCard):
    """Command output: first lines visible, the rest behind an expander —
    nothing is thrown away any more (the old card trimmed to 20+20)."""

    PREVIEW_LINES = 14

    def __init__(self, body: str):
        super().__init__(spacing=4)
        card = _card("📤 Result", "result")
        self._lines = [re.sub(r"^  ", "", ln) for ln in body.splitlines()]
        if not any(l.strip() for l in self._lines):
            lbl = _mono_label("(no output)", "result-output")
            card.append(lbl)
            self.append(card)
            return

        head = self._lines[: self.PREVIEW_LINES]
        rest = self._lines[self.PREVIEW_LINES:]
        out = _mono_label("\n".join(head), "result-output")
        card.append(out)

        self._hidden = 0
        if rest:
            self._hidden = len(rest)
            self._revealer = Gtk.Revealer()
            self._revealer.set_transition_type(Gtk.RevealerTransitionType.SLIDE_DOWN)
            self._revealer.set_reveal_child(False)
            more_lbl = _mono_label("\n".join(rest), "result-output")
            self._revealer.set_child(more_lbl)
            card.append(self._revealer)

            btn = Gtk.Button(label=f"▾  Show all {len(self._lines)} lines")
            btn.add_css_class("link-btn")
            btn.set_halign(Gtk.Align.START)
            self.connect_owned(btn, "clicked", lambda _b: self._toggle(btn))
            card.append(btn)
        self.append(card)

    def _toggle(self, btn: Gtk.Button) -> None:
        show = not self._revealer.get_reveal_child()
        self._revealer.set_reveal_child(show)
        btn.set_label(f"▴  Collapse (+{self._hidden} hidden)"
                      if show else f"▾  Show all {len(self._lines)} lines")


class EntityPopover(Gtk.Popover):
    """Small detail card for one finding — value, node, ATT&CK, verified
    flag, and the two useful actions (copy value, ask Athena)."""

    def __init__(self, finding: Dict[str, Any], *,
                 on_ask: Optional[Callable[[str], None]] = None):
        super().__init__()
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=6)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(10)
        box.set_size_request(300, -1)

        t = Gtk.Label(label=f"{finding.get('icon', '•')}  {finding.get('ftype', '')}",
                      xalign=0)
        t.add_css_class("popover-title")
        box.append(t)

        v = Gtk.Label(label=finding.get("value", ""), xalign=0)
        v.add_css_class("popover-value")
        v.set_wrap(True)
        v.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        v.set_selectable(True)
        box.append(v)

        meta = []
        if finding.get("node"):
            meta.append(f"node {finding['node']}")
        if finding.get("attack"):
            meta.append(finding["attack"])
        meta.append("verified" if finding.get("verified") else "unverified")
        ml = Gtk.Label(label="  ·  ".join(meta), xalign=0)
        ml.add_css_class("finding-meta")
        box.append(ml)

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        copy_btn = Gtk.Button.new_from_icon_name("edit-copy-symbolic")
        copy_btn.add_css_class("icon-btn")
        copy_btn.set_tooltip_text("Copy value")
        self._copy_btn = copy_btn

        def _copy(_b):
            try:
                Gdk.Display.get_default().get_clipboard().set(finding.get("value", ""))
            except Exception:
                pass
            self.popdown()
        copy_btn.connect("clicked", _copy)
        row.append(copy_btn)

        if on_ask is not None:
            ask = Gtk.Button(label="Ask Athena about this")
            ask.add_css_class("link-btn")
            ask.connect("clicked", lambda _b: (self.popdown(),
                                               on_ask(finding.get("value", ""))))
            row.append(ask)
        box.append(row)
        self.set_child(box)


def _making_as_entity_button(finding: Dict[str, Any],
                             on_entity: Optional[Callable[[Dict[str, Any], Gtk.Widget], None]]):
    """A flat button showing one finding; clicking hands it to `on_entity`."""
    b = Gtk.Button()
    b.add_css_class("flat")
    b.add_css_class("finding-row")
    b.set_halign(Gtk.Align.FILL)
    inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
    dot = Gtk.Label(label="●" if finding.get("verified") else "○")
    dot.add_css_class("pill-ok" if finding.get("verified") else "pill-off")
    inner.append(dot)
    icon = Gtk.Label(label=finding.get("icon", "•"))
    inner.append(icon)
    ft = Gtk.Label(label=finding.get("ftype", ""), xalign=0)
    ft.add_css_class("finding-meta")
    ft.set_size_request(92, -1)
    inner.append(ft)
    val = Gtk.Label(label=finding.get("value", ""), xalign=0)
    val.add_css_class("finding-value")
    val.set_hexpand(True)
    val.set_ellipsize(Pango.EllipsizeMode.END)
    inner.append(val)
    if finding.get("attack"):
        at = Gtk.Label(label=finding["attack"])
        at.add_css_class("attack-pill")
        inner.append(at)
    b.set_child(inner)
    if on_entity is not None:
        b.connect("clicked", lambda w: on_entity(finding, w))
    return b


class FindingsCard(BaseCard):
    """Rows of findings; click a row to open its entity popover."""

    MAX_ROWS = 12

    def __init__(self, title: str, body: str, *,
                 on_entity: Optional[Callable[[Dict[str, Any], Gtk.Widget], None]] = None):
        super().__init__(spacing=4)
        card = _card(f"🔍 {title}", "findings")
        self.findings: List[Dict[str, Any]] = []
        rows = 0
        for line in body.splitlines():
            if not line.strip():
                continue
            f = parse_finding_line(line)
            if f is not None:
                self.findings.append(f)
                if rows < self.MAX_ROWS:
                    card.append(_making_as_entity_button(f, on_entity))
                    rows += 1
            else:
                row = Gtk.Label(label=line.strip(), xalign=0)
                row.add_css_class("finding-row")
                row.set_wrap(True)
                row.set_selectable(True)
                card.append(row)
                rows += 1
        if len(self.findings) > rows and self.findings:
            more = Gtk.Label(label=f"… +{len(self.findings) - rows} more — see the Findings page",
                             xalign=0)
            more.add_css_class("finding-meta")
            card.append(more)
        self.append(card)


class ErrorCard(BaseCard):
    def __init__(self, title: str, body: str):
        super().__init__(spacing=4)
        card = _card(f"⛔ {title}", "error")
        card.append(_body_label(body))
        self.append(card)


class ManualPlaybookCard(BaseCard):
    """Renders Athena's [MANUAL] panel body as numbered cards.  Zero Groq
    cost — the steps already came from her response."""

    def __init__(self, body: str):
        super().__init__(spacing=4)
        card = _card("🛠 Manual playbook — your turn", "manual")
        steps = self._split_steps(body)
        for step in steps:
            row = Gtk.Label(label=step, xalign=0)
            row.add_css_class("manual-step")
            row.set_wrap(True)
            row.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            row.set_selectable(True)
            card.append(row)
        self.append(card)

    def _split_steps(self, text: str) -> List[str]:
        parts = re.split(r"\n(?=\s*\d+[.\)]\s)", text.strip())
        if len(parts) <= 1:
            parts = [p.strip() for p in text.split("\n") if p.strip()]
        return [p.strip() for p in parts if p.strip()]


class PlainCard(BaseCard):
    """Free text from the CLI.  Consecutive text lines (boot lines, help,
    the voices legend) are coalesced into one card by `add_text`."""

    def __init__(self, body: str = ""):
        super().__init__(spacing=0)
        self._card = _card("", "plain")
        self._label: Optional[Gtk.Label] = None
        self._lines: List[str] = []
        self.append(self._card)
        if body:
            self.add_text(body)

    def add_text(self, text: str) -> None:
        self._lines.append(text)
        if self._label is None:
            self._label = _body_label("\n".join(self._lines))
            self._card.append(self._label)
        else:
            self._label.set_label("\n".join(self._lines))

    def limit(self, max_lines: int = 200) -> None:
        if len(self._lines) > max_lines and self._label is not None:
            self._lines = self._lines[-max_lines:]
            self._label.set_label("\n".join(self._lines))


class DispatchCard(BaseCard):
    def __init__(self, body: str, right: str = ""):
        super().__init__(spacing=2)
        card = _card("", "dispatch")
        text = body.replace("\n", " ").strip()
        if right and not re.search(r"\bT\d{4}", text):
            # tool + command + ATT&CK info from the right-hand title
            text = f"{right}  ·  {text}"
        card.append(_body_label("▸ " + text))
        self.append(card)


class ExecutingCard(BaseCard):
    def __init__(self, body: str = ""):
        super().__init__(spacing=2)
        card = _card("", "executing")
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._spinner = Gtk.Spinner()
        self._spinner.start()
        row.append(self._spinner)
        row.append(_body_label("EXECUTING " + body))
        card.append(row)
        self.append(card)

    def teardown(self) -> None:
        try:
            self._spinner.stop()
        except Exception:
            pass
        super().teardown()


class TurnHeader(BaseCard):
    """Centred separator row: ─── TURN 1 ─── with the metadata under it."""

    def __init__(self, title: str, body: str = ""):
        super().__init__(spacing=2)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
        row.set_margin_top(12)
        row.set_margin_bottom(2)
        sep_l = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        sep_l.set_hexpand(True)
        sep_l.set_valign(Gtk.Align.CENTER)
        lbl = Gtk.Label(label=title.strip().upper())
        lbl.add_css_class("turn-header")
        lbl.set_margin_top(0)
        lbl.set_margin_bottom(0)
        sep_r = Gtk.Separator(orientation=Gtk.Orientation.HORIZONTAL)
        sep_r.set_hexpand(True)
        sep_r.set_valign(Gtk.Align.CENTER)
        row.append(sep_l)
        row.append(lbl)
        row.append(sep_r)
        self.append(row)

        lines = [re.sub(r"\s+", " ", l).strip() for l in body.splitlines() if l.strip()]
        if lines:
            meta = Gtk.Label(label=lines[0], xalign=0.5)
            meta.add_css_class("turn-meta")
            meta.set_wrap(True)
            self.append(meta)
        if len(lines) > 1:
            who = Gtk.Label(label=lines[1], xalign=0.5)
            who.add_css_class("turn-meta")
            self.append(who)


class BannerCard(BaseCard):
    def __init__(self, art: str):
        super().__init__(spacing=0)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
        box.add_css_class("banner")
        lbl = Gtk.Label(label=art, xalign=0.5)
        lbl.add_css_class("banner-art")
        box.append(lbl)
        self.append(box)


# ═════════════════════════════════════════════════════════════════════
# CONVERSATION VIEW
# ═════════════════════════════════════════════════════════════════════

def classify_panel_title(title: str) -> str:
    t = title.upper()
    # ⛔ error alerts can mention DISPATCH/COMMAND in their title — check first
    if "⛔" in title or "ERROR" in t or "FAILED" in t: return "error"
    if "MANUAL" in t and ("PLAYBOOK" in t or "MANUAL" == t.strip()): return "manual"
    if "THOUGHT" in t:   return "thought"
    if "EXECUTING" in t: return "executing"
    if "VERIFICATION" in t: return "verify"
    if "DISPATCH" in t:  return "dispatch"
    if "COMMAND" in t:   return "command"
    if "RESULT" in t:    return "result"
    if "FINDING" in t:   return "findings"
    if "TURN" in t:      return "turn"
    return "info"


class ConversationView(Gtk.ScrolledWindow):
    def __init__(self, on_decision: Callable[[str], None], *,
                 on_entity: Optional[Callable[[Dict[str, Any], Gtk.Widget], None]] = None,
                 on_findings: Optional[Callable[[List[Dict[str, Any]]], None]] = None):
        super().__init__()
        self.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        self.set_kinetic_scrolling(True)
        self.set_hexpand(True); self.set_vexpand(True)
        self.add_css_class("feed")

        self._on_decision = on_decision
        self._on_entity = on_entity
        self._on_findings = on_findings

        self._inner = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._inner.add_css_class("feed-inner")
        self.set_child(self._inner)

        self._latest_command: Optional[CommandCard] = None
        self._max_cards = 400
        self._stick_bottom = True
        self._auto_scrolling = False
        self._plain_open: Optional[PlainCard] = None
        self._plain_lines = 0
        adj = self.get_vadjustment()
        adj.connect("changed", self._on_adj_changed)
        adj.connect("value-changed", self._on_adj_value_changed)
        self._adj = adj

    # ── scroll stickiness ─────────────────────────────────────────
    def _on_adj_value_changed(self, adj):
        if self._auto_scrolling:
            return
        # The user moved the view: stick only while they are at the bottom.
        at_bottom = adj.get_value() >= adj.get_upper() - adj.get_page_size() - 24
        self._stick_bottom = at_bottom

    def _on_adj_changed(self, adj):
        if self._stick_bottom:
            GLib.idle_add(self._scroll_to_bottom)

    def _scroll_to_bottom(self) -> bool:
        adj = self._adj
        upper = adj.get_upper()
        page = adj.get_page_size()
        target = max(0.0, upper - page)
        if abs(adj.get_value() - target) > 1.0:
            self._auto_scrolling = True
            try:
                adj.set_value(target)
            finally:
                self._auto_scrolling = False
        return False

    @property
    def inner(self) -> Gtk.Box:
        return self._inner

    @property
    def cards(self) -> List[Gtk.Widget]:
        out = []
        c = self._inner.get_first_child()
        while c is not None:
            out.append(c)
            c = c.get_next_sibling()
        return out

    # ── append / trim ─────────────────────────────────────────────
    def append(self, widget: Gtk.Widget, *, coalescable: bool = False) -> None:
        if not coalescable:
            self._plain_open = None
        self._inner.append(widget)
        kids = self.cards
        if len(kids) > self._max_cards:
            for k in kids[: len(kids) - self._max_cards]:
                if k is self._latest_command:
                    self._latest_command = None
                if hasattr(k, "teardown"):
                    try:
                        k.teardown()
                    except Exception:
                        pass
                self._inner.remove(k)

    def _append_text(self, line: str) -> None:
        if "█" in line:
            self.append(BannerCard(line))
            return
        if self._plain_open is not None and self._plain_open.get_parent() is self._inner:
            self._plain_open.add_text(line)
            self._plain_lines += 1
            self._plain_open.limit()
            return
        self._plain_open = PlainCard(line)
        self._plain_lines = 1
        self.append(self._plain_open, coalescable=True)

    def clear(self) -> None:
        for k in self.cards:
            if hasattr(k, "teardown"):
                try:
                    k.teardown()
                except Exception:
                    pass
            self._inner.remove(k)
        self._latest_command = None
        self._plain_open = None
        self._plain_lines = 0

    def handle_event(self, ev: dict) -> Optional[str]:
        t = ev.get("type")

        if t == "panel":
            return self._handle_panel(ev.get("title", ""), ev.get("body", ""),
                                      ev.get("right", ""))

        if t == "text":
            self._append_text(ev.get("text", ""))
            return None

        if t == "status":
            self._plain_open = None
            return None

        if t == "prompt_ynq":
            if self._latest_command is not None:
                self._latest_command.enable_decision()
            return "ynq"

        if t == "prompt_password":
            return "password"

        if t == "prompt_text":
            return "text"

        if t == "fatal":
            self.append(ErrorCard("Fatal", ev.get("text", "")))
            return None

        return None

    def _handle_panel(self, title: str, body: str, right: str = "") -> Optional[str]:
        self._plain_open = None
        kind = classify_panel_title(title)
        if kind == "thought":
            self.append(ThoughtCard(body))
        elif kind in ("command", "verify"):
            card = CommandCard(body, right, title, on_decision=self._on_decision)
            self._latest_command = card
            self.append(card)
        elif kind == "result":
            self.append(ResultCard(body))
        elif kind == "findings":
            card = FindingsCard(title, body, on_entity=self._on_entity)
            self.append(card)
            if self._on_findings is not None and card.findings:
                self._on_findings(card.findings)
        elif kind == "error":
            clean_title = re.sub(r"^[⛔\s]+", "", title).strip() or "Error"
            self.append(ErrorCard(clean_title, body))
        elif kind == "manual":
            self.append(ManualPlaybookCard(body))
        elif kind == "dispatch":
            self.append(DispatchCard(body, right))
        elif kind == "executing":
            self.append(ExecutingCard(body))
        elif kind == "turn":
            self.append(TurnHeader(title, body))
        else:
            card = _card(title, "plain")
            card.append(_body_label(body))
            wrap = Gtk.Box(orientation=Gtk.Orientation.VERTICAL)
            wrap.append(card)
            self.append(wrap)
        return None


# ═════════════════════════════════════════════════════════════════════
# INPUT BAR — always enabled, dedicated rescue button
# ═════════════════════════════════════════════════════════════════════

class InputBar(Gtk.Box):
    def __init__(self,
                 on_send_text: Callable[[str], None],
                 on_rescue: Callable[[], None]):
        super().__init__(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._on_send_text = on_send_text
        self._on_rescue = on_rescue
        self.add_css_class("input-bar")

        self._hint = Gtk.Label(label="Tell Athena what you want…", xalign=0)
        self._hint.add_css_class("input-hint")
        self.append(self._hint)

        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        self._entry = Gtk.Entry()
        self._entry.add_css_class("input-entry")
        self._entry.set_hexpand(True)
        self._entry.set_placeholder_text("type here, or use buttons above…")
        self._entry.connect("activate", lambda _e: self._send())
        row.append(self._entry)

        self._send_btn = Gtk.Button(label="➤")
        self._send_btn.add_css_class("send-button")
        self._send_btn.connect("clicked", lambda _b: self._send())
        row.append(self._send_btn)
        self.append(row)

        rescue_row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        rescue_row.add_css_class("rescue-row")
        rescue_row.set_halign(Gtk.Align.START)
        rescue_btn = Gtk.Button(label="🛟 I'm stuck — ask Athena for manual steps")
        rescue_btn.add_css_class("rescue-btn")
        rescue_btn.connect("clicked", lambda _b: self._on_rescue())
        rescue_row.append(rescue_btn)
        self.append(rescue_row)

        self.set_mode("text")

    def set_mode(self, mode: str) -> None:
        """Hints only — input itself is ALWAYS enabled."""
        if mode == "password":
            self._hint.set_label("PASSWORD REQUIRED")
            self._entry.set_visibility(False)
            self._entry.set_placeholder_text("(hidden)")
            self._entry.grab_focus()
        elif mode == "ynq":
            self._hint.set_label("TAP A BUTTON ABOVE — RUN · SKIP · QUIT")
            self._entry.set_visibility(True)
            self._entry.set_placeholder_text("or type free text…")
        else:
            self._hint.set_label("Tell Athena what you want…")
            self._entry.set_visibility(True)
            self._entry.set_placeholder_text("type here, or use buttons above…")
        self._entry.set_sensitive(True)
        self._send_btn.set_sensitive(True)

    def _send(self) -> None:
        text = self._entry.get_text()
        self._entry.set_text("")
        if text.strip():
            self._on_send_text(text)


# ═════════════════════════════════════════════════════════════════════
# ENGAGEMENT WIZARD — libadwaita form with validation
# ═════════════════════════════════════════════════════════════════════

class EngagementWizard:
    """Single form: target IP, domain, notes, goal.  Sends them as
    sequential inputs to athena.py's startup prompts."""

    def __init__(self, parent: Gtk.Window,
                 on_done: Callable[[Dict[str, str]], None],
                 on_cancel: Callable[[], None]):
        self._parent = parent
        self._on_done = on_done
        self._on_cancel = on_cancel
        self._last = Config.get("last_target") or {}
        self._dlg: Optional[Adw.AlertDialog] = None
        self._build_and_present()

    @staticmethod
    def _entry(title: str, text: str, placeholder: str) -> Adw.EntryRow:
        row = Adw.EntryRow()
        row.set_use_markup(False)
        row.set_title(title)
        row.set_show_apply_button(False)
        row.set_text(text)
        if hasattr(row, "set_placeholder_text"):
            row.set_placeholder_text(placeholder)
        return row

    def is_valid(self) -> bool:
        return bool((self._ip.get_text().strip() or
                     self._dom.get_text().strip()))

    def _on_changed(self, _row) -> None:
        if self._dlg is not None and hasattr(self._dlg, "set_response_enabled"):
            self._dlg.set_response_enabled("start", self.is_valid())

    def _submit(self) -> None:
        if self.is_valid() and self._dlg is not None:
            # choosing the default response programmatically
            try:
                self._dlg.response("start")
            except Exception:
                self._on_response(self._dlg, "start")

    def _build_and_present(self) -> None:
        last = self._last
        self._ip = self._entry("Target IP / CIDR", last.get("ip", ""),
                               "10.10.10.5  or  192.168.1.0/24")
        self._dom = self._entry("Domain / URL (optional)", last.get("domain", ""),
                                "example.com  or  https://app.target.tld")
        self._notes = self._entry("Notes (HTB, CTF, client tag…)", last.get("notes", ""),
                                  "HTB box · CTF · client X · …")
        self._goal = self._entry(
            "What do you want from this target?",
            last.get("goal") or "Enumerate services, find low-hanging vulns, get a foothold.",
            "what do you want Athena to do with this target?")

        group = Adw.PreferencesGroup()
        group.set_description(esc_markup(
            "Set the target and your objective.  Athena plans from there."))
        for r in (self._ip, self._dom, self._notes, self._goal):
            group.add(r)
            r.connect("changed", self._on_changed)
        self._goal.connect("entry-activated", lambda _r: self._submit())

        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        body.set_size_request(380, -1)
        body.append(group)

        sub = Gtk.Label(
            label="At least one of IP / domain is required.",
            xalign=0)
        sub.add_css_class("wizard-sub")
        body.append(sub)

        dlg = self._make_dialog("New Engagement", body)
        self._dlg = dlg
        if hasattr(dlg, "set_response_enabled"):
            dlg.set_response_enabled("start", self.is_valid())
        if hasattr(Adw, "AlertDialog"):
            dlg.present(self._parent)
        else:
            dlg.present()

    def _make_dialog(self, title: str, body: Gtk.Widget) -> Adw.AlertDialog:
        if hasattr(Adw, "AlertDialog"):
            dlg = Adw.AlertDialog.new(title, "")
            dlg.set_extra_child(body)
            dlg.add_response("cancel", "Cancel")
            dlg.add_response("start", "▶  Start")
            dlg.set_default_response("start")
            dlg.set_close_response("cancel")
            dlg.set_response_appearance("start", Adw.ResponseAppearance.SUGGESTED)
            dlg.connect("response", self._on_response)
            return dlg
        dlg = Adw.MessageDialog.new(self._parent, title, "")
        dlg.set_extra_child(body)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("start", "▶  Start")
        dlg.set_default_response("start")
        dlg.set_close_response("cancel")
        dlg.set_response_appearance("start", Adw.ResponseAppearance.SUGGESTED)
        dlg.connect("response", self._on_response)
        return dlg

    def _on_response(self, _dlg, response: str) -> None:
        if response != "start" or not self.is_valid():
            self._on_cancel()
            return
        goal = self._goal.get_text().strip().replace("\n", " ").replace("\r", " ")
        values = {
            "ip":     self._ip.get_text().strip(),
            "domain": self._dom.get_text().strip(),
            "notes":  self._notes.get_text().strip(),
            "goal":   goal,
        }
        Config.set("last_target", values)
        self._on_done(values)


# ═════════════════════════════════════════════════════════════════════
# SETTINGS PAGE  (v8.1) — Adw.PreferencesPage: providers, live models,
# active model, generation, opt-in engines.  Same settings.json the CLI
# reads; keys exported into the environment before Athena is (re)spawned.
# ═════════════════════════════════════════════════════════════════════

class SettingsPage:
    def __init__(self, window: "AthenaWindow"):
        self._window = window
        self._settings = load_settings()
        self._rows = provider_rows()
        self._entries: Dict[str, Gtk.PasswordEntry] = {}
        self._notes: Dict[str, Gtk.Label] = {}
        self._live: Dict[str, List[str]] = {}
        self._toggles: Dict[str, Any] = {}
        self._combos: Dict[str, Adw.ComboRow] = {}
        self._temp: Optional[Adw.SpinRow] = None
        self._max: Optional[Adw.SpinRow] = None
        self._extras: Dict[str, Gtk.Widget] = {}
        self._saved_pinned = ""
        self.page = self._build()

    # ── construction ──────────────────────────────────────────────
    def _build(self) -> Adw.PreferencesPage:
        page = Adw.PreferencesPage()
        page.set_title("Settings")
        page.set_icon_name("emblem-system-symbolic")

        # Providers & keys
        grp = Adw.PreferencesGroup()
        grp.set_title(esc_markup("Providers & keys"))
        grp.set_description(esc_markup(
            "Paste a key for any provider (all free tiers welcome).  Keys are "
            "saved to ~/.athena/settings.json (chmod 600) and exported to "
            "Athena on launch."))
        keys = self._settings.get("provider_keys") or {}
        for row in self._rows:
            p = row["provider"]
            ex = Adw.ExpanderRow()
            ex.set_use_markup(False)
            ex.set_title(row["label"])
            ex.set_subtitle(row.get("env") or "no key needed (local)")
            note = Gtk.Label(label="")
            note.add_css_class("model-count")
            self._notes[p] = note
            ex.add_suffix(note)
            if row["free"]:
                fb = Gtk.Label(label="FREE")
                fb.add_css_class("badge-free")
                fb.set_valign(Gtk.Align.CENTER)
                ex.add_suffix(fb)
            env = row.get("env") or ""
            cur = keys.get(p, "") or (os.environ.get(env, "") if env else "")
            if cur:
                note.set_label("key saved")
            entry = Gtk.PasswordEntry()
            entry.set_show_peek_icon(True)
            entry.set_hexpand(True)
            entry.add_css_class("wizard-entry")
            entry.set_tooltip_text("paste API key")
            entry.set_text(cur)
            self._entries[p] = entry
            ex.add_row(self._wrap_row(entry))

            brow = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
            rbtn = Gtk.Button(label="List live models")
            rbtn.connect("clicked", lambda _b, pp=p: self._refresh(pp))
            brow.append(rbtn)
            ex.add_row(self._wrap_row(brow))
            grp.add(ex)
            if p == "groq" or row["free"]:
                ex.set_expanded(p in (self._settings.get("provider_enabled") or {}))
        page.add(grp)

        # Active model
        mg = Adw.PreferencesGroup()
        mg.set_title("Active model")
        mg.set_description("Leave on (auto) for the best available model; a "
                           "live catalogue or the pinned model fills this list.")
        self._active_combo = Adw.ComboRow()
        self._active_combo.set_use_markup(False)
        self._active_combo.set_title("Model")
        self._active_combo.set_subtitle("pinned model first, then live catalogue")
        self._active_combo.set_model(Gtk.StringList.new(["(auto)"]))
        self._active_combo.connect("notify::selected", self._on_combo_changed)
        self._combos[""] = self._active_combo
        self._active_combo_items: List[str] = ["(auto)"]
        mg.add(self._active_combo)
        self._pinned_row = Adw.ActionRow()
        self._pinned_row.set_use_markup(False)
        self._pinned_row.set_title("Pinned")
        self._pinned_row.set_subtitle(str(self._settings.get("active_model") or "(auto)"))
        self._pinned_row.set_activatable(False)
        mg.add(self._pinned_row)
        page.add(mg)
        self._rebuild_model_choices()
        self._restore_pinned_without_catalogue()

        # Generation
        gg = Adw.PreferencesGroup()
        gg.set_title("Generation")
        gg.set_description("Temperature and output budget for every request.")
        self._temp = Adw.SpinRow.new(
            Gtk.Adjustment.new(float(self._settings.get("temperature", 0.2)),
                               0.0, 2.0, 0.05, 0.1, 0), 0.05, 2)
        self._temp.set_title("Temperature")
        self._temp.set_subtitle("0 = deterministic · 2 = wild")
        gg.add(self._temp)
        self._max = Adw.SpinRow.new(
            Gtk.Adjustment.new(float(self._settings.get("max_tokens", 4096)),
                               256.0, 32768.0, 256.0, 512.0, 0), 256.0, 0)
        self._max.set_title("Max tokens")
        self._max.set_subtitle("output budget per reply")
        gg.add(self._max)
        page.add(gg)

        # Opt-in engines
        og = Adw.PreferencesGroup()
        og.set_title("Opt-in engines")
        og.set_description("Sensitive — off by default.")
        for feat, title, sub in OPTIN_ENGINES:
            sw = Adw.SwitchRow()
            sw.set_use_markup(False)
            sw.set_title(title)
            sw.set_subtitle(sub)
            sw.set_active(bool(self._settings.get(feat, False)))
            self._toggles[feat] = sw
            og.add(sw)
        page.add(og)
        return page

    @staticmethod
    def _wrap_row(widget: Gtk.Widget) -> Gtk.Box:
        box = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=6)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(6)
        widget.set_hexpand(True)
        box.append(widget)
        return box

    # ── live model listing ────────────────────────────────────────
    def _refresh(self, provider: str) -> None:
        mod = load_providers_module()
        if mod is None:
            self._notes[provider].set_label("providers module missing")
            self._notes[provider].add_css_class("err")
            return
        key = self._entries[provider].get_text().strip()
        self._settings.setdefault("provider_keys", {})[provider] = key
        env = next((r.get("env") for r in self._rows
                    if r["provider"] == provider), "")
        if env and key:
            os.environ[env] = key
        self._notes[provider].remove_css_class("err")
        self._notes[provider].set_label("loading…")

        def work():
            try:
                got = mod.list_models(provider, timeout=8, use_cache=False,
                                      settings=self._settings)
                models = got.get("models") or []
                err = got.get("error", "")
            except Exception as e:
                models, err = [], f"{type(e).__name__}: {e}"
            GLib.idle_add(self._apply_models, provider, models, err)
        threading.Thread(target=work, daemon=True).start()

    def _apply_models(self, provider: str, models: List[str], err: str) -> bool:
        if models:
            self._live[provider] = models
            self._notes[provider].set_label(f"{len(models)} live")
            self._notes[provider].remove_css_class("err")
            self._rebuild_model_choices()
        else:
            self._notes[provider].add_css_class("err")
            self._notes[provider].set_label(("no models" if not err else err[:40]))
        return False

    def _restore_pinned_without_catalogue(self) -> None:
        """Show the pinned model (settings.json active_model) even before any
        provider catalogue was listed in this session."""
        pinned = str(self._settings.get("active_model") or "")
        self._saved_pinned = pinned
        opts = ["(auto)"]
        if pinned:
            opts.append(pinned)
        for p, models in self._live.items():
            for m in models[:25]:
                name = f"{p}/{m}"
                if name not in opts:
                    opts.append(name)
        self._active_combo_items = opts
        self._active_combo.set_model(Gtk.StringList.new(opts))
        idx = 0
        for i, o in enumerate(opts):
            if o == pinned:
                idx = i
                break
        self._active_combo.set_selected(idx)
        self._pinned_row.set_subtitle(pinned or "(auto)")

    def _rebuild_model_choices(self) -> None:
        pinned = str(self._settings.get("active_model") or "")
        opts = ["(auto)"]
        if pinned:
            opts.append(pinned)          # pinned first
        for p, models in self._live.items():
            for m in models[:25]:
                name = f"{p}/{m}"
                if name not in opts:
                    opts.append(name)
        cur = pinned
        sel = self._active_combo.get_selected_item()
        if sel is not None:
            c = sel.get_string()
            if c and c in opts:
                cur = "" if c == "(auto)" else c
        self._active_combo_items = opts
        self._active_combo.set_model(Gtk.StringList.new(opts))
        for i, o in enumerate(opts):
            if o == cur:
                self._active_combo.set_selected(i)
                break

    def _on_combo_changed(self, combo: Adw.ComboRow, _pspec) -> None:
        sel = combo.get_selected_item()
        if sel is None:
            return
        name = sel.get_string()
        self._pinned_row.set_subtitle(name or "(auto)")

    # ── save ──────────────────────────────────────────────────────
    def save(self) -> bool:
        """Persist settings.json and export keys.  Returns True on success."""
        keys = dict(self._settings.get("provider_keys") or {})
        enabled = dict(self._settings.get("provider_enabled") or {})
        for row in self._rows:
            p = row["provider"]
            val = self._entries[p].get_text().strip()
            if val:
                keys[p] = val
                env = row.get("env") or ""
                if env:
                    os.environ[env] = val
            # Keyed providers: a saved key means enabled. Keyless/local
            # providers (Ollama) are left to auto-detection, not forced off.
            if row.get("env"):
                enabled[p] = bool(val)
            else:
                enabled.pop(p, None)
        self._settings["provider_keys"] = keys
        self._settings["provider_enabled"] = enabled
        for feat, sw in self._toggles.items():
            self._settings[feat] = bool(sw.get_active())
        if self._temp is not None:
            self._settings["temperature"] = round(float(self._temp.get_value()), 2)
        if self._max is not None:
            self._settings["max_tokens"] = int(self._max.get_value())
        sel = self._active_combo.get_selected_item()
        sel_txt = sel.get_string() if sel is not None else "(auto)"
        self._settings["active_model"] = "" if sel_txt == "(auto)" else sel_txt
        ok = save_settings(self._settings)
        # Keep config.json's legacy groq key in sync (config is what the GUI
        # reads at boot to decide whether a key prompt is needed).
        groq = keys.get("groq", "")
        if groq:
            Config.set("groq_api_key", groq)
        if groq:
            persist_shell_rc_line("GROQ_API_KEY", groq)
        return ok

    def reload(self) -> None:
        self._settings = load_settings()
        for row in self._rows:
            p = row["provider"]
            keys = self._settings.get("provider_keys") or {}
            if p in self._entries:
                self._entries[p].set_text(keys.get(p, "") or "")
        self._restore_pinned_without_catalogue()


# ═════════════════════════════════════════════════════════════════════
# SIMPLE PAGES — Overview, Findings, Engines, Models, Logs
# ═════════════════════════════════════════════════════════════════════

def _scroll_page(title: str, subtitle: str, *, header_widget: Optional[Gtk.Widget] = None
                 ) -> Tuple[Gtk.ScrolledWindow, Gtk.Box]:
    scroll = Gtk.ScrolledWindow()
    scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
    scroll.set_vexpand(True)
    scroll.set_hexpand(True)
    scroll.add_css_class("page-scroll")
    box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=12)
    box.add_css_class("page-box")
    t = Gtk.Label(label=title, xalign=0)
    t.add_css_class("page-title")
    box.append(t)
    if subtitle:
        s = Gtk.Label(label=subtitle, xalign=0)
        s.add_css_class("page-sub")
        s.set_wrap(True)
        s.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        box.append(s)
    if header_widget is not None:
        box.append(header_widget)
    scroll.set_child(box)
    return scroll, box


class OverviewPage:
    """At-a-glance mission status — tiles + details, fed by status_bar and
    the TURN panels."""

    def __init__(self):
        self._target = ""
        self._agent = ""
        self._model = ""
        self._verified = "0"
        self._unverified = "0"
        self._techniques = "0"
        self._scope = False
        self._turns = 0
        self._findings = 0
        self._last_cmd = ""
        self._started = time.time()
        self.page = self._build()

    def _tile(self, label: str, value: str = "0", acc: str = "") -> Tuple[Gtk.Box, Gtk.Label]:
        tile = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        tile.add_css_class("tile")
        v = Gtk.Label(label=value, xalign=0)
        v.add_css_class("tile-value")
        if acc:
            v.add_css_class(acc)
        tile.append(v)
        l = Gtk.Label(label=label.upper(), xalign=0)
        l.add_css_class("tile-label")
        tile.append(l)
        return tile, v

    def _build(self) -> Gtk.ScrolledWindow:
        scroll, box = _scroll_page(
            "Overview", "Mission state reported by the agent — refreshed on every turn.")
        grid = Gtk.Grid()
        grid.set_column_spacing(10)
        grid.set_row_spacing(10)
        grid.set_column_homogeneous(True)
        tiles = [
            ("Verified findings", "0", "accent-ok", "verified"),
            ("Unverified", "0", "accent-warn", "unverified"),
            ("ATT&CK techniques", "0", "accent-rose", "techniques"),
            ("Turns", "0", "accent-violet", "turns"),
            ("Findings in feed", "0", "accent-cyan", "findings"),
            ("Elapsed", "00:00", "", "elapsed"),
        ]
        self._tile_labels: Dict[str, Gtk.Label] = {}
        for i, (label, val, acc, key) in enumerate(tiles):
            t, v = self._tile(label, val, acc)
            self._tile_labels[key] = v
            grid.attach(t, i % 3, i // 3, 1, 1)
        box.append(grid)

        card = _card("Mission", "plain")
        card.remove_css_class("plain")
        self._kv: Dict[str, Gtk.Label] = {}
        for key, label in (("target", "TARGET"), ("agent", "AGENT"),
                           ("model", "MODEL"), ("scope", "SCOPE"),
                           ("last", "LAST TURN")):
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=10)
            k = Gtk.Label(label=label, xalign=0)
            k.add_css_class("kv-key")
            k.set_size_request(110, -1)
            row.append(k)
            v = Gtk.Label(label="—", xalign=0)
            v.add_css_class("kv-value")
            v.set_hexpand(True)
            v.set_wrap(True)
            v.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
            v.set_selectable(True)
            row.append(v)
            self._kv[key] = v
            card.append(row)
        box.append(card)
        return scroll

    def update_status(self, st: Dict[str, str]) -> None:
        if st.get("target"):
            self._target = st["target"]
        if st.get("agent"):
            self._agent = st["agent"]
        if st.get("model"):
            self._model = st["model"]
        if st.get("verified"):
            self._verified = st["verified"]
        if st.get("unverified"):
            self._unverified = st["unverified"]
        if st.get("techniques"):
            self._techniques = st["techniques"]
        self._scope = st.get("scope_on") == "1"
        self._refresh()

    def note_turn(self) -> None:
        self._turns += 1
        self._refresh()

    def note_findings(self, n: int) -> None:
        self._findings += n
        self._refresh()

    def note_command(self, cmd: str) -> None:
        self._last_cmd = cmd
        self._refresh()

    def _fmt_elapsed(self) -> str:
        s = int(time.time() - self._started)
        return f"{s // 60:02d}:{s % 60:02d}"

    def _refresh(self) -> None:
        tl = self._tile_labels
        tl["verified"].set_label(self._verified)
        tl["unverified"].set_label(self._unverified)
        tl["techniques"].set_label(self._techniques)
        tl["turns"].set_label(str(self._turns))
        tl["findings"].set_label(str(self._findings))
        tl["elapsed"].set_label(self._fmt_elapsed())
        self._kv["target"].set_label(self._target or "—")
        self._kv["agent"].set_label(self._agent or "—")
        self._kv["model"].set_label(self._model or "—")
        self._kv["scope"].set_label("● SCOPE ON" if self._scope else "○ scope off")
        self._kv["last"].set_label(self._last_cmd or "—")


class FindingsPage:
    """Every finding extracted so far, deduplicated, with entity popovers."""

    def __init__(self, on_ask: Optional[Callable[[str], None]] = None):
        self._on_ask = on_ask
        self._findings: Dict[str, Dict[str, Any]] = {}
        self._count_label = Gtk.Label(label="0")
        self._count_label.add_css_class("nav-count")
        self._list = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        self._empty = Adw.StatusPage()
        self._empty.set_icon_name("edit-find-symbolic")
        self._empty.set_title("No findings yet")
        self._empty.set_description("Findings appear here as Athena extracts them "
                                    "from command output.")
        self.page = self._build()
        self._refresh()

    def _build(self) -> Gtk.ScrolledWindow:
        scroll, box = _scroll_page(
            "Findings", "Everything extracted in this session — click a row for details.")
        hint = Gtk.Label(label="Deduplicated across turns.  Click a row to copy, "
                              "or ask Athena about it.", xalign=0)
        hint.add_css_class("finding-meta")
        box.append(hint)
        box.append(self._empty)
        box.append(self._list)
        return scroll

    def add(self, findings: List[Dict[str, Any]]) -> int:
        added = 0
        for f in findings:
            if f["key"] not in self._findings:
                self._findings[f["key"]] = f
                added += 1
        if added:
            self._refresh()
        return added

    def count(self) -> int:
        return len(self._findings)

    def _refresh(self) -> None:
        _clear_box(self._list)
        n = len(self._findings)
        self._count_label.set_label(str(n))
        if n:
            self._count_label.add_css_class("hot")
        else:
            self._count_label.remove_css_class("hot")
        self._empty.set_visible(n == 0)
        for f in sorted(self._findings.values(),
                        key=lambda x: (not x.get("verified"), x.get("ftype", ""),
                                       x.get("value", ""))):
            btn = _making_as_entity_button(f, self._open_entity)
            self._list.append(btn)

    def _open_entity(self, finding: Dict[str, Any], widget: Gtk.Widget) -> None:
        pop = EntityPopover(finding, on_ask=self._on_ask)
        pop.set_parent(widget)
        pop.popup()


class EnginesPage:
    """The in-process engines (athena_ext.bridge REGISTRY) + opt-in flags."""

    def __init__(self):
        self.page = self._build()

    def _build(self) -> Gtk.ScrolledWindow:
        scroll, box = _scroll_page(
            "Engines", "In-process tools Athena can call without a shell.  "
                       "Opt-in engines are switched in Settings.")
        bridge = load_bridge_module()
        names: List[str] = []
        if bridge is not None:
            try:
                names = list(bridge.REGISTRY.keys())
            except Exception:
                names = []
        hdr = Gtk.Label(label=f"{len(names)} SMART ENGINE(S) ONLINE", xalign=0)
        hdr.add_css_class("field-label")
        box.append(hdr)
        if not names:
            warn = Gtk.Label(label="bridge module unavailable — engines are listed by the CLI.",
                             xalign=0)
            warn.add_css_class("finding-meta")
            box.append(warn)
        grid = Gtk.Grid()
        grid.set_column_spacing(8)
        grid.set_row_spacing(6)
        grid.set_column_homogeneous(True)
        for i, name in enumerate(names):
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            row.add_css_class("engine-row")
            lbl = Gtk.Label(label=name, xalign=0)
            lbl.add_css_class("engine-name")
            lbl.set_hexpand(True)
            lbl.set_ellipsize(Pango.EllipsizeMode.END)
            row.append(lbl)
            tag = Gtk.Label(label="pure")
            tag.add_css_class("engine-tag")
            row.append(tag)
            grid.attach(row, i % 3, i // 3, 1, 1)
        if names:
            box.append(grid)

        settings = load_settings()
        og = Gtk.Label(label="OPT-IN ENGINES", xalign=0)
        og.add_css_class("field-label")
        box.append(og)
        for feat, title, sub in OPTIN_ENGINES:
            row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            row.add_css_class("toggle-row")
            txt = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
            txt.set_hexpand(True)
            tt = Gtk.Label(label=title, xalign=0)
            tt.add_css_class("toggle-title")
            st = Gtk.Label(label=sub, xalign=0)
            st.add_css_class("toggle-sub")
            st.set_wrap(True)
            txt.append(tt)
            txt.append(st)
            row.append(txt)
            on = bool(settings.get(feat, False))
            pill = Gtk.Label(label="ON" if on else "OFF")
            pill.add_css_class("pill-ok" if on else "pill-off")
            row.append(pill)
            box.append(row)
        return scroll


class ModelsPage:
    """The active fallback chain as the agent would try it, and which
    providers have keys.  Editing happens on the Settings page."""

    def __init__(self):
        self.page = self._build()

    def _build(self) -> Gtk.ScrolledWindow:
        scroll, box = _scroll_page(
            "Models", "The fallback chain Athena walks when a provider fails.")
        settings = load_settings()
        active = str(settings.get("active_model") or "")
        ar = Gtk.Label(label=f"ACTIVE MODEL  ·  {active or '(auto)'}", xalign=0)
        ar.add_css_class("kv-value")
        ar.set_selectable(True)
        box.append(ar)

        mod = load_providers_module()
        chain: List[Tuple[str, str, str]] = []
        if mod is not None:
            try:
                chain = mod.build_chain(settings, live=False)
            except Exception:
                chain = []
        hdr = Gtk.Label(label="FALLBACK CHAIN", xalign=0)
        hdr.add_css_class("field-label")
        box.append(hdr)
        if chain:
            group = []
            for i, (mid, display, prov) in enumerate(chain):
                row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
                row.add_css_class("engine-row")
                rank = Gtk.Label(label=f"{i + 1:>2}")
                rank.add_css_class("chain-rank")
                row.append(rank)
                nm = Gtk.Label(label=f"{prov}/{mid}", xalign=0)
                nm.add_css_class("engine-name")
                nm.set_hexpand(True)
                nm.set_ellipsize(Pango.EllipsizeMode.END)
                nm.set_tooltip_text(f"{display}  ({prov})")
                row.append(nm)
                tag = Gtk.Label(label="pinned" if i == 0 and "active_model" in settings
                                else "fallback")
                tag.add_css_class("engine-tag")
                row.append(tag)
                group.append(row)
            for r in group:
                box.append(r)
        else:
            warn = Gtk.Label(label="No chain — add a provider key on Settings.",
                             xalign=0)
            warn.add_css_class("finding-meta")
            box.append(warn)

        ph = Gtk.Label(label="PROVIDERS WITH A KEY", xalign=0)
        ph.add_css_class("field-label")
        box.append(ph)
        keys = settings.get("provider_keys") or {}
        for row in provider_rows():
            p = row["provider"]
            has_key = bool(keys.get(p) or (row.get("env") and os.environ.get(row["env"])))
            r = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            r.add_css_class("engine-row")
            nm = Gtk.Label(label=row["label"], xalign=0)
            nm.add_css_class("engine-name")
            nm.set_hexpand(True)
            r.append(nm)
            if has_key or not row.get("env"):
                pill = Gtk.Label(label="ready")
                pill.add_css_class("pill-ok")
            else:
                pill = Gtk.Label(label="no key")
                pill.add_css_class("pill-off")
            r.append(pill)
            box.append(r)
        return scroll


class LogsPage:
    """Session logs from ~/.athena/logs — list, then view inline."""

    def __init__(self):
        self._stack = Gtk.Stack()
        self._stack.set_transition_type(Gtk.StackTransitionType.CROSSFADE)
        self._list_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=4)
        self._viewer_title = Gtk.Label(label="", xalign=0)
        self._viewer_title.add_css_class("page-title")
        self._viewer_text = Gtk.Label(label="", xalign=0)
        self._viewer_text.add_css_class("log-text")
        self._viewer_text.set_wrap(True)
        self._viewer_text.set_wrap_mode(Pango.WrapMode.WORD_CHAR)
        self._viewer_text.set_selectable(True)
        self.page = self._build()
        self.refresh()

    def _build(self) -> Gtk.Stack:
        scroll, box = _scroll_page("Logs", "Session transcripts from ~/.athena/logs.")
        box.append(self._list_box)
        self._stack.add_named(scroll, "list")

        vscroll = Gtk.ScrolledWindow()
        vscroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        vbox = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=10)
        vbox.add_css_class("page-box")
        back = Gtk.Button(label="← Back to logs")
        back.add_css_class("link-btn")
        back.set_halign(Gtk.Align.START)
        back.connect("clicked", lambda _b: self._stack.set_visible_child_name("list"))
        vbox.append(back)
        vbox.append(self._viewer_title)
        vbox.append(self._viewer_text)
        vscroll.set_child(vbox)
        self._stack.add_named(vscroll, "view")
        return self._stack

    def refresh(self) -> None:
        _clear_box(self._list_box)
        try:
            files = sorted(
                (f for f in os.listdir(LOG_DIR) if f.endswith(".txt")),
                reverse=True)
        except OSError:
            files = []
        if not files:
            st = Adw.StatusPage()
            st.set_icon_name("document-open-recent-symbolic")
            st.set_title("No session logs yet")
            st.set_description(f"Logs are written to {LOG_DIR} while a session runs.")
            self._list_box.append(st)
            return
        for name in files[:80]:
            path = os.path.join(LOG_DIR, name)
            try:
                size = os.path.getsize(path)
            except OSError:
                size = 0
            b = Gtk.Button()
            b.add_css_class("flat")
            b.add_css_class("engine-row")
            inner = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
            nm = Gtk.Label(label=name, xalign=0)
            nm.add_css_class("engine-name")
            nm.set_hexpand(True)
            inner.append(nm)
            sz = Gtk.Label(label=f"{size // 1024} KB")
            sz.add_css_class("engine-tag")
            inner.append(sz)
            b.set_child(inner)
            b.connect("clicked", lambda _b, pp=path, nn=name: self._open(pp, nn))
            self._list_box.append(b)

    def _open(self, path: str, name: str) -> None:
        try:
            with open(path, errors="replace") as f:
                text = f.read()
        except OSError as e:
            text = f"(could not read: {e})"
        if len(text) > 400_000:
            text = text[:400_000] + "\n… (truncated for display)"
        self._viewer_title.set_label(name)
        self._viewer_text.set_label(text)
        self._stack.set_visible_child_name("view")


# ═════════════════════════════════════════════════════════════════════
# MAIN WINDOW
# ═════════════════════════════════════════════════════════════════════

QUICK_COMMANDS = [
    ("ENGAGEMENT", [
        ("target", "Re-set Target"),
        ("workflow", "Workflows"),
        ("dashboard", "Dashboard"),
    ]),
    ("INTELLIGENCE", [
        ("findings", "Findings"),
        ("tree", "Task Tree"),
        ("graph", "Attack Graph"),
        ("mitre", "MITRE ATT&CK"),
    ]),
    ("SYSTEM", [
        ("scope", "Scope / RoE"),
        ("tools", "Tools"),
        ("model", "Model Chain"),
        ("model providers", "Providers"),
        ("engines", "Engines"),
        ("settings", "Settings"),
        ("agents", "Agents"),
    ]),
    ("SESSION", [
        ("save", "Save"),
        ("report", "Report"),
        ("clear", "Clear Memory"),
        ("reset", "Full Reset"),
        ("help", "Help"),
    ]),
]


class AthenaWindow(Adw.ApplicationWindow):
    def __init__(self, application: Adw.Application):
        super().__init__(application=application)
        self.set_title("Athena")
        self.set_default_size(1180, 820)
        self.set_size_request(380, 560)

        cfg = Config.load()
        key = cfg.get("groq_api_key", "")
        if key and not os.environ.get("GROQ_API_KEY"):
            os.environ["GROQ_API_KEY"] = key
        # v7.8 — export every provider key from the shared settings file so a
        # key saved in the GUI (or by the CLI) reaches the spawned agent.
        try:
            _s = load_settings()
            _envs = {r["provider"]: r.get("env") for r in provider_rows()}
            for _p, _k in (_s.get("provider_keys") or {}).items():
                _env = _envs.get(_p) or ""
                if _env and _k and not os.environ.get(_env):
                    os.environ[_env] = str(_k)
        except Exception:
            pass

        self._process: Optional[AthenaProcess] = None
        self._pending_inputs: List[str] = []
        self._wizard_open = False
        self._activity_dot: Optional[Gtk.Box] = None
        self._activity_state = "idle"
        self._page_title: Optional[Adw.WindowTitle] = None
        self._page_subtitle = "no target · idle"
        self._current_page = "session"
        self._nav_rows: Dict[str, Adw.ActionRow] = {}
        self._status = parse_status("")

        # data pages
        self._overview = OverviewPage()
        self._findings_page = FindingsPage(on_ask=self._ask_about)
        self._engines_page = EnginesPage()
        self._models_page = ModelsPage()
        self._logs_page = LogsPage()
        self._settings_page = SettingsPage(self)

        # session page
        self._conversation = ConversationView(
            on_decision=self._on_decision,
            on_entity=self._open_entity,
            on_findings=self._on_findings,
        )
        self._input = InputBar(on_send_text=self._on_send_text,
                               on_rescue=self._on_rescue)

        self.split = Adw.NavigationSplitView()
        self.split.set_min_sidebar_width(220)
        self.split.set_max_sidebar_width(280)
        self.split.set_sidebar_width_fraction(0.24)
        self.split.set_collapsed(False)
        self.split.set_sidebar(self._build_sidebar())
        self._content = self._build_content()
        self.split.set_content(self._content)

        # collapse automatically on narrow windows
        self._bp = None
        try:
            bp = Adw.Breakpoint.new(Adw.BreakpointCondition.parse("max-width: 720px"))
            bp.add_setter(self.split, "collapsed", True)
            self.add_breakpoint(bp)
            self._bp = bp
        except Exception:
            self._bp = None

        self.toast_overlay = Adw.ToastOverlay()
        self.toast_overlay.set_child(self.split)
        self.set_content(self.toast_overlay)

        self._install_actions()
        self._conversation.append(WelcomeCard(on_start=self._open_wizard))
        self._show_page("session")
        GLib.idle_add(self._initial_check)

    # ── pages / shell ─────────────────────────────────────────────
    def _build_sidebar(self) -> Adw.NavigationPage:
        toolbar = Adw.ToolbarView()
        header = Adw.HeaderBar()
        header.set_title_widget(Adw.WindowTitle(title="Athena", subtitle="Mission console"))
        brand = Gtk.Label(label="◈  ATHENA", xalign=0)
        brand.add_css_class("kv-key")
        brand.add_css_class("nav-brand")
        header.pack_start(brand)
        toolbar.add_top_bar(header)

        listbox = Gtk.ListBox()
        listbox.add_css_class("nav-list")
        listbox.set_selection_mode(Gtk.SelectionMode.SINGLE)
        listbox.connect("row-activated", self._on_nav_activated)

        def add_row(key: str, title: str, icon: str,
                    badge: Optional[Gtk.Label] = None) -> None:
            row = Adw.ActionRow()
            row.set_use_markup(False)
            row.set_title(title)
            row.set_activatable(True)
            row.set_use_markup(False)
            ic = Gtk.Image.new_from_icon_name(icon)
            row.add_prefix(ic)
            if badge is not None:
                row.add_suffix(badge)
            row._page_key = key
            self._nav_rows[key] = row
            listbox.append(row)

        add_row("session", "Session", "utilities-terminal-symbolic")
        add_row("overview", "Overview", "dashboard-symbolic")
        add_row("findings", "Findings", "edit-find-symbolic",
                self._findings_page._count_label)
        add_row("engines", "Engines", "applications-engineering-symbolic")
        add_row("models", "Models", "emblem-system-symbolic")
        add_row("settings", "Settings", "emblem-shared-symbolic")
        add_row("logs", "Logs", "document-open-recent-symbolic")

        sw = Gtk.ScrolledWindow()
        sw.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        sw.set_child(listbox)
        toolbar.set_content(sw)

        page = Adw.NavigationPage()
        page.set_title("Athena")
        page.set_child(toolbar)
        self._nav_list = listbox
        return page

    # Each page is an (Adw.ToolbarView, Gtk.Widget) pair: the toolbar view has
    # the page's own HeaderBar on top and the content below it.  The content
    # page (`_content_page`) always holds the toolbar view of the page that is
    # showing; on a collapsed (narrow) split view, NavigationSplitView puts a
    # back button in that header, which returns to the sidebar.

    def _page_pair(self, key: str, title: str, content: Gtk.Widget) -> Tuple[Adw.ToolbarView, Gtk.Widget]:
        hb = Adw.HeaderBar()
        hb.set_title_widget(Adw.WindowTitle(title=title))
        if key == "settings":
            sb = Gtk.Button(label="Save")
            sb.add_css_class("suggested-action")
            sb.set_tooltip_text("Write ~/.athena/settings.json and export keys")
            sb.connect("clicked", lambda _b: self._save_settings())
            hb.pack_end(sb)
        tb = Adw.ToolbarView()
        tb.add_top_bar(hb)
        tb.set_content(content)
        return tb, content

    def _build_content(self) -> Adw.NavigationPage:
        # ── Session page ──────────────────────────────────────────
        header = Adw.HeaderBar()

        title_box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=1)
        title_box.set_valign(Gtk.Align.CENTER)
        row = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        row.set_halign(Gtk.Align.CENTER)
        self._activity_dot = Gtk.Box()
        self._activity_dot.add_css_class("status-dot")
        self._activity_dot.add_css_class("st-idle")
        self._activity_dot.set_valign(Gtk.Align.CENTER)
        row.append(self._activity_dot)
        t1 = Gtk.Label(label="ATHENA")
        t1.add_css_class("app-title")
        row.append(t1)
        ver = Gtk.Label(label="v" + VERSION)
        ver.add_css_class("version-pill")
        ver.set_valign(Gtk.Align.CENTER)
        row.append(ver)
        title_box.append(row)
        subtitle = Gtk.Label(label=self._page_subtitle)
        subtitle.add_css_class("headerbar-agent")
        subtitle.set_ellipsize(Pango.EllipsizeMode.END)
        title_box.append(subtitle)
        self._page_subtitle_label = subtitle
        header.set_title_widget(title_box)

        new_btn = Gtk.Button.new_from_icon_name("document-new-symbolic")
        new_btn.set_tooltip_text("New engagement")
        new_btn.set_action_name("win.new-engagement")
        header.pack_end(new_btn)

        more = Gtk.MenuButton()
        more.set_icon_name("open-menu-symbolic")
        menu = Gio.Menu.new()
        menu.append("New engagement", "win.new-engagement")
        menu.append("Restart session", "win.restart")
        menu.append("Settings…", "win.settings")
        menu.append("API key…", "win.api-key")
        menu.append("Open logs folder", "win.open-logs")
        menu.append("About", "win.about")
        more.set_menu_model(menu)
        header.pack_end(more)

        quick = self._build_quick_menu()
        header.pack_end(quick)

        body = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=0)
        self._cmd_bar = self._build_command_bar()
        body.append(self._cmd_bar)
        body.append(self._conversation)
        sess_tb = Adw.ToolbarView()
        sess_tb.add_top_bar(header)
        sess_tb.set_content(body)
        sess_tb.add_bottom_bar(self._input)
        self._session_tb = sess_tb
        self._session_header = header

        # ── every page: (toolbar_view, content) ───────────────────
        self._page_pairs: Dict[str, Tuple[Adw.ToolbarView, Gtk.Widget]] = {
            "session":  (sess_tb, body),
            "overview": self._page_pair("overview", "Overview", self._overview.page),
            "findings": self._page_pair("findings", "Findings", self._findings_page.page),
            "engines":  self._page_pair("engines", "Engines", self._engines_page.page),
            "models":   self._page_pair("models", "Models", self._models_page.page),
            "settings": self._page_pair("settings", "Settings", self._settings_page.page),
            "logs":     self._page_pair("logs", "Logs", self._logs_page.page),
        }
        self._content_page = Adw.NavigationPage()
        self._content_page.set_title("Session")
        self._content_page.set_child(sess_tb)
        return self._content_page

    def _build_command_bar(self) -> Gtk.Box:
        bar = Gtk.Box(orientation=Gtk.Orientation.HORIZONTAL, spacing=8)
        for m in ("start", "end"):
            getattr(bar, f"set_margin_{m}")(10)
        bar.set_margin_top(8)
        self._cmd_entry = Gtk.SearchEntry()
        self._cmd_entry.add_css_class("search-entry")
        self._cmd_entry.set_placeholder_text("Type a command or a prompt (e.g. findings · report · scan the web app) …")
        self._cmd_entry.set_hexpand(True)
        self._cmd_entry.connect("activate", self._on_command_bar_activate)
        bar.append(self._cmd_entry)
        return bar

    def _on_command_bar_activate(self, entry: Gtk.SearchEntry) -> None:
        text = entry.get_text().strip()
        entry.set_text("")
        if not text:
            return
        self._show_page("session")
        self._on_send_text(text)

    def _build_quick_menu(self) -> Gtk.MenuButton:
        btn = Gtk.MenuButton()
        btn.set_icon_name("view-list-symbolic")
        btn.set_tooltip_text("Quick commands")
        pop = Gtk.Popover()
        scroll = Gtk.ScrolledWindow()
        scroll.set_policy(Gtk.PolicyType.NEVER, Gtk.PolicyType.AUTOMATIC)
        scroll.set_min_content_height(420)
        scroll.set_min_content_width(250)
        box = Gtk.Box(orientation=Gtk.Orientation.VERTICAL, spacing=2)
        for m in ("top", "bottom", "start", "end"):
            getattr(box, f"set_margin_{m}")(8)
        for header_text, items in QUICK_COMMANDS:
            h = Gtk.Label(label=header_text, xalign=0)
            h.add_css_class("field-label")
            box.append(h)
            for cmd, label in items:
                b = Gtk.Button(label=label)
                b.add_css_class("flat")
                b.set_halign(Gtk.Align.FILL)
                b.connect("clicked", lambda _b, c=cmd: self._send_command(c, close=True))
                box.append(b)
        scroll.set_child(box)
        pop.set_child(scroll)
        btn.set_popover(pop)          # set_popover() parents the popover to the button
        self._quick_popover = pop
        return btn

    def _send_command(self, cmd: str, close: bool = False) -> None:
        if self._process is not None:
            self._process.writeln(cmd)
        if close:
            try:
                self._quick_popover.popdown()
            except Exception:
                pass

    def _show_page(self, key: str, *, from_user: bool = True) -> None:
        if key not in self._page_pairs:
            return
        # Pages that read files or live settings rebuild their content first.
        if key == "findings":
            self._findings_page._refresh()
        elif key == "logs":
            self._logs_page.refresh()
        elif key == "settings":
            self._settings_page.reload()
        elif key == "overview":
            self._overview._refresh()
        elif key in ("models", "engines"):
            page_obj = self._models_page if key == "models" else self._engines_page
            content = page_obj._build()
            page_obj.page = content
            tb, _old = self._page_pairs[key]
            tb.set_content(content)
            self._page_pairs[key] = (tb, content)

        self._current_page = key
        tb, _content = self._page_pairs[key]
        self._content_page.set_child(tb)
        # Collapsed (narrow) split view: picking a row must surface the page.
        # The page's own HeaderBar gets the automatic back button.
        if hasattr(self.split, "set_show_content"):
            try:
                if self.split.get_collapsed():
                    self.split.set_show_content(True)
            except Exception:
                pass
        for k, row in self._nav_rows.items():
            try:
                row.set_activated(k == key)
            except Exception:
                pass

    def _on_nav_activated(self, _listbox, row) -> None:
        key = getattr(row, "_page_key", "")
        if key:
            self._show_page(key)

    # ── findings / entities ───────────────────────────────────────
    def _open_entity(self, finding: Dict[str, Any], widget: Gtk.Widget) -> None:
        pop = EntityPopover(finding, on_ask=self._ask_about)
        pop.set_parent(widget)
        pop.popup()

    def _ask_about(self, value: str) -> None:
        """Ask Athena about one finding value (goes through `memory <value>`)."""
        if self._process is not None and value:
            self._process.writeln(f"memory {value}")
            self._show_page("session")

    def _on_findings(self, findings: List[Dict[str, Any]]) -> None:
        self._findings_page.add(findings)
        self._overview.note_findings(len(findings))

    # ── lifecycle ─────────────────────────────────────────────────
    def _initial_check(self) -> bool:
        if not os.environ.get("GROQ_API_KEY"):
            self._show_api_key_dialog(then_open_wizard=True)
            return False
        self._open_wizard()
        return False

    def _open_wizard(self) -> None:
        if self._wizard_open:
            return
        self._wizard_open = True
        wiz = EngagementWizard(
            parent=self,
            on_done=self._on_wizard_done,
            on_cancel=self._on_wizard_cancel,
        )
        self._wizard_dlg = wiz._dlg
        # closing the dialog with Escape / the window button must clear the
        # "wizard open" latch too, or later calls would silently do nothing
        if self._wizard_dlg is not None:
            self._wizard_dlg.connect("closed", lambda _d: setattr(self, "_wizard_open", False))

    def _on_wizard_done(self, values: Dict[str, str]) -> None:
        self._wizard_open = False
        # athena.py asks for: IP, Domain, Notes (set_target), then the
        # priest prompt accepts free text.  Queue all four in order.
        self._pending_inputs = [
            values.get("ip", ""),
            values.get("domain", ""),
            values.get("notes", ""),
            values.get("goal", ""),
        ]
        self._conversation.clear()
        self._findings_page = FindingsPage(on_ask=self._ask_about)
        self._overview = OverviewPage()
        tag = values.get("ip") or values.get("domain") or "?"
        self._conversation.append(PlainCard(f"── New Engagement ──  target: {tag}"))
        self._overview._kv["target"].set_label(tag)
        self._show_page("session")
        self._start_athena()

    def _on_wizard_cancel(self) -> None:
        self._wizard_open = False

    def _start_athena(self) -> bool:
        if self._process is not None:
            return False
        script = find_athena_script()
        if not script:
            self._conversation.append(ErrorCard(
                "athena.py not found",
                "Reinstall via install.sh or set ATHENA_SCRIPT.\n\nSearched:\n"
                + "\n".join(f"  · {c}" for c in SCRIPT_CANDIDATES if c)))
            return False

        self._process = AthenaProcess(script)
        self._process.connect("event", self._on_process_event)
        self._process.connect("exited", self._on_process_exited)
        if not self._process.start():
            self._conversation.append(ErrorCard(
                "Failed to spawn",
                "Could not start athena.py. Check ~/.athena/logs."))
            return False
        return True

    def _restart_athena(self) -> None:
        if self._process:
            self._process.stop()
            self._process = None
        self._conversation.clear()
        self._pending_inputs = []
        self._conversation.append(WelcomeCard(on_start=self._open_wizard))
        GLib.idle_add(self._open_wizard)

    def _on_process_event(self, _proc, ev: dict) -> None:
        t = ev.get("type")
        if t == "status":
            self._update_status_pills(ev["text"])
            return

        # Auto-feed startup prompts from the wizard
        if t == "prompt_text" and self._pending_inputs:
            text = self._pending_inputs.pop(0)
            self._process.writeln(text)
            self._input.set_mode("text")
            return

        # Status-dot activity + overview
        if t == "panel":
            kind = classify_panel_title(ev.get("title", ""))
            if kind == "thought":
                self._set_activity("thinking")
            elif kind in ("executing", "dispatch"):
                self._set_activity("executing")
            elif kind in ("command", "verify"):
                self._set_activity("await")
            elif kind == "error":
                self._set_activity("idle")
            elif kind == "turn":
                self._overview.note_turn()
        elif t == "prompt_ynq":
            self._set_activity("await")
        elif t in ("prompt_text", "prompt_password"):
            self._set_activity("idle")
        elif t == "fatal":
            self._set_activity("idle")

        mode = self._conversation.handle_event(ev)
        if mode is not None:
            self._input.set_mode(mode)

    def _on_process_exited(self, _proc) -> None:
        self._set_activity("idle")
        self._conversation.append(PlainCard("── session ended — tap ↻ to start again ──"))

    def _update_status_pills(self, text: str) -> None:
        st = parse_status(text)
        self._status = st
        parts = [p for p in (st.get("target"), st.get("agent"), st.get("model")) if p]
        self._page_subtitle = "  ·  ".join(parts) if parts else "no target · idle"
        if hasattr(self, "_page_subtitle_label"):
            self._page_subtitle_label.set_label(self._page_subtitle)
        self._overview.update_status(st)

    def toast(self, message: str) -> None:
        """Transient feedback in the corner — never blocks the feed."""
        try:
            self.toast_overlay.add_toast(Adw.Toast.new(message))
        except Exception:
            pass

    def toast_action(self, message: str, button: str, cb: Callable[[], None]) -> None:
        toast = Adw.Toast.new(message)
        toast.set_button_label(button)
        toast.set_timeout(8)
        toast.connect("button-clicked", lambda *_a: cb())
        try:
            self.toast_overlay.add_toast(toast)
        except Exception:
            pass

    def _set_activity(self, state: str) -> None:
        """Drive the header status dot: idle · thinking · executing · await."""
        self._activity_state = state
        if self._activity_dot is None:
            return
        for c in ("st-idle", "st-thinking", "st-executing", "st-await", "st-done"):
            self._activity_dot.remove_css_class(c)
        self._activity_dot.add_css_class("st-" + state)
        base = "  ·  ".join(p for p in (self._status.get("target"), self._status.get("agent")) if p)
        self._page_subtitle = f"{base}  ·  {state}" if base else state
        if hasattr(self, "_page_subtitle_label"):
            self._page_subtitle_label.set_label(self._page_subtitle)

    def _on_send_text(self, text: str) -> None:
        if self._process is None:
            self._pending_inputs.append(text)
            self._start_athena()
            return
        self._set_activity("thinking")
        self._process.writeln(text)

    def _on_decision(self, value: str) -> None:
        if self._process is None:
            return
        if value == "y":
            self._set_activity("executing")
        elif value == "n":
            self._set_activity("thinking")
        else:
            self._set_activity("idle")
        self._process.writeln(value)

    def _on_rescue(self) -> None:
        """Stuck button: just tell Athena. Her mentor persona handles it
        by emitting a [MANUAL] block instead of a [CMD]."""
        if self._process is None:
            return
        self._process.writeln(
            "stuck — give me manual next steps i should try by hand"
        )

    # ── window actions ─────────────────────────────────────────
    def _install_actions(self) -> None:
        for name, fn in [
            ("restart",        self._action_restart),
            ("new-engagement", self._action_new_engagement),
            ("open-logs",      self._action_open_logs),
            ("api-key",        self._action_api_key),
            ("settings",       self._action_settings),
            ("about",          self._action_about),
        ]:
            act = Gio.SimpleAction.new(name, None)
            act.connect("activate", fn)
            self.add_action(act)

    def _action_restart(self, *_):
        self._restart_athena()

    def _action_new_engagement(self, *_):
        if self._process:
            self._process.stop()
            self._process = None
        self._conversation.clear()
        self._show_page("session")
        self._open_wizard()

    def _action_open_logs(self, *_):
        os.makedirs(LOG_DIR, exist_ok=True)
        try:
            launcher = Gtk.UriLauncher.new(GLib.filename_to_uri(LOG_DIR))
            launcher.launch(self, None, None)
        except Exception:
            subprocess.Popen(["xdg-open", LOG_DIR],
                             stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)

    def _action_api_key(self, *_):
        self._show_api_key_dialog(then_open_wizard=False)

    def _action_settings(self, *_):
        self._show_page("settings")

    def _save_settings(self) -> bool:
        ok = self._settings_page.save()
        if ok:
            self.toast_action("Settings saved — restart to apply to the running agent.",
                              "Restart", self._restart_athena)
        else:
            self.toast("Could not write ~/.athena/settings.json")
        return ok

    def _on_settings_saved(self) -> None:
        self._save_settings()

    def _action_about(self, *_):
        if hasattr(Adw, "AboutDialog"):
            a = Adw.AboutDialog()
            a.set_application_name("Athena")
            a.set_application_icon(APP_ID)
            a.set_developer_name("The Priest")
            a.set_version(VERSION)
            a.set_comments("AI-driven offensive security agent.\n"
                           "Native GTK4 pentest assistant.")
            a.set_website("https://github.com/the-priest/athena5")
            a.set_license_type(Gtk.License.MIT_X11)
            a.present(self)
        else:
            a = Adw.AboutWindow(
                transient_for=self,
                application_name="Athena",
                application_icon=APP_ID,
                developer_name="The Priest",
                version=VERSION,
                comments="AI-driven offensive security agent.\n"
                         "Native GTK4 pentest assistant.",
                website="https://github.com/the-priest/athena5",
                license_type=Gtk.License.MIT_X11,
            )
            a.present()

    # ── API key dialog ─────────────────────────────────────────

    def _show_api_key_dialog(self, then_open_wizard: bool):
        entry = Gtk.PasswordEntry()
        entry.set_show_peek_icon(True)
        entry.add_css_class("wizard-entry")
        entry.set_hexpand(True)
        entry.set_size_request(340, -1)
        entry.set_text(os.environ.get("GROQ_API_KEY", "") or
                       Config.get("groq_api_key") or "")

        def on_resp(_d, r):
            if r == "save":
                k = entry.get_text().strip()
                if k:
                    os.environ["GROQ_API_KEY"] = k
                    Config.set("groq_api_key", k)
                    s = load_settings()
                    s.setdefault("provider_keys", {})["groq"] = k
                    s.setdefault("provider_enabled", {})["groq"] = True
                    save_settings(s)
                    self._settings_page.reload()
                    persist_shell_rc_line("GROQ_API_KEY", k)
                    if self._process is not None:
                        self.toast_action("Key saved — restart to apply.",
                                          "Restart", self._restart_athena)
            if then_open_wizard and (r == "save" or os.environ.get("GROQ_API_KEY")):
                GLib.idle_add(self._open_wizard)

        heading = "Groq API key"
        body_text = ("Get a free key at console.groq.com.  Saved to "
                     "~/.athena/settings.json (chmod 600) and exported to Athena.")
        if hasattr(Adw, "AlertDialog"):
            dlg = Adw.AlertDialog.new(heading, body_text)
            dlg.set_extra_child(entry)
        else:
            dlg = Adw.MessageDialog.new(self, heading, body_text)
            dlg.set_extra_child(entry)
        dlg.add_response("cancel", "Cancel")
        dlg.add_response("save", "Save")
        dlg.set_response_appearance("save", Adw.ResponseAppearance.SUGGESTED)
        dlg.set_default_response("save")
        dlg.connect("response", on_resp)
        if hasattr(Adw, "AlertDialog"):
            dlg.present(self)
        else:
            dlg.present()

    def _persist_to_shell_rcs(self, key: str) -> None:
        persist_shell_rc_line("GROQ_API_KEY", key)

    def do_close_request(self):
        if self._process:
            self._process.stop()
        return False


# ═════════════════════════════════════════════════════════════════════
# APP
# ═════════════════════════════════════════════════════════════════════

class AthenaApp(Adw.Application):
    def __init__(self):
        super().__init__(application_id=APP_ID,
                         flags=Gio.ApplicationFlags.DEFAULT_FLAGS)
        Adw.StyleManager.get_default().set_color_scheme(Adw.ColorScheme.FORCE_DARK)

    def do_activate(self):
        load_css()
        win = self.props.active_window
        if not win:
            win = AthenaWindow(application=self)
        win.present()


def main() -> int:
    return AthenaApp().run(sys.argv)


if __name__ == "__main__":
    sys.exit(main())
