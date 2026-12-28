"""v8.1 stylesheet contract — tokens, no gradients, contrast, classes in use.

Run:  python3 -m unittest tests.test_gui_css -q
"""

import os
import re
import sys
import unittest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
if ROOT not in sys.path:
    sys.path.insert(0, ROOT)

import athena_gui as G

SRC_PATH = os.path.join(ROOT, "athena_gui.py")


def read_src() -> str:
    with open(SRC_PATH, encoding="utf-8") as fh:
        return fh.read()


def _lin(c: float) -> float:
    c = c / 255.0
    return c / 12.92 if c <= 0.04045 else ((c + 0.055) / 1.055) ** 2.4


def luminance(hex_color: str) -> float:
    h = hex_color.lstrip("#")
    r, g, b = (int(h[i:i + 2], 16) for i in (0, 2, 4))
    return 0.2126 * _lin(r) + 0.7152 * _lin(g) + 0.0722 * _lin(b)


def contrast(a: str, b: str) -> float:
    la, lb = luminance(a), luminance(b)
    hi, lo = max(la, lb), min(la, lb)
    return (hi + 0.05) / (lo + 0.05)


def token(name: str) -> str:
    m = re.search(rf"@define-color\s+athena_{name}\s+(#[0-9a-fA-F]{{6}});", G.CSS)
    assert m, f"token athena_{name} missing"
    return m.group(1)


class TestTokenBlock(unittest.TestCase):
    def test_tokens_are_defined(self):
        for name in ("bg", "surface", "card", "raised", "input", "line",
                     "line_hi", "text", "text2", "text3", "violet",
                     "violet_hi", "magenta", "cyan", "emerald", "amber",
                     "rose", "slate", "ink"):
            token(name)

    def test_libadwaita_names_point_at_the_tokens(self):
        for name in ("window_bg_color", "view_bg_color", "headerbar_bg_color",
                     "sidebar_bg_color", "card_bg_color", "popover_bg_color",
                     "dialog_bg_color", "accent_color", "accent_bg_color",
                     "accent_fg_color", "window_fg_color", "card_fg_color"):
            self.assertRegex(G.CSS, rf"@define-color\s+{name}\s+@athena_")


class TestNoGradients(unittest.TestCase):
    def test_no_gradient_functions_in_css(self):
        # the old theme leaned on linear/radial gradients on the window and
        # per card type; they fought libadwaita's own backdrop and are gone.
        self.assertNotIn("linear-gradient", G.CSS)
        self.assertNotIn("radial-gradient", G.CSS)

    def test_no_stock_cyan_leftovers(self):
        # God's Eye View's cyan (#39d0ff) belongs to another app
        self.assertNotIn("#39d0ff", G.CSS.lower())
        self.assertNotIn("#39d0ff", read_src().lower())


class TestContrast(unittest.TestCase):
    """Every text colour on every surface it is used on is >= 4.5:1."""

    SURFACES = ("bg", "surface", "card", "raised", "input")

    def test_body_text_pairs(self):
        for fg in ("text", "text2", "text3"):
            for bg in self.SURFACES:
                ratio = contrast(token(fg), token(bg))
                self.assertGreaterEqual(ratio, 4.5, f"{fg} on {bg}: {ratio:.2f}")

    def test_accent_text_on_surfaces(self):
        for fg in ("violet", "violet_hi", "cyan", "emerald", "amber",
                   "rose", "slate", "magenta"):
            ratio = contrast(token(fg), token("card"))
            self.assertGreaterEqual(ratio, 4.5, f"{fg} on card: {ratio:.2f}")

    def test_ink_on_filled_accents(self):
        for bg in ("violet", "emerald", "amber", "rose", "cyan"):
            ratio = contrast(token("ink"), token(bg))
            self.assertGreaterEqual(ratio, 4.5, f"ink on {bg}: {ratio:.2f}")

    def test_pill_pairs(self):
        pairs = (("ok_fg", "ok_bg"), ("warn_fg", "warn_bg"),
                 ("err_fg", "err_bg"), ("free_fg", "free_bg"),
                 ("key_fg", "key_bg"), ("chip_fg", "chip_bg"))
        for fg, bg in pairs:
            self.assertGreaterEqual(contrast(token(fg), token(bg)), 4.5,
                                    f"{fg} on {bg}")

    def test_white_is_not_used_on_light_accents(self):
        # old theme: #ffffff on #fb7185 = 2.69:1.  White is only allowed on
        # the dark surfaces where it stays readable.
        for m in re.finditer(r"color:\s*#ffffff", G.CSS):
            ctx = G.CSS[max(0, m.start() - 200):m.start()]
            rule = re.findall(r"([.\w:-]+)\s*\{[^{}]*$", ctx)
            sel = rule[-1] if rule else "?"
            self.assertNotIn("conf-red", sel)
            self.assertNotIn("btn-quit", sel)


class TestClassesInUse(unittest.TestCase):
    """Every css class the Python code adds has a rule in CSS."""

    def test_added_classes_are_defined(self):
        src = read_src()
        used = set(re.findall(r'add_css_class\("([a-z0-9-]+)"\)', src))
        # classes libadwaita/GTK define themselves or that are state-only
        external = {
            "flat", "suggested-action", "destructive-action", "dim-label",
            "title", "subtitle", "heading", "body", "caption", "numeric",
            "linked", "pill", "circular", "error", "warning", "success",
            "card", "activatable", "navigation-sidebar", "osd", "monospace",
            "p-4", "m-4",
        }
        missing = sorted(c for c in used
                         if not re.search(r"\." + re.escape(c) + r"(?![\w-])", G.CSS)
                         and c not in external)
        self.assertEqual(missing, [], f"classes with no CSS rule: {missing}")

    def test_dynamic_class_families_are_defined(self):
        # classes built with f-strings in the code
        for cls in ("conf-green", "conf-yellow", "conf-red", "st-idle",
                    "st-thinking", "st-executing", "st-await", "st-done"):
            self.assertRegex(G.CSS, r"\." + re.escape(cls) + r"\b")

    def test_wizard_provider_toggle_classes_still_defined(self):
        # tests/test_release.py asserts these; keep them here too
        for cls in ("wizard-entry", "wizard-label", "wizard-sub",
                    "provider-row", "provider-name", "toggle-row",
                    "toggle-title", "toggle-sub"):
            self.assertIn("." + cls, G.CSS, f"{cls} has no CSS rule")


if __name__ == "__main__":
    unittest.main()
