# check that the CSS file is valid and all template classes have matching styles
# a missing closing brace can cause the browser to ignore later CSS rules
# these tests help catch styling problems that other tests may miss

import re
from pathlib import Path

APP = Path(__file__).resolve().parent.parent.parent / "app"
CSS = (APP / "static" / "css" / "app.css").read_text(encoding="utf-8")
CSS_NO_COMMENTS = re.sub(r"/\*.*?\*/", "", CSS, flags=re.S)

# class names used only by scripts or created dynamically from a template prefix
NOT_STYLED_ON_PURPOSE = {"badge-", "badge-role-", "cat-", "flash-"}


def test_braces_are_balanced():
    depth = 0
    for char in CSS_NO_COMMENTS:
        depth += (char == "{") - (char == "}")
        assert depth >= 0, "a closing brace has no opening brace"
    assert depth == 0, "a rule or @media block is never closed"


def test_the_important_parts_are_styled():
    for selector in (".hero-panel", ".hero-card", ".stepper", ".three", ".auth-card", ".cat-choices",
                     ".split", ".chips", ".tabs", ".badge", ".btn", ".menu-panel", "dialog",
                     ".back-link", ".stat-big", ".bar-row", "progress", ".cat-academic"):
        assert selector in CSS_NO_COMMENTS, f"{selector} has no style rule"


def test_every_class_used_in_a_template_has_a_rule():
    defined = set(re.findall(r"\.([A-Za-z_][\w-]*)", CSS_NO_COMMENTS))
    used = set()
    for page in (APP / "templates").rglob("*.html"):
        for match in re.finditer(r'class="([^"]*)"', page.read_text(encoding="utf-8")):
            text = re.sub(r"\{\{.*?\}\}|\{%.*?%\}", " ", match.group(1))
            used.update(name for name in text.split() if re.fullmatch(r"[A-Za-z][\w-]*", name))
    missing = sorted(used - defined - NOT_STYLED_ON_PURPOSE)
    assert not missing, f"classes used in templates but never styled: {missing}"
