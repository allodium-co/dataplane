#!/usr/bin/env python3
"""Write allodium.css, the marimo theme, from the workspace's design tokens.

The workspace's palette and fonts live in controlplane, in
internal/design/tokens.css (values, light and dark) and
internal/design/tokens.js (names, fonts). This reads both from a controlplane
checkout at one commit and maps them onto the CSS variables marimo themes
itself with, so the editor wears the workspace's look. The result is
committed: the image never fetches anything, and the tool pod's egress is
locked down anyway.

    python3 images/marimo/theme/regenerate.py            # rewrite allodium.css
    python3 images/marimo/theme/regenerate.py --check    # exit 1 if it is stale

Reads the sibling controlplane checkout at origin/main by default and never
fetches: run `git -C <controlplane> fetch origin` first for the latest tokens.
Standard library only, so it runs with any Python 3.12.
"""

from __future__ import annotations

import argparse
import re
import subprocess
import sys
from pathlib import Path

TOKENS_CSS = "internal/design/tokens.css"
TOKENS_JS = "internal/design/tokens.js"
OUTPUT = Path(__file__).resolve().parent / "allodium.css"

# marimo's colour variable <- the workspace token it takes. marimo declares
# these on `.marimo, :root` as light-dark() pairs and flips them by setting
# color-scheme, so each is written the same way here.
COLOURS: tuple[tuple[str, str], ...] = (
    ("background", "surface"),
    ("foreground", "ink"),
    ("muted", "surface-soft"),
    ("muted-foreground", "ink-muted"),
    ("popover", "surface-panel"),
    ("popover-foreground", "ink"),
    ("card", "surface-panel"),
    ("card-foreground", "ink"),
    ("border", "line"),
    ("input", "line-field"),
    ("primary", "accent"),
    ("primary-foreground", "accent-ink"),
    ("secondary", "surface-raised"),
    ("secondary-foreground", "ink"),
    ("accent", "accent-soft"),
    ("accent-foreground", "accent"),
    ("ring", "accent"),
    ("link", "secondary"),
    ("link-visited", "secondary-hover"),
)

# tokens.js does not override Tailwind's font-mono, so the workspace's code
# renders in Tailwind's default monospace stack. This is that stack.
MONOSPACE_FONT = 'ui-monospace, SFMono-Regular, Menlo, Monaco, Consolas, "Liberation Mono", "Courier New", monospace'

# The product puts buttons and inputs in its compact apps at 8px (rounded-lg).
# tokens.js's 12-16px radii are for marketing controls and cards, which the
# editor has none of.
RADIUS = "8px"

_COMMENT = re.compile(r"/\*.*?\*/", re.DOTALL)
_BLOCK = re.compile(r"(?<![\w.-])(:root|\.dark)\s*\{([^{}]*)\}")
_DECLARATION = re.compile(r"--([\w-]+)\s*:\s*([^;]+);")
_TRIPLET = re.compile(r"\d{1,3}\s+\d{1,3}\s+\d{1,3}")
_FINISHED = re.compile(r"(?:rgba?|hsla?|oklch|oklab|lab|lch|color)\(.*\)|#[0-9a-fA-F]{3,8}")
_SANS = re.compile(r"\bfontFamily\s*=\s*\{[^}]*?\bsans\s*:\s*\[([^\]]*)\]", re.DOTALL)
_JS_STRING = re.compile(r"'((?:[^'\\]|\\.)*)'|\"((?:[^\"\\]|\\.)*)\"")


class RegenerateError(Exception):
    """A problem the person running the script has to fix; main prints it as
    one line."""


class TokenError(RegenerateError, ValueError):
    """The tokens do not hold what the mapping needs."""


def palettes(tokens_css: str) -> dict[str, dict[str, str]]:
    """The tokens set in tokens.css, by theme: every `:root` block is light,
    every `.dark` block is dark, a later declaration wins as in CSS."""
    themes: dict[str, dict[str, str]] = {":root": {}, ".dark": {}}
    for selector, body in _BLOCK.findall(_COMMENT.sub("", tokens_css)):
        for name, value in _DECLARATION.findall(body):
            themes[selector][name] = " ".join(value.split())
    return {"light": themes[":root"], "dark": themes[".dark"]}


def colour(token: str, theme: str, value: str) -> str:
    """A token's value as a CSS colour: a channel triplet wrapped in rgb(), a
    finished colour as it is."""
    if _TRIPLET.fullmatch(value):
        return f"rgb({value})"
    if _FINISHED.fullmatch(value):
        return value
    raise TokenError(f"--{token} in {theme} is {value!r}, neither a channel triplet nor a colour")


def sans_font(tokens_js: str) -> str:
    """tokens.js's fontFamily.sans as a CSS font-family list."""
    match = _SANS.search(_COMMENT.sub("", tokens_js))
    if not match:
        raise TokenError(f"no fontFamily.sans list in {TOKENS_JS}")
    fonts = [single or double for single, double in _JS_STRING.findall(match[1])]
    if not fonts:
        raise TokenError(f"fontFamily.sans in {TOKENS_JS} is empty")
    return ", ".join(fonts)


def render(tokens_css: str, tokens_js: str, commit: str) -> str:
    """allodium.css for these tokens, recording the controlplane commit they
    came from."""
    themes = palettes(tokens_css)
    lines = []
    for variable, token in COLOURS:
        pair = []
        for theme in ("light", "dark"):
            if token not in themes[theme]:
                raise TokenError(f"--{token} (for marimo's --{variable}) is not set in the {theme} theme of {TOKENS_CSS}")
            pair.append(colour(token, theme, themes[theme][token]))
        lines.append(f"    --{variable}: light-dark({pair[0]}, {pair[1]}); /* {token} */")
    sans = sans_font(tokens_js)
    lines += [
        f"    --marimo-text-font: {sans}; /* fontFamily.sans */",
        f"    --marimo-heading-font: {sans}; /* fontFamily.sans */",
        f"    --marimo-monospace-font: {MONOSPACE_FONT}; /* Tailwind font-mono */",
        f"    --radius: {RADIUS}; /* rounded-lg */",
    ]
    return "\n".join(
        [
            "/* Generated by images/marimo/theme/regenerate.py from",
            f" * {TOKENS_CSS} and {TOKENS_JS}",
            f" * at controlplane commit {commit}.",
            " * Do not edit; rerun the script.",
            " *",
            " * The workspace's palette and fonts on the variables marimo themes itself",
            " * with. Each colour is a light-dark() pair that marimo's own color-scheme",
            " * switch resolves. Inside @supports, so a browser without light-dark()",
            " * keeps marimo's stock colours instead of losing them.",
            " */",
            "@supports (color: light-dark(red, red)) {",
            "  :root,",
            "  .marimo {",
            *lines,
            "  }",
            "}",
            "",
        ]
    )


def git(checkout: Path, *args: str) -> str | None:
    """stdout of a git command in checkout, or None if it failed."""
    result = subprocess.run(["git", "-C", str(checkout), *args], capture_output=True, text=True)
    return result.stdout if result.returncode == 0 else None


def default_controlplane() -> Path:
    """The controlplane checkout beside this repo's main checkout, found the
    same way from a worktree as from the main checkout."""
    common = git(Path(__file__).resolve().parent, "rev-parse", "--path-format=absolute", "--git-common-dir")
    if common is None:
        raise RegenerateError(f"cannot find the dataplane checkout around {OUTPUT.parent}; pass --controlplane PATH")
    return Path(common.strip()).parent.parent / "controlplane"


def read_tokens(controlplane: Path, rev: str) -> tuple[str, str, str]:
    """(tokens.css, tokens.js, commit) at rev in the controlplane checkout.
    The commit is the last one at rev that changed either file, so a newer
    controlplane commit that leaves the tokens alone does not make the
    committed CSS stale."""
    if not controlplane.is_dir():
        raise RegenerateError(f"no controlplane checkout at {controlplane}; clone it there or pass --controlplane PATH")
    if git(controlplane, "rev-parse", "--git-dir") is None:
        raise RegenerateError(f"{controlplane} is not a git checkout; pass --controlplane PATH to a controlplane clone")
    if git(controlplane, "rev-parse", "--verify", "--quiet", f"{rev}^{{commit}}") is None:
        raise RegenerateError(f"no commit {rev} in {controlplane}; run `git -C {controlplane} fetch origin` or pass --rev")
    texts = []
    for path in (TOKENS_CSS, TOKENS_JS):
        text = git(controlplane, "show", f"{rev}:{path}")
        if text is None:
            raise RegenerateError(f"{path} does not exist at {rev} in {controlplane}; pass --rev a commit that has it")
        texts.append(text)
    commit = (git(controlplane, "log", "-1", "--format=%H", rev, "--", TOKENS_CSS, TOKENS_JS) or "").strip()
    if not commit:
        raise RegenerateError(f"cannot find the commit that last changed the tokens at {rev} in {controlplane}")
    return texts[0], texts[1], commit


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--controlplane", type=Path, help="controlplane checkout (default: the sibling checkout)")
    parser.add_argument("--rev", default="origin/main", help="controlplane revision to read (default: origin/main)")
    parser.add_argument("--check", action="store_true", help="exit 1 if allodium.css differs instead of writing it")
    args = parser.parse_args(argv)
    try:
        controlplane = args.controlplane or default_controlplane()
        css = render(*read_tokens(controlplane, args.rev))
    except RegenerateError as error:
        print(f"regenerate.py: {error}", file=sys.stderr)
        return 1
    if args.check:
        current = OUTPUT.read_text(encoding="utf-8") if OUTPUT.is_file() else None
        if current != css:
            print(f"regenerate.py: {OUTPUT} is stale against {controlplane} {args.rev}; rerun without --check", file=sys.stderr)
            return 1
        return 0
    OUTPUT.write_text(css, encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
