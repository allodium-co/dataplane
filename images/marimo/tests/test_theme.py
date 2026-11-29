"""The marimo theme: the user config start.sh seeds, the CSS it names, and the
generator that writes that CSS from the workspace's design tokens."""

from __future__ import annotations

import fnmatch
import os
import re
import shutil
import subprocess
import sys
from collections.abc import Iterator
from pathlib import Path

import pytest
from marimo._config.config_schema import MarimoConfig
from marimo._config.manager import get_default_config_manager
from marimo._config.utils import get_user_config_path, is_trusted_user_config_path
from marimo._templates import _inject_custom_css_for_config

IMAGE = Path(__file__).resolve().parent.parent
THEME = IMAGE / "theme"
CONFIG = THEME / "marimo.toml"
CSS = THEME / "allodium.css"
REGENERATE = THEME / "regenerate.py"

sys.path.insert(0, str(THEME))

import regenerate  # noqa: E402

IMAGE_CSS = "/opt/allodium/marimo/allodium.css"
HEADER_COMMIT = re.compile(r"at controlplane commit ([0-9a-f]{40})\.")


@pytest.fixture
def user_config_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Iterator[Path]:
    """A HOME and XDG_CONFIG_HOME of their own and a cwd outside both, so
    marimo finds no config but the one a test puts there. marimo caches the
    path it found, so the cache is cleared on both sides."""
    home = tmp_path / "home"
    cwd = tmp_path / "cwd"
    home.mkdir()
    cwd.mkdir()
    monkeypatch.setenv("HOME", str(home))
    monkeypatch.setenv("XDG_CONFIG_HOME", str(home / ".config"))
    monkeypatch.chdir(cwd)
    get_user_config_path.cache_clear()
    yield home
    get_user_config_path.cache_clear()


def test_image_config_is_a_valid_user_config_with_the_theme(user_config_home: Path) -> None:
    path = user_config_home / ".config" / "marimo" / "marimo.toml"
    path.parent.mkdir(parents=True)
    shutil.copyfile(CONFIG, path)

    assert get_user_config_path() == str(path)
    # Only marimo's own config paths count as the user's; a .marimo.toml found
    # in a project is stripped of what a user config may set.
    assert is_trusted_user_config_path(str(path))

    manager = get_default_config_manager(current_path=None)
    resolved = manager.get_config_with_sources(hide_secrets=False)
    # The validation marimo runs itself, raising instead of logging.
    MarimoConfig.from_dict(resolved.config)
    assert resolved.origins[("display", "theme")] == path
    assert resolved.origins[("display", "custom_css")] == path

    config = manager.get_config()
    assert config.display.theme == "system"
    assert config.display.custom_css == [IMAGE_CSS]


def test_image_installs_the_css_where_the_config_names_it() -> None:
    dockerfile = (IMAGE / "Dockerfile").read_text()
    copies = [line.split()[1:] for line in dockerfile.splitlines() if line.startswith("COPY ")]
    theme_copy = next(args for args in copies if "theme/allodium.css" in args)
    assert "theme/marimo.toml" in theme_copy
    assert theme_copy[-1].rstrip("/") == str(Path(IMAGE_CSS).parent)

    # start.sh's default source is the config that copy installs.
    start = (IMAGE / "start.sh").read_text()
    default = re.search(r"\$\{ALLODIUM_MARIMO_CONFIG:-([^}]+)\}", start)
    assert default and default[1] == str(Path(IMAGE_CSS).parent / "marimo.toml")

    ignored = [
        line.strip().rstrip("/")
        for line in (IMAGE / ".dockerignore").read_text().splitlines()
        if line.strip() and not line.startswith("#")
    ]
    for shipped in ("theme/allodium.css", "theme/marimo.toml"):
        assert (IMAGE / shipped).is_file()
        assert not any(fnmatch.fnmatch(shipped, pattern) for pattern in ignored), shipped


def test_marimo_inlines_the_css_into_its_page() -> None:
    html = "<html><head><title>t</title></head><body></body></html>"
    page = _inject_custom_css_for_config(html, {"display": {"custom_css": [str(CSS)]}})
    assert f"<style title='marimo-custom'>{CSS.read_text()}</style></head>" in page


def run_start(tmp_path: Path, **env: str) -> tuple[subprocess.CompletedProcess[str], Path]:
    """start.sh with a stand-in marimo that records its arguments and exits."""
    stub = tmp_path / "bin"
    stub.mkdir(exist_ok=True)
    args_file = tmp_path / "marimo-args"
    (stub / "marimo").write_text(f'#!/bin/sh\nprintf "%s\\n" "$@" >"{args_file}"\n')
    (stub / "marimo").chmod(0o755)
    home = tmp_path / "home"
    work = tmp_path / "work"
    home.mkdir(exist_ok=True)
    work.mkdir(exist_ok=True)
    base = {
        "PATH": f"{stub}{os.pathsep}{os.environ['PATH']}",
        "HOME": str(home),
        "WORK_DIR": str(work),
        "PYTHONPYCACHEPREFIX": str(tmp_path / "cache"),
        "ALLODIUM_MARIMO_CONFIG": str(CONFIG),
    }
    result = subprocess.run(
        ["sh", str(IMAGE / "start.sh")], env={**base, **env}, capture_output=True, text=True, timeout=30
    )
    return result, args_file


def test_start_seeds_the_user_config(tmp_path: Path) -> None:
    result, args_file = run_start(tmp_path)
    assert result.returncode == 0, result.stderr
    assert args_file.read_text().split("\n")[0] == "edit"
    seeded = tmp_path / "home" / ".config" / "marimo" / "marimo.toml"
    assert seeded.read_bytes() == CONFIG.read_bytes()


def test_start_seeds_under_xdg_config_home(tmp_path: Path) -> None:
    result, _ = run_start(tmp_path, XDG_CONFIG_HOME=str(tmp_path / "xdg"))
    assert result.returncode == 0, result.stderr
    assert (tmp_path / "xdg" / "marimo" / "marimo.toml").read_bytes() == CONFIG.read_bytes()
    assert not (tmp_path / "home" / ".config" / "marimo").exists()


def test_start_keeps_a_config_the_user_saved(tmp_path: Path) -> None:
    saved = tmp_path / "home" / ".config" / "marimo" / "marimo.toml"
    saved.parent.mkdir(parents=True)
    saved.write_text('[display]\ntheme = "dark"\n')

    result, _ = run_start(tmp_path)
    assert result.returncode == 0, result.stderr
    assert saved.read_text() == '[display]\ntheme = "dark"\n'


def test_committed_css_is_generated_and_sets_every_colour() -> None:
    css = CSS.read_text()
    assert css.startswith("/* Generated by images/marimo/theme/regenerate.py")
    assert "Do not edit; rerun the script." in css
    assert HEADER_COMMIT.search(css)
    for variable, token in regenerate.COLOURS:
        assert re.search(rf"^    --{variable}: light-dark\(.+, .+\); /\* {token} \*/$", css, re.M), variable
    for variable in ("marimo-text-font", "marimo-heading-font", "marimo-monospace-font", "radius"):
        assert re.search(rf"^    --{variable}: [^;]+;", css, re.M), variable


def sample_tokens_css(light: dict[str, str], dark: dict[str, str]) -> str:
    def block(selector: str, tokens: dict[str, str]) -> str:
        body = "\n".join(f"    --{name}: {value}; /* --{name}: 0 0 0; */" for name, value in tokens.items())
        return f"  {selector} {{\n{body}\n  }}\n"

    return (
        "/* :root { --surface: 9 9 9; } */\n@layer base {\n"
        + block(":root", light)
        + block(".dark", dark)
        + block(":root", {"surface-invert": "1 1 1"})
        + block(".dark", {"surface-invert": "2 2 2"})
        + "  :root { color-scheme: light; }\n  .dark .theme-toggle .ico-sun { display: block; }\n}\n"
    )


SAMPLE_JS = """
/* fontFamily = { sans: ['Commented'] } */
const fontFamily = {
  sans: ['Inter','"Segoe UI"', "sans-serif"],
};
"""


def sample_palettes() -> tuple[dict[str, str], dict[str, str]]:
    tokens = {token for _, token in regenerate.COLOURS}
    light = dict.fromkeys(tokens, "10  20 30")
    dark = dict.fromkeys(tokens, "40 50 60")
    light["accent-soft"] = "rgb(140 93 55 / .10)"
    dark["accent-soft"] = "rgb(210 149 96 / .14)"
    return light, dark


def test_render_maps_tokens_onto_marimo_variables() -> None:
    light, dark = sample_palettes()
    css = regenerate.render(sample_tokens_css(light, dark), SAMPLE_JS, "a" * 40)

    assert f"at controlplane commit {'a' * 40}." in css
    lines = css.splitlines()
    assert "    --background: light-dark(rgb(10 20 30), rgb(40 50 60)); /* surface */" in lines
    assert "    --accent: light-dark(rgb(140 93 55 / .10), rgb(210 149 96 / .14)); /* accent-soft */" in lines
    assert '    --marimo-text-font: Inter, "Segoe UI", sans-serif; /* fontFamily.sans */' in lines
    assert '    --marimo-heading-font: Inter, "Segoe UI", sans-serif; /* fontFamily.sans */' in lines
    assert f"    --marimo-monospace-font: {regenerate.MONOSPACE_FONT}; /* Tailwind font-mono */" in lines
    assert "    --radius: 8px; /* rounded-lg */" in lines


def test_render_names_a_missing_token() -> None:
    light, dark = sample_palettes()
    del dark["line-field"]
    with pytest.raises(regenerate.TokenError, match=r"--line-field \(for marimo's --input\) .* dark theme"):
        regenerate.render(sample_tokens_css(light, dark), SAMPLE_JS, "a" * 40)


def test_render_rejects_a_value_that_is_no_colour() -> None:
    light, dark = sample_palettes()
    light["ink"] = "var(--other)"
    with pytest.raises(regenerate.TokenError, match=r"--ink in light"):
        regenerate.render(sample_tokens_css(light, dark), SAMPLE_JS, "a" * 40)


def test_render_needs_the_sans_fonts() -> None:
    light, dark = sample_palettes()
    with pytest.raises(regenerate.TokenError, match="fontFamily.sans"):
        regenerate.render(sample_tokens_css(light, dark), "const fontFamily = {};", "a" * 40)


def git(cwd: Path, *args: str) -> None:
    subprocess.run(
        ["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *args], cwd=cwd, check=True, capture_output=True
    )


def run_regenerate(tmp_path: Path, *args: str) -> subprocess.CompletedProcess[str]:
    # The ceiling keeps git from finding a repository above tmp_path.
    env = {**os.environ, "GIT_CEILING_DIRECTORIES": str(tmp_path)}
    return subprocess.run(
        [sys.executable, str(REGENERATE), "--check", *args], env=env, capture_output=True, text=True, timeout=30
    )


def test_regenerate_fails_clearly_without_a_controlplane(tmp_path: Path) -> None:
    missing = tmp_path / "controlplane"
    result = run_regenerate(tmp_path, "--controlplane", str(missing))
    assert result.returncode == 1
    assert result.stderr.strip() == (
        f"regenerate.py: no controlplane checkout at {missing}; clone it there or pass --controlplane PATH"
    )


def test_regenerate_fails_clearly_on_a_directory_that_is_no_checkout(tmp_path: Path) -> None:
    plain = tmp_path / "plain"
    plain.mkdir()
    result = run_regenerate(tmp_path, "--controlplane", str(plain))
    assert result.returncode == 1
    assert f"{plain} is not a git checkout" in result.stderr


def test_regenerate_fails_clearly_on_a_missing_rev_or_file(tmp_path: Path) -> None:
    repo = tmp_path / "controlplane"
    repo.mkdir()
    git(repo, "init", "-q", "-b", "main")
    (repo / "README").write_text("x\n")
    git(repo, "add", "README")
    git(repo, "commit", "-q", "-m", "x")

    result = run_regenerate(tmp_path, "--controlplane", str(repo))
    assert result.returncode == 1
    assert f"no commit origin/main in {repo}; run `git -C {repo} fetch origin`" in result.stderr

    result = run_regenerate(tmp_path, "--controlplane", str(repo), "--rev", "main")
    assert result.returncode == 1
    assert f"internal/design/tokens.css does not exist at main in {repo}" in result.stderr


def test_committed_css_matches_the_recorded_controlplane_commit() -> None:
    """Regenerating from the commit the header records reproduces the file, so
    nobody edited it by hand. Needs the sibling controlplane checkout, which
    CI does not have."""
    try:
        controlplane = regenerate.default_controlplane()
    except regenerate.RegenerateError as error:
        pytest.skip(str(error))
    if not controlplane.is_dir():
        pytest.skip(f"no controlplane checkout at {controlplane}")
    css = CSS.read_text()
    commit = HEADER_COMMIT.search(css)
    assert commit
    try:
        tokens = regenerate.read_tokens(controlplane, commit[1])
    except regenerate.RegenerateError as error:
        pytest.skip(str(error))
    assert regenerate.render(*tokens) == css
