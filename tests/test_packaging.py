"""A imagem Docker instala o app com `pip install .`: todo arquivo que não é Python precisa entrar no pacote."""

from __future__ import annotations

import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent


def test_every_non_python_file_is_covered_by_package_data() -> None:
    package_data = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["tool"]["setuptools"]["package-data"]
    assert package_data == {"*": ["templates/**/*.html"], "app": ["static/**/*"]}
    uncovered = [
        p.relative_to(ROOT).as_posix()
        for p in (ROOT / "app").rglob("*")
        if p.is_file() and p.suffix not in {".py", ".pyc"}
        and not p.relative_to(ROOT / "app").as_posix().startswith("static/")
        and not (p.suffix == ".html" and "templates" in p.parts)
    ]
    assert uncovered == []


def test_lock_file_pins_every_dependency_with_hashes() -> None:
    lock = (ROOT / "requirements.lock").read_text(encoding="utf-8")
    deps = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]["dependencies"]
    names = {d.split("[")[0].split(">")[0].split("<")[0].split("=")[0].strip().lower() for d in deps}
    pinned = {line.split("==")[0].split("[")[0].strip().lower()
              for line in lock.splitlines() if "==" in line and not line.lstrip().startswith("#")}
    assert names <= pinned
    assert lock.count("--hash=sha256:") >= len(pinned)
