"""Verify distribution metadata and smoke-test both artifacts in clean venvs."""

from __future__ import annotations

import argparse
import os
import subprocess
import sys
import tempfile
import tomllib
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
HELP_COMMANDS = ((), ("doctor",), ("audit",), ("diff",), ("proxy",), ("init",), ("badge",))
CHECK_RUNTIME = r"""
import importlib.metadata as metadata
import importlib.util
import re
import sys

import inferdiff
from inferdiff.testing import assert_sse_honest

assert metadata.version("inferdiff") == inferdiff.__version__ == sys.argv[1]
assert importlib.util.find_spec("pytest") is None, "pytest leaked into the runtime environment"
for requirement in metadata.requires("inferdiff") or ():
    _, _, marker = requirement.partition(";")
    assert re.fullmatch(r'''extra\s*==\s*['"][\w.-]+['"]''', marker.strip()), requirement
capture = 'data: {"choices":[{"delta":{"content":"ok"},"finish_reason":"stop"}]}\n\ndata: [DONE]\n\n'
assert assert_sse_honest(capture)["grade"] == "A+"
"""


def find_artifact(directory: Path, pattern: str) -> Path:
    matches = sorted(directory.glob(pattern))
    if len(matches) != 1:
        raise SystemExit(f"Expected one {pattern} in {directory}, found {len(matches)}.")
    return matches[0]


def verify_install(
    artifact: Path, version: str, *, build_tools: Path | None = None, waterfall: Path | None = None,
) -> None:
    env = {key: value for key, value in os.environ.items() if key.upper() not in {"PYTHONPATH", "PYTHONHOME"}}
    with tempfile.TemporaryDirectory(prefix="inferdiff-dist-") as folder:
        sandbox = Path(folder)
        venv = sandbox / "venv"
        subprocess.run([sys.executable, "-I", "-m", "venv", str(venv)], cwd=sandbox, env=env, check=True)
        scripts = venv / ("Scripts" if os.name == "nt" else "bin")
        suffix = ".exe" if os.name == "nt" else ""
        python = scripts / f"python{suffix}"
        cli = scripts / f"inferdiff{suffix}"
        print(f"Verifying {artifact.name}", flush=True)
        pip = [str(python), "-m", "pip", "--disable-pip-version-check", "install", "--no-cache-dir", "--no-deps"]
        install_env = env
        if build_tools is not None:
            pip += ["--no-build-isolation"]
            install_env = {**env, "PYTHONPATH": str(build_tools)}
        subprocess.run([*pip, str(artifact)], cwd=sandbox, env=install_env, check=True)
        subprocess.run([str(python), "-I", "-c", CHECK_RUNTIME, version], cwd=sandbox, env=env, check=True)
        for command in HELP_COMMANDS:
            result = subprocess.run(
                [str(cli), *command, "--help"], cwd=sandbox, env=env, capture_output=True, encoding="utf-8", check=True,
            )
            assert "usage: inferdiff" in result.stdout, f"Unexpected help output for {command}"
        if waterfall is not None:
            example = ROOT / "examples" / "case1_responses_truncated_tool"
            result = subprocess.run([
                str(cli), "diff", str(example / "baseline.trace.jsonl"), str(example / "target.trace.jsonl"),
                "--html", str(waterfall), "--no-color",
            ], cwd=sandbox, env=env, capture_output=True, encoding="utf-8")
            assert result.returncode == 2, (result.returncode, result.stdout, result.stderr)
            assert waterfall.is_file() and 0 < waterfall.stat().st_size <= 81920, "Invalid sample waterfall"


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--dist", type=Path, default=ROOT / "dist", help="Directory containing one wheel and one sdist.")
    parser.add_argument("--tag", help="Verify that the release tag matches the package version.")
    parser.add_argument("--waterfall", type=Path, help="Generate the sample waterfall using the installed wheel.")
    parser.add_argument("--build-tools", type=Path, help="Use local build tools for an offline sdist installation.")
    args = parser.parse_args()
    project = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))["project"]
    assert project.get("dependencies") == [], "pyproject.toml must declare dependencies = []"
    version = project["version"]
    if args.tag is not None and args.tag != f"v{version}":
        raise SystemExit(f"Release tag {args.tag!r} does not match package version {version!r}.")

    wheel = find_artifact(args.dist.resolve(), "*.whl")
    sdist = find_artifact(args.dist.resolve(), "*.tar.gz")
    tools = args.build_tools.resolve() if args.build_tools else None
    if tools is not None and not tools.is_dir():
        parser.error("--build-tools must name a directory containing Python build tools")
    verify_install(wheel, version, waterfall=args.waterfall.resolve() if args.waterfall else None)
    verify_install(sdist, version, build_tools=tools)
    print(f"Wheel and sdist verified for inferdiff {version}.")


if __name__ == "__main__":
    main()
