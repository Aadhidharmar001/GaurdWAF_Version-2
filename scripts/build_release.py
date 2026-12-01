"""
GuardWAF Automated Release Builder.
Builds source distribution (sdist) and wheel (.whl) packages for:
1. guardwaf (SDK package)
2. guardwaf-gateway (Standalone Gateway distribution)
into the dist/ directory.
Isolates MANIFEST.in and pyproject.toml per build so neither .whl nor .tar.gz cross-contaminates.
"""

import os
import shutil
import subprocess
import sys
import time

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")

SDK_MANIFEST = """include README.md
include LICENSE
include NOTICE
include CHANGELOG.md
recursive-include guardwaf py.typed *.yaml *.yml *.html *.css *.js
prune guardwaf_gateway
prune tests
prune audit_tests
prune benchmarks
prune infra
prune examples
prune app
prune data
prune static
global-exclude *.db *.sqlite *.sqlite3 *.zip *.env *.pyc __pycache__
"""

GATEWAY_MANIFEST = """include README.md
include LICENSE
include NOTICE
include CHANGELOG.md
recursive-include guardwaf_gateway py.typed *.yaml *.yml
prune guardwaf
prune tests
prune audit_tests
prune benchmarks
prune infra
prune examples
prune app
prune data
prune static
global-exclude *.db *.sqlite *.sqlite3 *.zip *.env *.pyc __pycache__
"""


def _safe_copy(src: str, dst: str, retries: int = 8) -> None:
    for attempt in range(retries):
        try:
            with open(src, "rb") as fsrc:
                data = fsrc.read()
            with open(dst, "wb") as fdst:
                fdst.write(data)
            return
        except OSError:
            if attempt == retries - 1:
                raise
            time.sleep(0.4)


def _safe_write_text(dst: str, content: str, retries: int = 8) -> None:
    for attempt in range(retries):
        try:
            with open(dst, "w", encoding="utf-8") as fdst:
                fdst.write(content)
            return
        except OSError:
            if attempt == retries - 1:
                raise
            time.sleep(0.4)


def _clean_build_dir(root_dir: str) -> None:
    build_dir = os.path.join(root_dir, "build")
    if os.path.exists(build_dir):
        shutil.rmtree(build_dir, ignore_errors=True)


def _has_pypa_build() -> bool:
    check_code = (
        "import sys, importlib.util; "
        "sys.path = [p for p in sys.path if p not in ('', '.')]; "
        "spec = importlib.util.find_spec('build.__main__'); "
        "sys.exit(0 if spec is not None else 1)"
    )
    res = subprocess.run([sys.executable, "-c", check_code], capture_output=True)
    return res.returncode == 0


def _build_artifact(root_dir: str, dist_dir: str, wheel_only: bool = False) -> subprocess.CompletedProcess:
    _clean_build_dir(root_dir)
    if _has_pypa_build():
        flags = ["--no-isolation", "--outdir", dist_dir]
        if wheel_only:
            flags.insert(1, "--wheel")
        runner = (
            "import sys; "
            "sys.path = [p for p in sys.path if p not in ('', '.')]; "
            "import build.__main__; "
            f"build.__main__.main({[root_dir] + flags!r})"
        )
        return subprocess.run([sys.executable, "-c", runner], cwd=root_dir, capture_output=True, text=True, encoding="utf-8")

    meta_runner = (
        "import os, shutil, setuptools.build_meta as bm; "
        f"dist_dir = {dist_dir!r}; "
        "whl = bm.build_wheel(dist_dir); "
        "print('Built wheel:', whl); "
        + ("" if wheel_only else "sdist = bm.build_sdist(dist_dir); print('Built sdist:', sdist)")
    )
    return subprocess.run([sys.executable, "-c", meta_runner], cwd=root_dir, capture_output=True, text=True, encoding="utf-8")


def main():
    print("=================================================================")
    print("GUARDWAF AUTOMATED RELEASE BUILDER")
    print("=================================================================")

    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    dist_dir = os.path.join(root_dir, "dist")
    pyproject_main = os.path.join(root_dir, "pyproject.toml")
    pyproject_backup = os.path.join(root_dir, "pyproject.sdk.backup.toml")
    pyproject_gw = os.path.join(root_dir, "pyproject.gateway.toml")
    manifest_main = os.path.join(root_dir, "MANIFEST.in")
    manifest_backup = os.path.join(root_dir, "MANIFEST.sdk.backup.in")

    if os.path.exists(dist_dir):
        shutil.rmtree(dist_dir)
    os.makedirs(dist_dir, exist_ok=True)

    # 1. Build guardwaf SDK package from pyproject.toml
    print("Building GuardWAF SDK package artifacts...")
    _safe_write_text(manifest_main, SDK_MANIFEST)
    res_sdk = _build_artifact(root_dir, dist_dir, wheel_only=False)
    if res_sdk.returncode != 0:
        print(f"SDK BUILD FAILED:\n{res_sdk.stderr}\n{res_sdk.stdout}")
        sys.exit(1)

    # 2. Build guardwaf-gateway package using pyproject.gateway.toml & gateway MANIFEST
    if os.path.exists(pyproject_gw):
        time.sleep(0.5)
        try:
            _safe_copy(pyproject_main, pyproject_backup)
            _safe_copy(manifest_main, manifest_backup)
            _safe_copy(pyproject_gw, pyproject_main)
            _safe_write_text(manifest_main, GATEWAY_MANIFEST)

            print("Building GuardWAF Gateway package artifacts...")
            res_gw = _build_artifact(root_dir, dist_dir, wheel_only=False)
            if res_gw.returncode != 0:
                print(f"GATEWAY BUILD FAILED:\n{res_gw.stderr}\n{res_gw.stdout}")
                sys.exit(1)
        finally:
            _clean_build_dir(root_dir)
            if os.path.exists(pyproject_backup):
                _safe_copy(pyproject_backup, pyproject_main)
                try:
                    os.remove(pyproject_backup)
                except OSError:
                    pass
            if os.path.exists(manifest_backup):
                _safe_copy(manifest_backup, manifest_main)
                try:
                    os.remove(manifest_backup)
                except OSError:
                    pass

    artifacts = os.listdir(dist_dir)
    print(f"BUILD SUCCESSFUL: Generated {len(artifacts)} release artifact(s) in 'dist/':")
    for a in sorted(artifacts):
        print(f"   - dist/{a}")

    print("=================================================================")


if __name__ == "__main__":
    main()
