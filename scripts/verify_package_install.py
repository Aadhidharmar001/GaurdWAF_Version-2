"""
GuardWAF Clean-Environment Package Installation & Integration Verifier.
Installs generated .whl wheel packages into an isolated virtual environment (system_site_packages=False)
and verifies:
1. guardwaf SDK execution, console script, policy loading, and tool interception without dev dependencies.
2. guardwaf-gateway standalone CLI entry point, console script, and guardwaf_gateway.main import.
"""

import os
import shutil
import subprocess
import sys
import venv

if hasattr(sys.stdout, "reconfigure"):
    sys.stdout.reconfigure(encoding="utf-8")


def main():
    print("=================================================================")
    print("🛡️  GUARDWAF CLEAN ENVIRONMENT PACKAGE INSTALLATION VERIFIER")
    print("=================================================================")

    root_dir = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))
    dist_dir = os.path.join(root_dir, "dist")

    if not os.path.exists(dist_dir):
        print("❌ FAILED: 'dist/' directory does not exist. Run scripts/build_release.py first.")
        sys.exit(1)

    sdk_wheels = [f for f in os.listdir(dist_dir) if f.startswith("guardwaf-") and f.endswith(".whl")]
    gw_wheels = [f for f in os.listdir(dist_dir) if "gateway" in f and f.endswith(".whl")]

    if not sdk_wheels:
        print("❌ FAILED: No SDK .whl file found in 'dist/'.")
        sys.exit(1)
    if os.path.exists(os.path.join(root_dir, "pyproject.gateway.toml")) and not gw_wheels:
        print("❌ FAILED: pyproject.gateway.toml exists, but no Gateway .whl file was found in 'dist/'.")
        sys.exit(1)

    target_sdk_wheel = os.path.join(dist_dir, sdk_wheels[0])
    temp_env_dir = os.path.join(root_dir, ".temp_test_venv")

    if os.path.exists(temp_env_dir):
        shutil.rmtree(temp_env_dir)

    venv_python = os.path.join(temp_env_dir, "Scripts", "python.exe") if os.name == "nt" else os.path.join(temp_env_dir, "bin", "python")
    venv_scripts = os.path.join(temp_env_dir, "Scripts") if os.name == "nt" else os.path.join(temp_env_dir, "bin")
    sdk_cli = os.path.join(venv_scripts, "guardwaf.exe" if os.name == "nt" else "guardwaf")
    gw_cli = os.path.join(venv_scripts, "guardwaf-gateway.exe" if os.name == "nt" else "guardwaf-gateway")

    try:
        print(f"▶ 1. Creating Isolated Virtual Environment (system_site_packages=False) in '{temp_env_dir}'...")
        venv.create(temp_env_dir, system_site_packages=False, with_pip=True)

        # A. Install & Test SDK Wheel
        print(f"▶ 2. Installing SDK Wheel '{sdk_wheels[0]}' in Clean Environment...")
        res_inst = subprocess.run(
            [venv_python, "-m", "pip", "install", "--force-reinstall", target_sdk_wheel],
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if res_inst.returncode != 0:
            print(f"❌ SDK WHEEL INSTALLATION FAILED:\n{res_inst.stderr}")
            sys.exit(1)
        print("   ✅ SDK Wheel Installed Successfully!")

        print("▶ 3. Verifying SDK Import, Isolation, Console Script, Presets & Shields...")
        test_code = f"""
import os
import guardwaf
from guardwaf import GuardWAF, protect, GuardWAFSecurityError
from guardwaf.core.models import PolicyConfig, PolicyRules, BulkThresholdRule

env_root = os.path.abspath({temp_env_dir!r})
pkg_path = os.path.abspath(guardwaf.__file__)
assert pkg_path.startswith(env_root), f"guardwaf imported from outside isolated venv: {{pkg_path}}"

rules = PolicyRules(bulk_thresholds=[BulkThresholdRule(tool="test_tool", param_name="val", max_value=10)])
policy = PolicyConfig(metadata={{"policy_name": "clean_pol"}}, rules=rules)
waf = GuardWAF(policy=policy, secret_key="clean_env_test_secret_key_32bytes_long")

@protect(tool_name="test_tool", client=waf)
def test_tool(val: int):
    return val * 2

with waf.session(session_id="clean_sess"):
    assert test_tool(val=5) == 10
    try:
        test_tool(val=50)
        raise RuntimeError("Blocked action executed!")
    except GuardWAFSecurityError:
        pass

std_waf = GuardWAF.from_preset("standard")
res_sqli = std_waf.inspect("query_db", {{"sql": "SELECT 1; DROP TABLE users;"}})
assert res_sqli.status == "blocked"
res_ssrf = std_waf.inspect("fetch", {{"url": "http://169.254.169.254/latest/meta-data/"}})
assert res_ssrf.status == "blocked"

print("CLEAN_VERIFICATION_SUCCESS")
"""
        res_run = subprocess.run(
            [venv_python, "-c", test_code],
            cwd=temp_env_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if res_run.returncode != 0 or "CLEAN_VERIFICATION_SUCCESS" not in res_run.stdout:
            print(f"❌ SDK VERIFICATION FAILED:\n{res_run.stderr}\n{res_run.stdout}")
            sys.exit(1)

        res_sdk_cli = subprocess.run(
            [sdk_cli, "presets"],
            cwd=temp_env_dir,
            capture_output=True,
            text=True,
            encoding="utf-8",
        )
        if res_sdk_cli.returncode != 0:
            print(f"❌ SDK CONSOLE SCRIPT FAILED:\n{res_sdk_cli.stderr}\n{res_sdk_cli.stdout}")
            sys.exit(1)
        print("   ✅ GuardWAF SDK, console script, presets, and threat shields verified cleanly outside repository.")

        # B. Install & Test Gateway Wheel (if built)
        if gw_wheels:
            target_gw_wheel = os.path.join(dist_dir, gw_wheels[0])
            print(f"▶ 4. Installing Gateway Wheel '{gw_wheels[0]}' in Clean Environment...")
            res_inst_gw = subprocess.run(
                [venv_python, "-m", "pip", "install", "--force-reinstall", "--find-links", dist_dir, target_gw_wheel],
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if res_inst_gw.returncode != 0:
                print(f"❌ GATEWAY WHEEL INSTALLATION FAILED:\n{res_inst_gw.stderr}")
                sys.exit(1)
            print("   ✅ Gateway Wheel Installed Successfully!")

            gw_import_code = f"""
import os
import guardwaf_gateway
import guardwaf_gateway.main

env_root = os.path.abspath({temp_env_dir!r})
gw_path = os.path.abspath(guardwaf_gateway.__file__)
assert gw_path.startswith(env_root), f"guardwaf_gateway imported from outside isolated venv: {{gw_path}}"
assert guardwaf_gateway.main.app is not None
print("GATEWAY_IMPORT_OK")
"""
            res_gw_imp = subprocess.run(
                [venv_python, "-c", gw_import_code],
                cwd=temp_env_dir,
                capture_output=True,
                text=True,
                encoding="utf-8",
            )
            if res_gw_imp.returncode != 0 or "GATEWAY_IMPORT_OK" not in res_gw_imp.stdout:
                print(f"❌ GATEWAY IMPORT VERIFICATION FAILED:\n{res_gw_imp.stderr}\n{res_gw_imp.stdout}")
                sys.exit(1)

            for cmd_ver in (
                [venv_python, "-m", "guardwaf_gateway", "--version"],
                [gw_cli, "--version"],
            ):
                res_cli = subprocess.run(cmd_ver, cwd=temp_env_dir, capture_output=True, text=True, encoding="utf-8")
                if res_cli.returncode != 0 or "GuardWAF Gateway" not in res_cli.stdout:
                    print(f"❌ GATEWAY CLI VERIFICATION FAILED ({cmd_ver}):\n{res_cli.stderr}\n{res_cli.stdout}")
                    sys.exit(1)
            print(f"   ✅ Gateway CLI and guardwaf_gateway.main verified: {res_cli.stdout.strip()}")
    finally:
        shutil.rmtree(temp_env_dir, ignore_errors=True)

    print("=================================================================")
    print("✅ PACKAGE INSTALLATION VERIFICATION PASSED PERFECTLY!")
    print("=================================================================")


if __name__ == "__main__":
    main()
