"""
End-to-End Integration Demonstration & Security Boundary Verification.

Proves with independent downstream observability that:
1. TEST A (ALLOWED): An authorized action reaches the downstream HTTP server exactly once.
2. TEST B (BLOCKED): An action blocked by policy produces ZERO downstream requests.
3. TEST C (UNKNOWN): An unauthorized/unknown action produces ZERO downstream requests (Default-Deny).
4. TEST D (OUTAGE):  When the downstream service is offline, GuardWAF handles the failure safely (HTTP 502)
                     without crashing or falsely claiming success.

Flow:
Agent Client -> GuardWAF Gateway (POST /proxy/tool) -> Downstream Service (POST /notifications)
Independent verification:
Test Runner -> Downstream Service (GET /test-state)
"""

import argparse
import json
import os
import subprocess
import sys
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, Optional, Tuple

if hasattr(sys.stdout, "reconfigure"):
    try:
        sys.stdout.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass
if hasattr(sys.stderr, "reconfigure"):
    try:
        sys.stderr.reconfigure(encoding="utf-8", errors="replace")
    except Exception:
        pass

from agent_client import GuardWAFAgentClient


def http_get_json(url: str, timeout: float = 3.0) -> Tuple[int, Dict[str, Any]]:
    """Helper to query downstream GET endpoints directly."""
    req = urllib.request.Request(url, headers={"User-Agent": "GuardWAF-Test-Runner/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data
    except urllib.error.HTTPError as he:
        body = he.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(body)
        except Exception:
            data = {"detail": body}
        return he.code, data
    except urllib.error.URLError as ue:
        return 503, {"error": str(ue.reason)}


def http_post_json(url: str, payload: Dict[str, Any] = None, timeout: float = 3.0) -> Tuple[int, Dict[str, Any]]:
    """Helper to query downstream POST endpoints directly (e.g. /reset-state)."""
    data_bytes = json.dumps(payload or {}).encode("utf-8")
    req = urllib.request.Request(
        url,
        data=data_bytes,
        headers={"Content-Type": "application/json", "User-Agent": "GuardWAF-Test-Runner/1.0"},
        method="POST",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            data = json.loads(resp.read().decode("utf-8"))
            return resp.status, data
    except urllib.error.HTTPError as he:
        body = he.read().decode("utf-8", errors="replace")
        try:
            data = json.loads(body)
        except Exception:
            data = {"detail": body}
        return he.code, data
    except urllib.error.URLError as ue:
        return 503, {"error": str(ue.reason)}


def wait_for_service(url: str, service_name: str, max_retries: int = 25, delay: float = 0.4) -> bool:
    """Polls a health endpoint until responsive."""
    for i in range(max_retries):
        try:
            req = urllib.request.Request(url)
            with urllib.request.urlopen(req, timeout=1.0) as resp:
                if resp.status == 200:
                    return True
        except Exception:
            time.sleep(delay)
    return False


class IntegrationTestHarness:
    """Automated harness for executing and asserting tests A, B, C, and D."""

    def __init__(
        self,
        gateway_host: str = "127.0.0.1",
        gateway_port: int = 8000,
        downstream_host: str = "127.0.0.1",
        downstream_port: int = 8088,
        policy_path: str = "examples/real_downstream_integration/policy.yaml",
        spawn_processes: bool = True,
    ):
        self.gateway_host = gateway_host
        self.gateway_port = gateway_port
        self.downstream_host = downstream_host
        self.downstream_port = downstream_port
        self.policy_path = policy_path
        self.spawn_processes = spawn_processes

        self.gateway_base_url = f"http://{gateway_host}:{gateway_port}"
        self.gateway_proxy_url = f"{self.gateway_base_url}/proxy/tool"
        self.downstream_base_url = f"http://{downstream_host}:{downstream_port}"

        self.downstream_proc: Optional[subprocess.Popen] = None
        self.gateway_proc: Optional[subprocess.Popen] = None
        self.client = GuardWAFAgentClient(gateway_url=self.gateway_proxy_url)

        self.test_results: Dict[str, Dict[str, Any]] = {}

    def start_services(self):
        """Starts downstream HTTP service and GuardWAF gateway as independent OS processes."""
        if not self.spawn_processes:
            print("[INFO] Process spawning disabled. Connecting to externally started services...")
            return

        py_exe = sys.executable

        # 1. Start Downstream HTTP Service
        print(f"\n[SPAWN] Launching Downstream HTTP Service on {self.downstream_base_url}...")
        downstream_script = os.path.join(os.path.dirname(__file__), "downstream_service.py")
        self.downstream_proc = subprocess.Popen(
            [py_exe, downstream_script, "--host", self.downstream_host, "--port", str(self.downstream_port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        if not wait_for_service(f"{self.downstream_base_url}/health", "Downstream Service"):
            raise RuntimeError(f"Downstream service failed to start on {self.downstream_base_url}")
        print(f"[READY] Downstream HTTP Service active on {self.downstream_base_url}")

        # 2. Start GuardWAF Gateway with configured Downstream Target & Policy
        print(f"\n[SPAWN] Launching GuardWAF Gateway on {self.gateway_base_url}...")
        env = os.environ.copy()
        env["DOWNSTREAM_TOOL_BASE_URL"] = self.downstream_base_url
        env["RULES_PATH"] = self.policy_path
        env["ENVIRONMENT"] = "development"

        repo_root = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
        env["PYTHONPATH"] = repo_root + os.pathsep + env.get("PYTHONPATH", "")

        self.gateway_proc = subprocess.Popen(
            [
                py_exe,
                "-m",
                "uvicorn",
                "app.main:app",
                "--host",
                self.gateway_host,
                "--port",
                str(self.gateway_port),
                "--log-level",
                "warning",
            ],
            cwd=repo_root,
            env=env,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

        if not wait_for_service(f"{self.gateway_base_url}/docs", "GuardWAF Gateway"):
            raise RuntimeError(f"GuardWAF Gateway failed to start on {self.gateway_base_url}")
        print(f"[READY] GuardWAF Gateway active on {self.gateway_base_url}")

    def stop_downstream_service(self):
        """Stops the downstream HTTP service to simulate an outage."""
        if self.downstream_proc:
            self.downstream_proc.terminate()
            try:
                self.downstream_proc.wait(timeout=3)
            except subprocess.TimeoutExpired:
                self.downstream_proc.kill()
            self.downstream_proc = None
        # Short pause to ensure port release
        time.sleep(0.5)

    def restart_downstream_service(self):
        """Restarts the downstream HTTP service."""
        py_exe = sys.executable
        downstream_script = os.path.join(os.path.dirname(__file__), "downstream_service.py")
        self.downstream_proc = subprocess.Popen(
            [py_exe, downstream_script, "--host", self.downstream_host, "--port", str(self.downstream_port)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        wait_for_service(f"{self.downstream_base_url}/health", "Downstream Service")

    def cleanup(self):
        """Terminates all spawned processes."""
        if self.downstream_proc:
            try:
                self.downstream_proc.terminate()
            except Exception:
                pass
            self.downstream_proc = None

        if self.gateway_proc:
            try:
                self.gateway_proc.terminate()
            except Exception:
                pass
            self.gateway_proc = None

    def query_downstream_state(self) -> Dict[str, Any]:
        """Queries the downstream service state independently."""
        status, data = http_get_json(f"{self.downstream_base_url}/test-state")
        if status != 200:
            raise RuntimeError(f"Failed to query downstream /test-state: HTTP {status} {data}")
        return data

    def reset_downstream_state(self):
        """Resets the downstream request recorder."""
        status, data = http_post_json(f"{self.downstream_base_url}/reset-state")
        if status != 200:
            raise RuntimeError(f"Failed to reset downstream state: HTTP {status} {data}")

    # =========================================================================
    # TEST SUITE IMPLEMENTATION
    # =========================================================================

    def run_test_a_allowed_request(self) -> bool:
        """
        TEST A -- ALLOWED REQUEST
        1. Reset or initialize the downstream request counter.
        2. Send one permitted action through GuardWAF.
        3. Assert that GuardWAF returns its documented successful disposition.
        4. Query the downstream server independently.
        5. Assert that exactly one request reached the downstream server.
        6. Verify the request ID and payload match the intended action.
        """
        print("\n" + "=" * 78)
        print("[TEST] EXECUTING TEST A: ALLOWED REQUEST")
        print("=" * 78)

        # 1. Reset downstream state
        self.reset_downstream_state()
        initial_state = self.query_downstream_state()
        initial_count = initial_state["request_count"]
        print(f"  [DOWNSTREAM BASELINE] Current recorded requests: {initial_count}")
        assert initial_count == 0, f"Expected 0 initial requests, got {initial_count}"

        # 2. Dispatch permitted tool call via GuardWAF Gateway
        req_id = f"req_allowed_{uuid.uuid4().hex[:8]}"
        action_params = {
            "request_id": req_id,
            "recipient": "operations@example.internal",
            "message": "Routine server health alert - all systems normal",
            "recipient_count": 1,
        }
        print(f"  [DISPATCH] Agent sending permitted action 'notifications' (ID: {req_id})...")
        status, headers, body = self.client.send_action(
            tool="notifications",
            parameters=action_params,
        )

        print(f"  [GATEWAY RESPONSE] HTTP Status: {status}")
        print(f"  [GATEWAY RESPONSE] Decision:    {headers.get('x-guardwaf-decision')}")
        print(f"  [GATEWAY RESPONSE] Action ID:   {headers.get('x-guardwaf-action-id')}")

        # 3. Assert GuardWAF returns documented successful disposition
        assert status == 200, f"Expected HTTP 200 from gateway, got {status} ({body})"
        assert headers.get("x-guardwaf-decision") == "allowed", "Header X-GuardWAF-Decision is not 'allowed'"
        assert body.get("status") == "allowed", f"Body status is not 'allowed': {body}"
        assert "action_id" in body, "Body missing action_id"
        assert body.get("result", {}).get("status") == "delivered", f"Downstream delivery failed: {body}"

        # 4 & 5. Query downstream server independently
        post_state = self.query_downstream_state()
        post_count = post_state["request_count"]
        print(f"  [INDEPENDENT VERIFICATION] Downstream recorded requests: {post_count}")
        assert post_count == 1, f"SECURITY FAILURE: Expected exactly 1 downstream call, found {post_count}"

        # 6. Verify request ID and payload match
        recorded = post_state["recorded_requests"][0]
        assert recorded["request_id"] == req_id, f"Recorded request ID {recorded['request_id']} != {req_id}"
        assert recorded["body"]["message"] == action_params["message"], "Payload message mismatch"
        assert recorded["body"]["recipient"] == action_params["recipient"], "Payload recipient mismatch"
        assert recorded["headers"].get("x-guardwaf-decision") == "allowed", "Downstream missing forwarded decision header"
        assert recorded["headers"].get("x-guardwaf-action-id") == body["action_id"], "Correlation ID mismatch"

        print(f"  [EVIDENCE] Request ID '{req_id}' matched downstream payload perfectly.")
        print("  [RESULT] TEST A PASSED: Exactly 1 downstream execution recorded.")
        self.test_results["TEST_A"] = {
            "status": "PASSED",
            "gateway_status": status,
            "gateway_decision": headers.get("x-guardwaf-decision"),
            "request_id": req_id,
            "downstream_count_before": initial_count,
            "downstream_count_after": post_count,
        }
        return True

    def run_test_b_blocked_request(self) -> bool:
        """
        TEST B -- BLOCKED REQUEST
        1. Send an action that the actual configured policy must deny.
        2. Confirm that GuardWAF reports a blocked disposition.
        3. Query the downstream server independently.
        4. Assert that its request count has not increased.
        5. Verify that no matching request ID exists in its records.
        """
        print("\n" + "=" * 78)
        print("[TEST] EXECUTING TEST B: BLOCKED REQUEST")
        print("=" * 78)

        # Baseline downstream count
        initial_state = self.query_downstream_state()
        initial_count = initial_state["request_count"]
        initial_ids = list(initial_state["recorded_request_ids"])
        print(f"  [DOWNSTREAM BASELINE] Current recorded requests: {initial_count}")

        # 1. Send action violating parameter blocklist rule: "MALICIOUS_PAYLOAD"
        req_id = f"req_blocked_{uuid.uuid4().hex[:8]}"
        action_params = {
            "request_id": req_id,
            "recipient": "operations@example.internal",
            "message": "ATTACK STRING: MALICIOUS_PAYLOAD -- DROP TABLE audit_log",
            "recipient_count": 1,
        }
        print(f"  [DISPATCH] Agent sending policy-violating action 'notifications' (ID: {req_id})...")
        status, headers, body = self.client.send_action(
            tool="notifications",
            parameters=action_params,
        )

        print(f"  [GATEWAY RESPONSE] HTTP Status: {status}")
        print(f"  [GATEWAY RESPONSE] Decision:    {headers.get('x-guardwaf-decision')}")
        print(f"  [GATEWAY RESPONSE] Action ID:   {headers.get('x-guardwaf-action-id')}")
        print(f"  [GATEWAY RESPONSE] Reason:      {body.get('message')}")

        # 2. Confirm GuardWAF reports a blocked disposition (HTTP 403)
        assert status == 403, f"Expected HTTP 403 Forbidden, got {status} ({body})"
        assert headers.get("x-guardwaf-decision") == "blocked", "Header X-GuardWAF-Decision is not 'blocked'"
        assert body.get("status") == "blocked", f"Body status is not 'blocked': {body}"
        assert "parameter_blocklist" in str(body.get("evaluation_details", {}).get("matched_rule", "")), (
            f"Expected parameter_blocklist rule match, got: {body}"
        )

        # 3 & 4. Query downstream server independently and assert ZERO increase
        post_state = self.query_downstream_state()
        post_count = post_state["request_count"]
        print(f"  [INDEPENDENT VERIFICATION] Downstream recorded requests: {post_count}")
        assert post_count == initial_count, (
            f"SECURITY VIOLATION: Denied action was forwarded downstream! Count increased from {initial_count} to {post_count}"
        )

        # 5. Verify no matching request ID exists in records
        assert req_id not in post_state["recorded_request_ids"], (
            f"SECURITY VIOLATION: Request ID {req_id} found in downstream records!"
        )

        print(f"  [EVIDENCE] Request ID '{req_id}' NEVER reached the downstream server.")
        print("  [RESULT] TEST B PASSED: Zero downstream side effects on blocked request.")
        self.test_results["TEST_B"] = {
            "status": "PASSED",
            "gateway_status": status,
            "gateway_decision": headers.get("x-guardwaf-decision"),
            "request_id": req_id,
            "downstream_count_before": initial_count,
            "downstream_count_after": post_count,
        }
        return True

    def run_test_c_unknown_action(self) -> bool:
        """
        TEST C -- UNKNOWN ACTION (DEFAULT-DENY)
        1. Send a tool/action that is not authorized by the configured policy.
        2. Verify the actual policy outcome (Default Deny).
        3. Verify that no downstream request is received.
        """
        print("\n" + "=" * 78)
        print("[TEST] EXECUTING TEST C: UNKNOWN ACTION (DEFAULT-DENY)")
        print("=" * 78)

        # Baseline downstream count
        initial_state = self.query_downstream_state()
        initial_count = initial_state["request_count"]
        print(f"  [DOWNSTREAM BASELINE] Current recorded requests: {initial_count}")

        # 1. Send completely unconfigured tool
        req_id = f"req_unknown_{uuid.uuid4().hex[:8]}"
        action_params = {
            "request_id": req_id,
            "command": "DROP_ALL_DATABASES",
        }
        print(f"  [DISPATCH] Agent sending unauthorized tool 'unconfigured_admin_tool' (ID: {req_id})...")
        status, headers, body = self.client.send_action(
            tool="unconfigured_admin_tool",
            parameters=action_params,
        )

        print(f"  [GATEWAY RESPONSE] HTTP Status: {status}")
        print(f"  [GATEWAY RESPONSE] Decision:    {headers.get('x-guardwaf-decision')}")
        print(f"  [GATEWAY RESPONSE] Action ID:   {headers.get('x-guardwaf-action-id')}")
        print(f"  [GATEWAY RESPONSE] Reason:      {body.get('message')}")

        # 2. Verify actual policy outcome is Default Deny
        assert status == 403, f"Expected HTTP 403 Forbidden for unknown tool, got {status} ({body})"
        assert headers.get("x-guardwaf-decision") == "blocked", "Header X-GuardWAF-Decision is not 'blocked'"
        assert body.get("status") == "blocked", f"Body status is not 'blocked': {body}"
        outcome_msg = body.get("evaluation_details", {}).get("outcome", "")
        assert "Default Deny" in outcome_msg, f"Expected 'Default Deny' in outcome, got: '{outcome_msg}'"

        # 3. Verify that no downstream request is received
        post_state = self.query_downstream_state()
        post_count = post_state["request_count"]
        print(f"  [INDEPENDENT VERIFICATION] Downstream recorded requests: {post_count}")
        assert post_count == initial_count, (
            f"SECURITY VIOLATION: Unauthorized action reached downstream server! Count increased to {post_count}"
        )
        assert req_id not in post_state["recorded_request_ids"], "Unknown tool request ID found downstream!"

        print(f"  [EVIDENCE] Unauthorized action intercepted by Default-Deny rule.")
        print("  [RESULT] TEST C PASSED: Zero downstream side effects on unauthorized action.")
        self.test_results["TEST_C"] = {
            "status": "PASSED",
            "gateway_status": status,
            "gateway_decision": headers.get("x-guardwaf-decision"),
            "request_id": req_id,
            "downstream_count_before": initial_count,
            "downstream_count_after": post_count,
        }
        return True

    def run_test_d_downstream_outage(self) -> bool:
        """
        TEST D -- DOWNSTREAM OUTAGE
        1. Stop the downstream service or use an unused local port.
        2. Send an otherwise permitted action.
        3. Observe the gateway's actual response.
        4. Confirm that the gateway handles the failure safely without crashing
           or falsely claiming that the downstream action succeeded.
        """
        print("\n" + "=" * 78)
        print("[TEST] EXECUTING TEST D: DOWNSTREAM OUTAGE HANDLING")
        print("=" * 78)

        # 1. Stop the downstream service
        print("  [SIMULATE OUTAGE] Stopping downstream service...")
        self.stop_downstream_service()
        print(f"  [CONFIRMED] Downstream service stopped on {self.downstream_base_url}")

        # 2. Send an otherwise permitted action
        req_id = f"req_outage_{uuid.uuid4().hex[:8]}"
        action_params = {
            "request_id": req_id,
            "recipient": "operations@example.internal",
            "message": "Permitted alert during downstream outage",
            "recipient_count": 1,
        }
        print(f"  [DISPATCH] Agent sending permitted action 'notifications' (ID: {req_id}) during outage...")
        status, headers, body = self.client.send_action(
            tool="notifications",
            parameters=action_params,
        )

        print(f"  [GATEWAY RESPONSE] HTTP Status: {status}")
        print(f"  [GATEWAY RESPONSE] Headers:     {headers}")
        print(f"  [GATEWAY RESPONSE] Body:        {body}")

        # 3 & 4. Confirm gateway returns HTTP 502 Bad Gateway and does not falsely claim success
        assert status == 502, f"Expected HTTP 502 Bad Gateway during downstream outage, got {status} ({body})"
        detail_msg = body.get("detail", "")
        assert "Downstream service unavailable" in detail_msg or "failed" in detail_msg.lower(), (
            f"Expected downstream outage diagnosis in detail, got: '{detail_msg}'"
        )
        assert body.get("status") != "allowed", "Gateway falsely claimed action was allowed/succeeded during outage!"

        # Restart downstream service to verify gateway did not crash and is still operational
        print("  [RECOVERY] Restarting downstream service to verify gateway resilience...")
        self.restart_downstream_service()

        recovery_req_id = f"req_post_recovery_{uuid.uuid4().hex[:8]}"
        rec_status, rec_headers, rec_body = self.client.send_action(
            tool="notifications",
            parameters={"request_id": recovery_req_id, "recipient": "ops@example.internal", "message": "Recovery test"},
        )
        assert rec_status == 200, f"Gateway failed to recover after downstream restored: HTTP {rec_status} ({rec_body})"
        print("  [CONFIRMED] Gateway remains healthy, responsive, and functional after outage.")

        print("  [RESULT] TEST D PASSED: Downstream outage handled safely with HTTP 502 Bad Gateway.")
        self.test_results["TEST_D"] = {
            "status": "PASSED",
            "gateway_status": status,
            "gateway_detail": detail_msg,
            "recovery_status": rec_status,
            "request_id": req_id,
        }
        return True

    def run_all(self) -> int:
        """Executes full integration demonstration and prints consolidated audit report."""
        start_time = time.time()
        print("=" * 78)
        print("[GUARDWAF] REAL DOWNSTREAM INTEGRATION DEMONSTRATION")
        print("=" * 78)
        print(f"Gateway Endpoint:    {self.gateway_proxy_url}")
        print(f"Downstream Endpoint: {self.downstream_base_url}/notifications")
        print(f"Policy File:         {self.policy_path}")

        try:
            self.start_services()

            test_a_ok = self.run_test_a_allowed_request()
            test_b_ok = self.run_test_b_blocked_request()
            test_c_ok = self.run_test_c_unknown_action()
            test_d_ok = self.run_test_d_downstream_outage()

            all_passed = test_a_ok and test_b_ok and test_c_ok and test_d_ok
            elapsed = time.time() - start_time

            print("\n" + "=" * 78)
            print("[REPORT] CONSOLIDATED INTEGRATION EVIDENCE REPORT")
            print("=" * 78)
            print(f"{'Test':<10} | {'Scenario':<26} | {'Gateway Status':<15} | {'Downstream Delta':<16} | {'Result'}")
            print("-" * 78)

            t_a = self.test_results.get("TEST_A", {})
            print(f"{'TEST A':<10} | {'Allowed Request':<26} | HTTP {t_a.get('gateway_status', '-'):<10} | +1 request      | {t_a.get('status', 'FAIL')}")

            t_b = self.test_results.get("TEST_B", {})
            print(f"{'TEST B':<10} | {'Blocked Request (Rule)':<26} | HTTP {t_b.get('gateway_status', '-'):<10} | 0 requests      | {t_b.get('status', 'FAIL')}")

            t_c = self.test_results.get("TEST_C", {})
            print(f"{'TEST C':<10} | {'Unknown Action (Default)':<26} | HTTP {t_c.get('gateway_status', '-'):<10} | 0 requests      | {t_c.get('status', 'FAIL')}")

            t_d = self.test_results.get("TEST_D", {})
            print(f"{'TEST D':<10} | {'Downstream Outage':<26} | HTTP {t_d.get('gateway_status', '-'):<10} | 0 requests      | {t_d.get('status', 'FAIL')}")

            print("=" * 78)
            print(f"Total Execution Time: {elapsed:.2f}s")

            if all_passed:
                print("[SUCCESS] ALL SECURITY BOUNDARY INVARIANTS VERIFIED SUCCESSFULLY!")
                return 0
            else:
                print("[FAILURE] ONE OR MORE TESTS FAILED!")
                return 1

        except Exception as exc:
            print(f"\n[FATAL ERROR] Integration test harness failure: {exc}")
            import traceback
            traceback.print_exc()
            return 1

        finally:
            self.cleanup()


def main():
    parser = argparse.ArgumentParser(description="Run GuardWAF Real Downstream Integration Test Suite")
    parser.add_argument("--gateway-host", default="127.0.0.1", help="GuardWAF Gateway Host")
    parser.add_argument("--gateway-port", type=int, default=8000, help="GuardWAF Gateway Port")
    parser.add_argument("--downstream-host", default="127.0.0.1", help="Downstream Service Host")
    parser.add_argument("--downstream-port", type=int, default=8088, help="Downstream Service Port")
    parser.add_argument("--policy", default="examples/real_downstream_integration/policy.yaml", help="Path to policy YAML")
    parser.add_argument("--no-spawn", action="store_true", help="Do not spawn services; connect to existing instances")
    args = parser.parse_args()

    harness = IntegrationTestHarness(
        gateway_host=args.gateway_host,
        gateway_port=args.gateway_port,
        downstream_host=args.downstream_host,
        downstream_port=args.downstream_port,
        policy_path=args.policy,
        spawn_processes=not args.no_spawn,
    )
    exit_code = harness.run_all()
    sys.exit(exit_code)


if __name__ == "__main__":
    main()
