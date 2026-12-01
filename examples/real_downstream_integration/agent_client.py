"""
Agent Client for GuardWAF Integration Demonstration.

Simulates an AI Agent sending tool execution requests through the GuardWAF HTTP Gateway.
CRITICAL ARCHITECTURAL BOUNDARY:
- The agent client ONLY speaks to the GuardWAF gateway (/proxy/tool).
- The agent client NEVER calls the downstream service directly.
"""

import argparse
import json
import time
import urllib.error
import urllib.request
import uuid
from typing import Any, Dict, Optional, Tuple


class GuardWAFAgentClient:
    """Client for dispatching agent tool calls through GuardWAF HTTP reverse proxy."""

    def __init__(
        self,
        gateway_url: str = "http://127.0.0.1:8000/proxy/tool",
        agent_id: str = "agent_customer_support_demo",
        api_key: Optional[str] = None,
    ):
        self.gateway_url = gateway_url
        self.agent_id = agent_id
        self.api_key = api_key

    def send_action(
        self,
        tool: str,
        parameters: Dict[str, Any],
        session_id: Optional[str] = None,
    ) -> Tuple[int, Dict[str, str], Dict[str, Any]]:
        """
        Dispatches a tool call request through GuardWAF.
        
        Returns:
            Tuple of (http_status_code, response_headers, response_body_json)
        """
        sess_id = session_id or f"sess_{uuid.uuid4().hex[:8]}"
        payload = {
            "agent_id": self.agent_id,
            "session_id": sess_id,
            "tool": tool,
            "parameters": parameters,
        }

        req_bytes = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "User-Agent": "GuardWAF-Demo-Agent/1.0",
        }
        if self.api_key:
            headers["X-API-Key"] = self.api_key

        http_req = urllib.request.Request(
            self.gateway_url,
            data=req_bytes,
            headers=headers,
            method="POST",
        )

        try:
            with urllib.request.urlopen(http_req, timeout=10.0) as resp:
                status_code = resp.status
                resp_headers = {k.lower(): v for k, v in resp.headers.items()}
                body_bytes = resp.read()
                try:
                    data = json.loads(body_bytes.decode("utf-8"))
                except Exception:
                    data = {"raw": body_bytes.decode("utf-8", errors="replace")}
                return status_code, resp_headers, data

        except urllib.error.HTTPError as he:
            status_code = he.code
            resp_headers = {k.lower(): v for k, v in he.headers.items()}
            err_body = he.read().decode("utf-8", errors="replace")
            try:
                data = json.loads(err_body)
            except Exception:
                data = {"detail": err_body}
            return status_code, resp_headers, data

        except urllib.error.URLError as ue:
            return 503, {}, {"detail": f"Gateway connection error: {ue.reason}"}


def main():
    parser = argparse.ArgumentParser(description="GuardWAF Agent Tool Invocation Client")
    parser.add_argument("--gateway", default="http://127.0.0.1:8000/proxy/tool", help="GuardWAF Gateway URL")
    parser.add_argument("--action", choices=["allowed", "blocked", "unknown"], default="allowed", help="Action scenario to execute")
    parser.add_argument("--message", default="Customer notification alert", help="Notification message payload")
    args = parser.parse_args()

    client = GuardWAFAgentClient(gateway_url=args.gateway)
    unique_req_id = f"req_{args.action}_{uuid.uuid4().hex[:8]}"

    if args.action == "allowed":
        tool = "notifications"
        params = {
            "request_id": unique_req_id,
            "recipient": "operations@example.internal",
            "message": args.message,
            "recipient_count": 1,
        }
    elif args.action == "blocked":
        tool = "notifications"
        params = {
            "request_id": unique_req_id,
            "recipient": "operations@example.internal",
            "message": "MALICIOUS_PAYLOAD -- DROP TABLE audit_log",
            "recipient_count": 1,
        }
    else:  # unknown
        tool = "unauthorized_admin_wipe"
        params = {
            "request_id": unique_req_id,
            "target": "database_all",
        }

    print(f"\n[{time.strftime('%Y-%m-%d %H:%M:%S')}] Agent sending action '{tool}' with request ID: {unique_req_id}...")
    status, headers, body = client.send_action(tool=tool, parameters=params)
    print(f"Gateway Response HTTP Status: {status}")
    print(f"Gateway Response Decision:    {headers.get('x-guardwaf-decision')}")
    print(f"Gateway Action ID:            {headers.get('x-guardwaf-action-id')}")
    print(f"Gateway Body:\n{json.dumps(body, indent=2)}")


if __name__ == "__main__":
    main()
