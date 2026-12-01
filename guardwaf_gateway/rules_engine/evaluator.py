from sqlalchemy.orm import Session

from guardwaf_gateway.models import PolicyConfig, RuleResult, ToolCallRequest
from guardwaf_gateway.proxy.interceptor import evaluate_tool_call_request


class RuleEngineEvaluator:
    def __init__(self, policy: PolicyConfig):
        self.policy = policy

    def evaluate(self, request: ToolCallRequest, db: Session) -> RuleResult:
        return evaluate_tool_call_request(request, self.policy, db)
