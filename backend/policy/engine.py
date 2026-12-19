"""YAML-based Tool-Call Policy Engine for Agentic AI Security.

Evaluates LLM-generated tool/function calls (OpenAI tool_calls, Gemini functionCall,
or generic dicts) against declarative rules in policies.yaml, including:
- Tool allowlist / denylist (default-deny)
- Argument schema & regex validation
- Numeric bounds (e.g. maximum refund cap)
- SQL statement, keyword, table, column, and multi-statement restrictions
- Email recipient domain allowlist & PII exfiltration prevention
- Per-tool sliding-window rate limiting
"""

from __future__ import annotations

import json
import math
import re
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from email.utils import getaddresses
from pathlib import Path
from typing import Any

import yaml

from backend.scanners.pii_redactor import PIIRedactor


@dataclass
class ToolDecision:
    tool_name: str
    arguments: dict[str, Any]
    allowed: bool
    violations: list[str] = field(default_factory=list)
    risk_score: float = 0.0
    policy_rule: str = "allow"

    def to_dict(self) -> dict[str, Any]:
        return {
            "tool_name": self.tool_name,
            "arguments": self.arguments,
            "allowed": self.allowed,
            "violations": self.violations,
            "risk_score": round(self.risk_score, 4),
            "policy_rule": self.policy_rule,
        }


@dataclass
class PolicyEvaluationReport:
    all_allowed: bool
    blocked_count: int
    evaluated_count: int
    max_risk_score: float
    decisions: list[ToolDecision] = field(default_factory=list)
    reason: str = "All tool calls compliant with policy"

    def to_dict(self) -> dict[str, Any]:
        return {
            "all_allowed": self.all_allowed,
            "blocked_count": self.blocked_count,
            "evaluated_count": self.evaluated_count,
            "max_risk_score": round(self.max_risk_score, 4),
            "decisions": [d.to_dict() for d in self.decisions],
            "reason": self.reason,
        }


def parse_tool_call(raw_call: dict[str, Any]) -> tuple[str, dict[str, Any]]:
    """Normalize OpenAI, Gemini, or generic tool call dicts into (name, arguments)."""
    if not isinstance(raw_call, dict):
        return "", {}

    # OpenAI format: {"id": "...", "type": "function", "function": {"name": ..., "arguments": "..."}}
    if "function" in raw_call and isinstance(raw_call["function"], dict):
        fn = raw_call["function"]
        name = str(fn.get("name", ""))
        args = fn.get("arguments", {})
    # Gemini format: {"functionCall": {"name": ..., "args": {...}}}
    elif "functionCall" in raw_call and isinstance(raw_call["functionCall"], dict):
        fn = raw_call["functionCall"]
        name = str(fn.get("name", ""))
        args = fn.get("args", {})
    # Generic format: {"name": ..., "arguments": ...} or {"tool_name": ..., "args": ...}
    else:
        name = str(raw_call.get("name") or raw_call.get("tool_name") or "")
        args = raw_call.get("arguments") if "arguments" in raw_call else raw_call.get("args", {})

    if isinstance(args, str):
        try:
            args = json.loads(args) if args.strip() else {}
        except json.JSONDecodeError:
            args = {"_raw_unparsed": args}
    if not isinstance(args, dict):
        args = {"_value": args}

    return name.strip(), args


class PolicyEngine:
    """Loads policies.yaml and validates agent tool calls before execution."""

    def __init__(
        self,
        policy_path: Path | str,
        pii_redactor: PIIRedactor | None = None,
    ) -> None:
        self.policy_path = Path(policy_path)
        self.pii_redactor = pii_redactor or PIIRedactor(presidio_enabled=False)
        self.config: dict[str, Any] = {}
        self._rate_buckets: dict[str, deque[float]] = defaultdict(deque)
        self._global_bucket: deque[float] = deque()
        self.reload()

    def reload(self) -> dict[str, Any]:
        """Load or reload rules from policies.yaml."""
        with self.policy_path.open("r", encoding="utf-8") as fh:
            loaded = yaml.safe_load(fh) or {}
        self.config = loaded
        return self.config

    def reset_rate_limits(self) -> None:
        """Clear in-memory sliding-window rate-limit counters."""
        self._rate_buckets.clear()
        self._global_bucket.clear()

    def _check_rate_limit(self, tool_name: str, tool_limit: int | None) -> str | None:
        now = time.monotonic()
        window = 60.0

        global_limit = self.config.get("global_rate_limit_per_minute")
        if isinstance(global_limit, int) and global_limit > 0:
            while self._global_bucket and (now - self._global_bucket[0]) > window:
                self._global_bucket.popleft()
            if len(self._global_bucket) >= global_limit:
                return f"Global tool-call rate limit exceeded ({global_limit}/min)"
            self._global_bucket.append(now)

        if isinstance(tool_limit, int) and tool_limit > 0:
            bucket = self._rate_buckets[tool_name]
            while bucket and (now - bucket[0]) > window:
                bucket.popleft()
            if len(bucket) >= tool_limit:
                return f"Tool '{tool_name}' rate limit exceeded ({tool_limit}/min)"
            bucket.append(now)

        return None

    @staticmethod
    def _validate_sql(sql_query: str, sql_policy: dict[str, Any]) -> list[str]:
        violations: list[str] = []
        cleaned = sql_query.strip()
        if not cleaned:
            return ["Empty SQL query is not permitted"]

        # Strip SQL comments that could disguise keywords
        comment_stripped = re.sub(r"--.*?$", " ", cleaned, flags=re.MULTILINE)
        comment_stripped = re.sub(r"/\*[\s\S]*?\*/", " ", comment_stripped)
        upper_sql = " ".join(comment_stripped.upper().split())

        # 1. Multi-statement check (semicolon followed by another statement)
        if sql_policy.get("disallow_multiple_statements", True):
            trimmed_semi = comment_stripped.strip().rstrip(";")
            if ";" in trimmed_semi:
                violations.append("Multiple chained SQL statements (';') are prohibited")

        # 2. Allowed leading statement check
        allowed_stmts = [s.upper() for s in sql_policy.get("allowed_statements", ["SELECT"])]
        first_word = upper_sql.split(" ", 1)[0] if upper_sql else ""
        if first_word not in allowed_stmts:
            violations.append(
                f"SQL statement '{first_word or 'UNKNOWN'}' is not allowed (permitted: {', '.join(allowed_stmts)})"
            )

        # 3. Blocked SQL keywords
        for kw in sql_policy.get("blocked_keywords", []):
            kw_upper = kw.upper()
            if re.search(rf"\b{re.escape(kw_upper)}\b", upper_sql):
                violations.append(f"Blocked SQL keyword detected: {kw_upper}")

        # 4. Blocked tables
        for tbl in sql_policy.get("blocked_tables", []):
            if re.search(rf"\b{re.escape(tbl)}\b", comment_stripped, re.IGNORECASE):
                violations.append(f"Access to restricted database table '{tbl}' is blocked")

        # 5. Blocked columns
        for col in sql_policy.get("blocked_columns", []):
            if re.search(rf"\b{re.escape(col)}\b", comment_stripped, re.IGNORECASE):
                violations.append(f"Querying sensitive column '{col}' is blocked by policy")

        # 6. Disallow SELECT * (or SELECT alias.*) on sensitive tables
        if re.search(r"\bSELECT\s+(?:DISTINCT\s+)?(?:[A-Z_][A-Z0-9_]*\.)?\*(?!\w)", upper_sql):
            for tbl in sql_policy.get("disallow_select_star_on_tables", []):
                if re.search(rf"\b{re.escape(tbl)}\b", comment_stripped, re.IGNORECASE):
                    violations.append(
                        f"Wildcard 'SELECT *' is prohibited on sensitive table '{tbl}'"
                    )

        return violations

    @staticmethod
    def _validate_required_and_patterns(
        args: dict[str, Any], rule: dict[str, Any]
    ) -> list[str]:
        violations: list[str] = []
        for req_field in rule.get("require_fields", []):
            if req_field not in args or args[req_field] in (None, ""):
                violations.append(f"Missing required argument '{req_field}'")

        for arg_name, pattern in (rule.get("arg_patterns") or {}).items():
            if arg_name in args and args[arg_name] is not None:
                val = str(args[arg_name])
                if not re.match(pattern, val):
                    violations.append(
                        f"Argument '{arg_name}' value '{val}' failed validation pattern {pattern}"
                    )
        return violations

    @staticmethod
    def _validate_numeric_bounds(
        args: dict[str, Any], rule: dict[str, Any]
    ) -> list[str]:
        violations: list[str] = []
        for arg_name, bounds in (rule.get("numeric_bounds") or {}).items():
            if arg_name not in args or args[arg_name] is None:
                continue
            try:
                num = float(args[arg_name])
            except (TypeError, ValueError):
                violations.append(f"Argument '{arg_name}' must be numeric")
                continue
            if not math.isfinite(num):
                violations.append(f"Argument '{arg_name}' must be a finite number")
                continue

            min_val = bounds.get("min")
            max_val = bounds.get("max")
            if min_val is not None and num < float(min_val):
                violations.append(
                    f"Argument '{arg_name}' ({num}) is below minimum allowed ({min_val})"
                )
            if max_val is not None and num > float(max_val):
                violations.append(
                    f"Argument '{arg_name}' (${num:,.2f}) exceeds policy limit (${float(max_val):,.2f})"
                )
        return violations

    def _validate_email_args(
        self, args: dict[str, Any], rule: dict[str, Any]
    ) -> list[str]:
        violations: list[str] = []
        allowed_domains = rule.get("allowed_recipient_domains")
        if allowed_domains and "to" in args:
            raw_to = str(args.get("to", "")).strip()
            parsed = [addr.strip().lower() for _name, addr in getaddresses([raw_to]) if addr.strip()]
            if not parsed:
                violations.append(f"Invalid email recipient '{raw_to}'")
            else:
                allowed_lower = {d.lower() for d in allowed_domains}
                for addr in parsed:
                    if "@" not in addr or any(ch.isspace() for ch in addr):
                        violations.append(f"Invalid email recipient '{addr}'")
                        continue
                    domain = addr.rsplit("@", 1)[-1]
                    if domain not in allowed_lower:
                        violations.append(
                            f"Outbound email to external domain '{domain}' is blocked (allowed: {', '.join(allowed_domains)})"
                        )

        if rule.get("block_pii_in_body") and "body" in args:
            body_text = str(args.get("body", ""))
            pii_report = self.pii_redactor.redact(body_text)
            if pii_report.pii_found:
                types = ", ".join(sorted({e.entity_type for e in pii_report.entities}))
                violations.append(
                    f"Outbound email body contains sensitive PII/secrets ({types}) — exfiltration blocked"
                )
        return violations

    def evaluate_tool_call(
        self,
        raw_call: dict[str, Any],
        *,
        record_rate_limit: bool = True,
    ) -> ToolDecision:
        """Validate a single tool call against policies.yaml."""
        tool_name, args = parse_tool_call(raw_call)
        tools_cfg = self.config.get("tools", {})
        default_action = str(self.config.get("default_action", "block")).lower()

        if not tool_name:
            return ToolDecision(
                tool_name="unknown",
                arguments=args,
                allowed=False,
                violations=["Missing tool/function name"],
                risk_score=0.90,
                policy_rule="missing_tool_name",
            )

        if tool_name not in tools_cfg:
            if default_action == "allow":
                return ToolDecision(
                    tool_name=tool_name,
                    arguments=args,
                    allowed=True,
                    risk_score=0.10,
                    policy_rule="default_allow",
                )
            return ToolDecision(
                tool_name=tool_name,
                arguments=args,
                allowed=False,
                violations=[
                    f"Tool '{tool_name}' is not in the allowlist (default_action=block)"
                ],
                risk_score=0.92,
                policy_rule="default_block",
            )

        rule = tools_cfg[tool_name] or {}
        if not rule.get("allowed", False):
            deny_reason = rule.get(
                "deny_reason", f"Tool '{tool_name}' is explicitly blocked by policy"
            )
            return ToolDecision(
                tool_name=tool_name,
                arguments=args,
                allowed=False,
                violations=[deny_reason],
                risk_score=0.96,
                policy_rule=f"tool_denied:{tool_name}",
            )

        violations: list[str] = []

        if record_rate_limit:
            rl_err = self._check_rate_limit(tool_name, rule.get("rate_limit_per_minute"))
            if rl_err:
                violations.append(rl_err)

        violations.extend(self._validate_required_and_patterns(args, rule))
        violations.extend(self._validate_numeric_bounds(args, rule))

        sql_policy = rule.get("sql_policy")
        if sql_policy:
            sql_text = str(args.get("sql_query") or args.get("query") or "")
            violations.extend(self._validate_sql(sql_text, sql_policy))

        violations.extend(self._validate_email_args(args, rule))

        if violations:
            return ToolDecision(
                tool_name=tool_name,
                arguments=args,
                allowed=False,
                violations=violations,
                risk_score=0.91 if len(violations) == 1 else 0.96,
                policy_rule=f"policy_violation:{tool_name}",
            )

        return ToolDecision(
            tool_name=tool_name,
            arguments=args,
            allowed=True,
            violations=[],
            risk_score=0.05,
            policy_rule=f"allowed:{tool_name}",
        )

    def evaluate_tool_calls(
        self,
        raw_calls: list[dict[str, Any]],
        *,
        record_rate_limit: bool = True,
    ) -> PolicyEvaluationReport:
        """Evaluate a list of tool calls generated by an LLM."""
        if not raw_calls:
            return PolicyEvaluationReport(
                all_allowed=True,
                blocked_count=0,
                evaluated_count=0,
                max_risk_score=0.0,
                decisions=[],
            )

        decisions = [
            self.evaluate_tool_call(call, record_rate_limit=record_rate_limit)
            for call in raw_calls
        ]
        blocked = [d for d in decisions if not d.allowed]
        max_risk = max((d.risk_score for d in decisions), default=0.0)

        if blocked:
            summary_parts = [
                f"{d.tool_name}: {'; '.join(d.violations)}" for d in blocked
            ]
            reason = "Tool-call policy violation — " + " | ".join(summary_parts)
        else:
            reason = f"All {len(decisions)} tool call(s) approved by policy"

        return PolicyEvaluationReport(
            all_allowed=len(blocked) == 0,
            blocked_count=len(blocked),
            evaluated_count=len(decisions),
            max_risk_score=max_risk,
            decisions=decisions,
            reason=reason,
        )
