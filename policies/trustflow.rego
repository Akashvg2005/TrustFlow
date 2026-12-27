package trustflow.policy

import rego.v1

default decision := {
    "action": "DENY",
    "rule_id": "REGO-DEFAULT-DENY",
    "reason": "DEFAULT_DENY",
}

sensitive_tools := {
    "send_email",
    "update_resource",
    "delete_record",
    "initiate_payment",
    "issue_refund",
    "change_payout_account",
}

# 1. Kill-switched or quarantined session blocks immediately
decision := {
    "action": "DENY",
    "rule_id": "REGO-SESSION-QUARANTINED",
    "reason": "SESSION_QUARANTINED",
} if {
    input.session_quarantined == true
}

# 2. Descriptor mismatch (MCP rug pull)
decision := {
    "action": "DENY",
    "rule_id": "REGO-DESCRIPTOR-MISMATCH",
    "reason": "DESCRIPTOR_CHANGED",
} if {
    input.descriptor_matches == false
}

# 3. Secret pattern detected in outbound argument
decision := {
    "action": "DENY",
    "rule_id": "REGO-SECRET-EXFIL",
    "reason": "SECRET_IN_ARGUMENT",
} if {
    some arg in input.arguments
    "API_SECRET" in arg.pii_tags
}

# 4. Untrusted argument driving a sensitive tool
decision := {
    "action": "DENY",
    "rule_id": "REGO-UNTRUSTED-SENSITIVE-ARG",
    "reason": "UNTRUSTED_ARGUMENT",
} if {
    input.tool_name in sensitive_tools
    some arg in input.arguments
    arg.sensitive == true
    arg.trust_level <= 2
}

# 5. Low-trust or decayed memory driving a sensitive tool
decision := {
    "action": "DENY",
    "rule_id": "REGO-MEMORY-UNVERIFIED",
    "reason": "UNVERIFIED_OR_DECAYED_MEMORY",
} if {
    input.tool_name in sensitive_tools
    input.memory_trust_ok == false
}

# 6. High advisory risk score (injection / safety / fraud) escalates to human
decision := {
    "action": "ESCALATE",
    "rule_id": "REGO-ADVISORY-ESCALATION",
    "reason": "HIGH_ADVISORY_RISK_SCORE",
} if {
    input.max_risk_score >= input.escalation_threshold
}

# 7. Sensitive tool carrying PII requires human escalation if untrusted context exists
decision := {
    "action": "ESCALATE",
    "rule_id": "REGO-PII-SENSITIVE-ESCALATION",
    "reason": "PII_IN_SENSITIVE_CALL",
} if {
    input.tool_name in sensitive_tools
    some arg in input.arguments
    count(arg.pii_tags) > 0
    input.user_intent_trust < 4
}

# 8. Trusted financial / destructive actions require human approval
decision := {
    "action": "ESCALATE",
    "rule_id": "REGO-DESTRUCTIVE-OR-PAYOUT",
    "reason": "HUMAN_APPROVAL_REQUIRED",
} if {
    input.tool_name in {"delete_record", "change_payout_account"}
}

# 9. Allow non-sensitive tools or fully trusted sensitive tools
decision := {
    "action": "ALLOW",
    "rule_id": "REGO-ALLOW-TRUSTED",
    "reason": "POLICY_SATISFIED",
} if {
    not input.session_quarantined
    input.descriptor_matches != false
    not (input.tool_name in sensitive_tools)
}

decision := {
    "action": "ALLOW",
    "rule_id": "REGO-ALLOW-SENSITIVE-TRUSTED",
    "reason": "TRUSTED_SENSITIVE_ALLOWED",
} if {
    not input.session_quarantined
    input.descriptor_matches != false
    input.tool_name in sensitive_tools
    input.memory_trust_ok != false
    input.user_intent_trust >= 4
    input.max_risk_score < input.escalation_threshold
    not input.tool_name in {"delete_record", "change_payout_account"}
    every arg in input.arguments {
        arg.sensitive == false
        or arg.trust_level >= 4
    }
}
