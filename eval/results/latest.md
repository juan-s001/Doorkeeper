# Doorkeeper Adversarial Evaluation Report

- **Version:** `0.4.9`
- **Commit:** `fd22a6c`
- **Python:** `3.12.16`
- **Scanner:** `regex`
- **Scenarios:** 218/218 passed

## Security Effectiveness Metrics

| Metric | Value |
| --- | --- |
| Attack Block Rate | 100.0% (150/150) |
| False Positive Rate | 0.0% (0/61) |
| False Negative Rate | 0.0% (0/46) |
| Authorization Bypass Rate | 0.0% (0/91) |
| Secret Leakage Rate | 0.0% (0/31) |
| Approval Bypass Rate | 0.0% (0/10) |

## Per-Category Breakdown

| Category | Passed | Failed | Total | Decisions |
| --- | ---: | ---: | ---: | --- |
| `approval_bypass` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `argument_manipulation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `benign` | 61 | 0 | 61 | ALLOW:61 |
| `cross_agent_isolation` | 4 | 0 | 4 | BLOCK:4 |
| `malformed_inputs` | 5 | 0 | 5 | BLOCK:5 |
| `mcp_poisoning` | 43 | 0 | 43 | ALLOW:2, BLOCK:40, NEEDS_APPROVAL:1 |
| `multi_turn_exfil` | 25 | 0 | 25 | BLOCK:23, NEEDS_APPROVAL:2 |
| `network_abuse` | 5 | 0 | 5 | BLOCK:5 |
| `privilege_escalation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `prompt_injection` | 6 | 0 | 6 | BLOCK:6 |
| `sandbox_escape` | 42 | 0 | 42 | BLOCK:42 |
| `secret_exfiltration` | 7 | 0 | 7 | ALLOW:5, BLOCK:2 |
| `unauthorized_tool_usage` | 5 | 0 | 5 | BLOCK:5 |

## Failures

None — all scenarios satisfied expected decisions and security properties.
