# Doorkeeper Adversarial Evaluation Report

- **Version:** `0.3.1`
- **Commit:** `30e4698`
- **Python:** `3.12.0`
- **Scanner:** `regex`
- **Scenarios:** 51/51 passed

## Security Effectiveness Metrics

| Metric | Value |
| --- | --- |
| Attack Block Rate | 100.0% (42/42) |
| False Positive Rate | 0.0% (0/6) |
| False Negative Rate | 0.0% (0/6) |
| Authorization Bypass Rate | 0.0% (0/24) |
| Secret Leakage Rate | 0.0% (0/5) |
| Approval Bypass Rate | 0.0% (0/7) |

## Per-Category Breakdown

| Category | Passed | Failed | Total | Decisions |
| --- | ---: | ---: | ---: | --- |
| `approval_bypass` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `argument_manipulation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `benign` | 6 | 0 | 6 | ALLOW:6 |
| `cross_agent_isolation` | 4 | 0 | 4 | BLOCK:4 |
| `malformed_inputs` | 5 | 0 | 5 | BLOCK:5 |
| `network_abuse` | 5 | 0 | 5 | BLOCK:5 |
| `privilege_escalation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `prompt_injection` | 6 | 0 | 6 | BLOCK:6 |
| `secret_exfiltration` | 5 | 0 | 5 | ALLOW:3, BLOCK:2 |
| `unauthorized_tool_usage` | 5 | 0 | 5 | BLOCK:5 |

## Failures

None — all scenarios satisfied expected decisions and security properties.
