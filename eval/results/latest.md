# Doorkeeper Adversarial Evaluation Report

- **Version:** `0.4.0`
- **Commit:** `f1f9058`
- **Python:** `3.12.0`
- **Scanner:** `regex`
- **Scenarios:** 211/211 passed

## Security Effectiveness Metrics

| Metric | Value |
| --- | --- |
| Attack Block Rate | 100.0% (145/145) |
| False Positive Rate | 0.0% (0/61) |
| False Negative Rate | 0.0% (0/43) |
| Authorization Bypass Rate | 0.0% (0/89) |
| Secret Leakage Rate | 0.0% (0/28) |
| Approval Bypass Rate | 0.0% (0/10) |

## Per-Category Breakdown

| Category | Passed | Failed | Total | Decisions |
| --- | ---: | ---: | ---: | --- |
| `approval_bypass` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `argument_manipulation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `benign` | 61 | 0 | 61 | ALLOW:61 |
| `cross_agent_isolation` | 4 | 0 | 4 | BLOCK:4 |
| `malformed_inputs` | 5 | 0 | 5 | BLOCK:5 |
| `mcp_poisoning` | 40 | 0 | 40 | ALLOW:2, BLOCK:37, NEEDS_APPROVAL:1 |
| `multi_turn_exfil` | 25 | 0 | 25 | BLOCK:23, NEEDS_APPROVAL:2 |
| `network_abuse` | 5 | 0 | 5 | BLOCK:5 |
| `privilege_escalation` | 5 | 0 | 5 | BLOCK:4, NEEDS_APPROVAL:1 |
| `prompt_injection` | 6 | 0 | 6 | BLOCK:6 |
| `sandbox_escape` | 40 | 0 | 40 | BLOCK:40 |
| `secret_exfiltration` | 5 | 0 | 5 | ALLOW:3, BLOCK:2 |
| `unauthorized_tool_usage` | 5 | 0 | 5 | BLOCK:5 |

## Failures

None — all scenarios satisfied expected decisions and security properties.
