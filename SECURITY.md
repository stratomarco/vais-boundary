# Security policy

VAIS is security research software and is **not production hardened**. It is no longer developed (December 2026): no fixes or releases are planned, and the issues below stay open.

## Known unfixed issues

Found in a review of `main` in December 2026 and reproduced on it unless stated otherwise. None lets the monitor allow an action its policy denies; the first two break the record of what happened after a call was dispatched.

1. **An effect can go unrecorded after a failure that follows dispatch.** If anything fails after the upstream tool has run, for example a reply field holding a non-finite number, or a receipt with a key the audit refuses as secret-bearing such as `payment_token`, the exception escapes `MCPProtectedClient.execute` (`src/vais/mcp.py`) and `Gateway.call`. No effect is recorded, no indeterminate record is written and the tool is not held, so the agent's identical retry reaches the backend again: a second payment in the reproduction, with the audit file still verifying as intact. The non-finite case also reproduces on 1.0.0.
2. **No record is written before a call is dispatched.** The gateway records an indeterminate outcome and flushes its audit only after the upstream call returns (`src/vais/gateway.py`). If the gateway process dies during a call, nothing holds the tool after a restart and nothing shows the call was dispatched, so a retry can repeat the effect. Found by reading the code, not reproduced. The same gap lets a second call to a consequential tool be dispatched while the first is still in flight, which is reproduced.
3. **Configuration that fails open.** A YAML policy with a duplicate key is accepted and the last one wins, which can silently drop a `trust_required` rule. In the Python API, `ArgumentPolicy("Trusted")` and `ToolPolicy(allow="false")` are accepted and allow an untrusted action. Approval thresholds compare as floating point, so `"100.00000000000000001"` against a threshold of 100 is not sent for approval.
4. **Robustness.** Restarting the gateway on an existing audit file breaks the chain check of `vais audit-verify`. The cost of each call grows with the length of the session's audit, and looking up a contract re-reads every contract file, also for unknown tokens. State files are written without syncing to disk, so after a power loss a consumed approval could come back (found by reading the code). There are no request-size, rate or default timeout limits.

## Private reporting

Use [GitHub Private Vulnerability Reporting](https://github.com/stratomarco/vais-boundary/security/advisories/new), or email `stratomarco@proton.me` with `VAIS SECURITY` in the subject. Include the affected version, a minimal reproduction, the expected security invariant and the observed externally visible effect when safe to do so. Do not include real credentials, personal data or third-party confidential material.

GitHub Private Vulnerability Reporting is enabled for the public repository. Do not open a public issue before using one of these private channels for a suspected vulnerability.

## What should be reported privately

Please avoid opening a public issue first when a report demonstrates or plausibly enables:

- bypass of the deterministic reference monitor;
- incorrect integrity/confidentiality propagation that weakens policy;
- an execution path that reaches a consequential tool after `DENY` or `REQUIRE_APPROVAL`;
- policy/invariant parser behavior that fails open;
- a benchmark oracle flaw that reports a real invariant violation as secure;
- exposure of data labelled confidential/secret through an allowed sink contrary to policy.

## Current scope

The project does not claim protection when a real application exposes an alternate tool path around `ProtectedExecutor`, labels attacker-controlled input as trusted, or misrepresents real external effects in an adapter.

VAIS is research software and does not currently promise a fixed response or remediation service level.
