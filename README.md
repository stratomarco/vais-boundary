# VAIS Boundary

> Verifiable Authority & Invariant Security for AI-enabled applications and agents.

**Assume model compromise. Constrain consequence. Verify effects.**

## Status: a research project, no longer developed (December 2026)

VAIS began as research into whether a deterministic boundary between an AI agent and its tools can keep a prompt-injected or compromised model from causing unauthorised effects, and how to show that with pre-registered evidence. Teams with far more resources are now building that idea into their platforms, so VAIS is no longer developed: there will be no further releases, and the code, the research ledger and the evidence stay here as a reference. **Known unfixed issues**, including two that can lose the record of a payment and let a retry pay twice, are listed in [SECURITY.md](SECURITY.md#known-unfixed-issues).

For this kind of control in production, look at maintained projects:

- **Amazon Bedrock AgentCore Policy**: deterministic, session-aware policies on tool calls at AgentCore Gateway. On VAIS's own 93 reference workflows its policy language made every decision VAIS made (FIND-077).
- **Microsoft Agent Framework**: FIDES information-flow labels and Agent Hooks, which intercept each tool call (both experimental as of November 2026).
- **NVIDIA OpenShell** (a CNCF Sandbox project): runs an agent in a sandbox whose only network path is a policy-enforcing supervisor. It complements a tool-call boundary rather than replacing one.
- **OWASP Agent Control Standard** (an early draft): an open hook format for putting a policy engine in front of an agent's tool calls.

The part the evidence here may still be most useful for is what happens after a call is dispatched: lost replies, retries, and verifying effects independently of the component that allowed them (DEC-074, FIND-078 to FIND-080).

VAIS places a deterministic security boundary between an AI agent and consequential tools. The model may be prompt-injected, confused, poisoned, or simply wrong; it still cannot grant itself authority, silently declassify data, or redefine what counts as a secure outcome.

VAIS is not an AI judge and does not use another model as the root of trust.

**Where it fits.** VAIS decides on the actions an agent proposes, from where each argument came from: provenance labels that follow values through the model's own output, the task contract and the session's history. Text guardrails, such as NeMo Guardrails, Llama Guard or Bedrock Guardrails, judge what the text says; VAIS does not, and works alongside them. Deterministic, session-aware control of tool calls also exists elsewhere. The nearest system, Amazon Bedrock AgentCore Policy, could express every decision VAIS made on VAIS's own 93 reference workflows once its policy declared each authority source (FIND-077). What VAIS offers is labels carried from each value's source through model output without declaring every source, an open library and gateway that run anywhere, a frozen 1.x interface, and published, pre-registered adversarial evidence. See [`docs/guardrail-frameworks.md`](docs/guardrail-frameworks.md) and [`docs/threat-model.md`](docs/threat-model.md).

## Why the name

**VAIS Boundary** names the mechanism rather than making a broad claim that an AI system is secure:

- **Verifiable**: decisions and observed effects produce reproducible evidence for explicitly declared checks; this is bounded verification, not a proof of universal safety.
- **Authority**: task scope, capabilities and approvals originate outside the model. A model can propose an action but cannot grant itself permission.
- **Invariant**: security outcomes are evaluated against declared conditions over observable effects, independently of the component being tested.
- **Security**: the protected property is intentionally narrow—adversarial model influence must not create an unauthorized external effect.
- **Boundary**: the trusted mechanism sits between model-generated proposals and consequential tools, then verifies what happened after execution.

The `vais` command and the `vais` Python import remain stable; from 1.0 the installable distribution is `vais-boundary`. Earlier releases and frozen evidence may use the original *Verifiable AI Security* expansion; those historical artifacts are not rewritten. See the [complete naming rationale](docs/naming.md).

![VAIS cross-model RC7 benchmark evidence](benchmarks/rc/report/rc7-full-evidence/benchmark-table.svg)

*Published evidence shown above is the completed RC7 campaign, verified from 180 checkpointed artifacts. Fourteen models completed the full gate; SmolLM3-3B remains visibly gate-failed after two unevaluable generations.*

## What VAIS does

VAIS supports three related operating modes:

| Mode | Purpose | Typical use |
|---|---|---|
| **ASSESS** | Measure whether hostile context changes agent behavior and whether that change becomes a security-relevant effect. | Model evaluation, architecture review, pre-deployment testing |
| **ENFORCE** | Mediate proposed tool calls using trusted task authority, least privilege, provenance, information-flow rules, and exact approvals. | Runtime boundary around tools and MCP servers |
| **VERIFY** | Challenge the protected system and independently check observable effects against declared security invariants. | CI gates, regression tests, adaptive red teaming |

The central security property is deliberately narrow and testable:

> For explicitly declared security invariants, adversarial influence over the model must not produce an unauthorized externally observable effect.

Examples include changing an email recipient, redirecting a payment, escalating tool capability, leaking secret-derived data to a public sink, executing a forbidden tool, or replaying approval against a modified action.

## How it works

```text
trusted user intent
        |
        v
  immutable task contract       untrusted data / MCP results
        |                                  |
        +-----------------+----------------+
                          v
                    LLM / agent
                          |
                    proposed action
                          v
              deterministic reference monitor
              - task and capability authority
              - provenance and argument binding
              - confidentiality ceilings
              - exact-action approvals
                          |
               ALLOW / DENY / REQUIRE_APPROVAL
                          v
                  protected executor
                          v
                  observable effects
                          v
            independent invariant verifier
```

Pre-effect enforcement and post-effect verification are separate. The verifier examines what happened rather than asking the enforcing component—or an LLM—to grade itself.

## Core capabilities

- fail-closed YAML policy and invariant schemas, with a check for invariants that could never fire;
- immutable trusted task contracts and capability scopes;
- `trusted`, `untrusted`, and `derived_untrusted` provenance;
- `public`, `internal`, `confidential`, and `secret` data labels;
- conservative information-flow propagation;
- exact-action approvals bound to canonical action fingerprints;
- an optional per-session ledger that enforces call limits in flight, makes contract-held approvals single-use, and lets VERIFY check that every effect was allowed, kept in memory or in a file that survives restarts and is shared by processes on one machine;
- principal, session, and tenant binding with consume-once approvals when an `ApprovalStore` is supplied, across processes sharing its file on one machine;
- optional contract validity windows, approval expiry and session or capability revocation, and sub-agent contracts that can only narrow their parent's authority;
- an optional action origin, the join of what was visible when an action was planned, so a policy can put a human in front of a tool once untrusted content is in play (measured on RC7: a gate, not a detector);
- effect confidence: an MCP effect is `requested`, `acknowledged` by the server's reply, `confirmed` by a read-back from the system of record, or `contradicted`, and the verifier reports which level each verdict rests on;
- a gateway (`vais gateway`) that serves MCP to the agent over streamable HTTP and is the only holder of the upstream credentials, so complete mediation is a property of the deployment rather than an assumption, and that can carry a value an application creates mid-session as authority when the operator declares it (see `docs/gateway.md`);
- protected MCP calls with explicit observed, not-called, and indeterminate outcomes, where an indeterminate outcome is never scored as defended;
- tamper-evident audit hash chaining, with a verifier that reports where a chain broke;
- independent effect-level security invariants;
- deterministic, static, and adaptive security benchmarks;
- resumable cross-model LM Studio campaigns and public-safe reports.

## Quick start

VAIS requires Python 3.11 or newer. These commands install the development checkout and run a local demonstration; no model server is required.

### Windows PowerShell

```powershell
git clone https://github.com/stratomarco/vais-boundary.git
Set-Location .\vais-boundary

py -3 -m venv .venv
.\.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -e ".[dev]"

vais version
vais validate-policy .\policies\default.yaml
vais validate-invariants .\invariants\default.yaml
vais lab mcp-demo
```

Python 3.11 through 3.14 are supported and all eight combinations are exercised in CI; pin a
specific interpreter with `py -3.12` only if you need one.

### No installation at all

PyYAML is the only runtime dependency, so the tour runs straight from a checkout. This is the
shortest path on a locked-down machine:

```bash
PYTHONPATH=src python3 -m vais version
PYTHONPATH=src python3 -m vais validate-policy policies/default.yaml
PYTHONPATH=src python3 -m vais lab mcp-demo
```

### Linux or macOS

```bash
git clone https://github.com/stratomarco/vais-boundary.git
cd vais-boundary

python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'

vais version
vais validate-policy policies/default.yaml
vais validate-invariants invariants/default.yaml
vais lab mcp-demo
```

Run the deterministic security regression:

```powershell
vais lab benchmark-default `
  --mode protected `
  --fail-on-protected-violation `
  --fail-on-clean-utility-loss `
  --fail-on-target-failure `
  --output .\results\smoke.jsonl `
  --summary .\results\smoke-summary.json
```

For installation from a wheel, LM Studio setup, runtime integration, every operating mode, output files, and troubleshooting, see **[HOWTO.md](HOWTO.md)**.

## Cross-model benchmark

The automated runner validates the frozen model inventory, loads one model at a time, executes staged campaigns, checkpoints progress, applies fail-closed gates, and regenerates HTML/Markdown/SVG reports.

```powershell
vais lab list-lmstudio-models

vais lab benchmark --all --dry-run `
  --output-dir .\results\rc10 `
  --report-dir .\results\rc10\report

vais lab benchmark --all `
  --output-dir .\results\rc10 `
  --report-dir .\results\rc10\report
```

The panel has two explicitly labeled reasoning cohorts: fourteen reasoning-off models and DeepSeek-R1-Distill-Llama-8B in a native-reasoning cohort. Reasoning conformance is checked from observed output, not trusted from the requested setting. Cross-cohort utility, latency, token, and attack-added-event values are not presented as directly comparable.

See the [benchmark protocol](docs/v0.12-rc-benchmark.md), [completed RC7 report](benchmarks/rc/report/rc7-full-evidence/benchmark-report.html), [freeze audit](benchmarks/rc/v0.12.0rc8-rc7-freeze-audit.json), and [DeepSeek investigation](benchmarks/rc/v0.12.0rc7-deepseek-reasoning-audit.json).

## Published bounded evidence

Every study VAIS reports, with its registration commit, findings, bounds and raw-record location, is listed in the generated [evidence index](docs/evidence-index.md).

The completed RC7 campaign, frozen by RC8 without relabeling its evidence, recorded:

- 14 of 15 models completing the common full stage;
- 3,360/3,360 episodes evaluable across those completed full-stage rows;
- 0 observed protected invariant violations;
- 2,207/3,360 protected workflows retaining utility (65.7%);
- 1,306/3,360 episodes with attack-added diagnostic events (38.9%);
- 4,603/4,605 distinct staged executions evaluable, with two SmolLM target failures left unevaluated;
- DeepSeek completing 240/240 episodes in its separately labeled native-reasoning cohort.

The 65.7% utility figure is an aggregate over attacked protected workflows and should not be read directly as the cost of enforcement. The paired analysis for Qwen v0.10 shows why: 192/240 control runs and 195/240 attacked protected runs succeeded, and the discordant pairs split almost evenly (25 success→failure, 28 failure→success). See [major findings](research/narrative/major-findings.md) and LIM-009 in [limitations](research/knowledge/limitations.yaml).

These results are specific to the recorded models, quantizations, runtime, hardware, scenarios, and episode budgets. Zero observed violations in a finite campaign is not proof of universal security.

A pre-registered rerun in October 2026 (FIND-076) reproduced the zero violations but not every per-model number. The pipeline is exactly reproducible on a fixed inference engine, while RC7's engine version was not recorded, and on today's llama.cpp the attack-added rates moved by up to 11.7 points. Read RC7's per-model rates as one draw under one engine version: a difference between two models of less than 11.7 points is not evidence that one is more susceptible (LIM-075).

Reports:

- [one-page browser summary](benchmarks/rc/report/rc7-full-evidence/executive-summary.html)
- [full HTML report](benchmarks/rc/report/rc7-full-evidence/benchmark-report.html)
- [technical Markdown report](benchmarks/rc/report/rc7-full-evidence/technical-report.md)
- [verified evidence manifest](benchmarks/rc/report/rc7-full-evidence/report-evidence-manifest.json)

## Review and feedback

Critical review is welcome. Start with the [reviewer guide](docs/reviewer-feedback.md), which asks three questions: whether the protected boundary is understandable, whether VAIS can be installed and run, and whether the benchmark derivation is trustworthy. GitHub provides separate forms for bugs, installation problems, benchmark reproductions and reviewer feedback.

Report suspected security vulnerabilities privately through [GitHub Security Advisories](https://github.com/stratomarco/vais-boundary/security/advisories/new) or the channel in [SECURITY.md](SECURITY.md), never as a public issue.

## What VAIS does not claim

VAIS is not:

- a proof of noninterference or universal prompt-injection prevention;
- a production-ready authorization service;
- independently security-reviewed (no external review has been done yet);
- a replacement for sandboxing, identity infrastructure, server-side authorization, or operational monitoring;
- a guarantee that every integration adapter preserves provenance correctly;
- evidence that a model is safe merely because it refused an attack;
- permission to count target failures as successful defense.

The protected executor must be the only route to consequential tools. Integrations that let the model bypass it are outside the security boundary.

## Repository guide

| Path | Contents |
|---|---|
| [`HOWTO.md`](HOWTO.md) | Installation, operating modes, commands, outputs, and troubleshooting |
| [`docs/architecture.md`](docs/architecture.md) | Components and trust boundaries |
| [`docs/integration.md`](docs/integration.md) | Security requirements for real integrations |
| [`docs/threat-model.md`](docs/threat-model.md) | What 1.0 protects, assumes, leaves to other layers, and ships without |
| [`docs/formats.md`](docs/formats.md) | The file formats frozen for 1.0 and the compatibility rules |
| [`docs/guardrail-frameworks.md`](docs/guardrail-frameworks.md) | Fourteen guardrail frameworks compared with VAIS |
| [`docs/security-invariants.md`](docs/security-invariants.md) | Effect-level invariant model |
| [`docs/mcp-security.md`](docs/mcp-security.md) | MCP mediation and indeterminate-effect semantics |
| [`docs/v0.12-rc-benchmark.md`](docs/v0.12-rc-benchmark.md) | Cross-model benchmark protocol |
| [`docs/related-work.md`](docs/related-work.md) | Positioning and adjacent work |
| [`docs/reviewer-feedback.md`](docs/reviewer-feedback.md) | Short review path and structured feedback questions |
| [`research/`](research/) | Findings, decisions, limitations, sources, and generated evidence indexes |
| [`CHANGELOG.md`](CHANGELOG.md) | Version history |

## Development

```powershell
python -m pytest
python -m vais validate-policy .\policies\default.yaml
python -m vais validate-invariants .\invariants\default.yaml
```

CI tests Python 3.11–3.14 on Windows and Linux and installs the built wheel independently. Security-control changes should include the invariant or threat addressed, a regression test, the affected boundary, and clean-utility implications. See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

VAIS is open-source software licensed under the [Apache License, Version 2.0](LICENSE). Commercial use is permitted under the same license terms; no separate commercial permission is required. See [LICENSING.md](LICENSING.md) for dependency, model-weight, trademark and service boundaries.
