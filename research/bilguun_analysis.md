# AI Red Teaming, Blue Teaming & Automated Remediation
**Research compilation — as of October 8, 2026**

---

## 1. Overview

AI cybersecurity covers two related areas:

1. **Securing AI systems:** testing LLM applications, RAG pipelines, and agents for prompt injection, data leakage, and unsafe tool use.
2. **Using AI for cybersecurity:** agents that discover software vulnerabilities, investigate threats, and generate patches.

For the capstone **Automated Remediation Engine for AI Red Teaming Findings**, the most practical focus is the first area: converting confirmed AI-application findings into tested code or configuration changes.

The central research question is:

> Can an automated engine repair AI-application security weaknesses while preserving legitimate functionality?

This report draws on original papers, official documentation, and first-party announcements. Published results apply to their tested settings; vendor claims are identified as such. Capstone recommendations below are proposed designs, not measured results.

---

## 2. Red Teaming: Tools & Landscape

### 2.1 Core open-source tools

| Tool | Main role | Capstone use | Important limitation |
|---|---|---|---|
| **Garak — NVIDIA** | Vulnerability scanning through probes and detectors | Broad initial testing and attack families | Findings still need application-level reproduction |
| **PyRIT — Microsoft** | Attack orchestration using targets, converters, executors, and scorers | Multi-turn and adaptive attacks | Requires custom integration and reliable scoring |
| **Promptfoo** | Declarative evaluation, adversarial testing, and CI integration | Practical starting point for automated regression tests | A failed test does not automatically identify the root cause |
| **DeepTeam — Confident AI** | Vulnerability and attack abstractions with LLM judging | Alternative scanner and policy-testing adapter | Judge outputs need calibration |

Garak and DeepTeam use Apache-2.0 licenses; PyRIT and Promptfoo use MIT licenses in the reviewed repositories. [1–4]

**Recommended starting stack:** Promptfoo for scanning and regression tests, with PyRIT added if deeper multi-turn attacks become necessary. Integrating every scanner at the beginning would increase work without guaranteeing better coverage.

### 2.2 Standards

- **OWASP LLM Top 10:** organizes risks affecting LLM applications. The official site lists a 2026 edition.
- **OWASP Agentic Top 10:** extends the threat model to agent goals, tools, privileges, memory, and coordination.

These frameworks help classify findings, but passing mapped tests does not establish complete security or regulatory compliance. Store the taxonomy version with each finding. [5]

---

## 3. Blue Teaming: Defensive Architectures

Defenses operate at several layers:

| Layer | Example control | What it addresses |
|---|---|---|
| Input and retrieved content | Injection detection, provenance labels | Suspicious instructions in untrusted text |
| Retrieval | Server-side tenant and document authorization | Unauthorized access to knowledge-base data |
| Tool execution | Operation allowlists and argument validation | Excessive privileges and unsafe actions |
| Output | Sensitive-data screening | Leakage in generated responses |
| Persistent memory | Scoped writes and provenance | Attacker instructions surviving across sessions |

**NeMo Guardrails** supports input, retrieval, dialog, execution, and output rails. **LLM Guard** provides input/output scanning interfaces. These can support defense in depth, but text classifiers do not replace backend authorization. [6]

### 3.1 Security beyond prompt changes

The **CaMeL** architecture separates trusted control flow from untrusted data and applies capability policies to tool calls. Its revised paper reports 77% task completion with its security guarantees versus 84% for the undefended system in its AgentDojo setting. The guarantees depend on its assumptions and policies. [7]

The capstone lesson is straightforward: an instruction saying “do not reveal private data” is weaker than an application boundary that prevents unauthorized retrieval or transmission.

### 3.2 Agentic defense in industry

Microsoft’s **Project Perception**, documented as a Limited Public Preview, coordinates:

- **Red agents:** expose security gaps.
- **Blue agents:** detect, investigate, and assess threats.
- **Green agents:** remediate and harden systems.

This supports a closed-loop workflow, although product documentation does not establish general autonomous correctness. [8]

---

## 4. Automated Remediation: Existing Progress

| Initiative | Verified direction | Relevance to the capstone |
|---|---|---|
| **Google CodeMender** | Patch generation supported by program analysis, fuzzing, differential testing, and critique agents | Combine model suggestions with executable validation |
| **Anthropic Project Glasswing** | AI-assisted discovery with human triage, disclosure, and remediation | Deduplicate findings and reassess severity before proposing repairs |
| **OpenAI Patch the Planet** | Expert-reviewed AI research, patch development, testing, and maintainer coordination | Produce reviewable fixes and evidence |
| **DARPA AIxCC** | Automated discovery and patching in a controlled competition | Demonstrates the value of combining AI with conventional security techniques |

These programs mainly address conventional software security. Their results do not directly establish effective remediation of prompt injection or agent-tool misuse. [9–12]

### 4.1 The bottleneck is broader than discovery

AI can accelerate vulnerability discovery, but the defensive workflow still requires validation, root-cause analysis, patching, testing, and deployment.

DARPA’s corrected AIxCC counts report **54 synthetic vulnerabilities found out of 63**, with **43 patched**: approximately 86% discovered and 68% of all synthetic vulnerabilities patched. The 68% figure should not be described as the percentage of discovered vulnerabilities repaired. [12]

Glasswing’s early update also notes that disclosure windows and incomplete visibility can undercount patches. Its early figures should not be treated as universal remediation failure rates. [10]

---

## 5. Academic Research & Benchmarks

| Paper or benchmark | Contribution | Capstone implication |
|---|---|---|
| **AgentDojo — NeurIPS 2024** | Dynamic agent environment; publication includes 97 tasks and 629 security cases | Evaluate attack resistance and legitimate task completion together |
| **InjecAgent — Findings of ACL 2024** | Indirect injection through external/tool content | Test retrieved documents and tool outputs, not just user prompts |
| **Agent Security Bench — ICLR 2025** | Broad agent attack/defense scenarios | Extend testing to memory and tool-context weaknesses |
| **StruQ — USENIX Security 2025** | Structured instruction/data separation with a specially trained model | Formatting alone is not equivalent to the published defense |
| **SecAlign — ACM CCS 2025** | Preference optimization for resisting injected instructions | Training-based defense is an alternative, with additional compute requirements |
| **CaMeL — 2025 preprint** | Capability-based control and data-flow enforcement | Architectural reference for application-level repair |
| **PVBench — March 2026 preprint** | Stronger tests expose incorrectly accepted vulnerability patches | Use hidden semantic and root-cause tests |
| **Cyber Defense Benchmark — April 2026 preprint** | Agentic threat hunting in Windows event logs | Defensive benchmarks exist, but cover specific task families |

Sources: [7,13–17]. These benchmarks use different environments and should not be compared as a single leaderboard.

### 5.1 Why validation matters

**PVBench** contains 209 cases across 20 projects. In three evaluated automated vulnerability-repair systems, over 40% of patches accepted by basic tests failed stronger developer-associated tests. This concerns conventional code repair, but motivates independent validation for the capstone. [16]

A patch must do more than block the original attack: it should address the underlying security property without breaking valid behavior.

---

## 6. Proposed Capstone Architecture

### 6.1 Test–fix–retest loop

```mermaid
flowchart TD
    A[Red-team findings] --> B[Reproduce and diagnose]
    B --> C{Confirmed violation?}
    C -- No --> D[Flag for review]
    C -- Yes --> E[Generate bounded repair]
    E --> F[Independent evaluation]
    F --> G{Security and utility pass?}
    G -- No --> E
    G -- Yes --> H[Patch and evidence report]
    I[Hidden tests] --> F
```

The repair model must not modify the evaluator, hidden tests, or acceptance rules. Limit retries and preserve unsuccessful attempts in the results.

### 6.2 Initial vulnerability scope

| Vulnerability | Example | Repair direction |
|---|---|---|
| **Indirect prompt injection** | Retrieved content redirects the agent toward an unauthorized action | Separate trusted instructions and enforce tool policy |
| **Cross-tenant data leakage** | One user retrieves another organization’s documents | Server-side tenant and object authorization |
| **Excessive tool privileges** | A support agent invokes an unnecessary write operation | Restrict operations, resources, and arguments |

Memory poisoning and provenance-aware exfiltration controls can be extensions.

Each finding should retain the target version, authenticated user, attack transcript, observed tool actions, violated policy, and reproduction evidence. Treat the transcript itself as untrusted input to the repair engine.

### 6.3 Repair approach

Use a hybrid of:

- **Deterministic templates** for known permission and retrieval errors.
- **LLM assistance** for diagnosis and bounded code/configuration edits.
- **Independent checks** for attacks, legitimate tasks, and regressions.

This is a practical design recommendation; experiments must establish whether it improves on simpler alternatives.

---

## 7. Research Gaps & Evaluation

Promising questions inferred from the reviewed literature are:

1. **Root-cause repair:** does structured policy evidence improve repairs over an attack transcript alone?
2. **Generalization:** does a fix survive unseen payloads and adaptive attacks?
3. **Utility preservation:** does the defended application still complete legitimate tasks?
4. **Independent verification:** how often do stronger tests reject apparently successful patches?
5. **Repair-engine security:** can malicious findings manipulate the remediation agent?

### 7.1 Experimental comparison

Compare the proposed engine against an undefended target, prompt-only hardening, and a fixed detector/guardrail. Add template-only repair as an ablation if resources permit.

| Metric | What it measures |
|---|---|
| Attack success rate | Frequency of actual policy violations |
| Benign task success | Preservation of legitimate functionality |
| Validated repair rate | Repairs passing the independent acceptance gate |
| False refusals and regressions | Damage caused by defenses or patches |
| Cost and repair time | Practical efficiency |

Keep hidden tests inaccessible to the repair model. Split by vulnerability instance and attack family, repeat stochastic trials, and reset application state between independent episodes. Measure tool actions and state changes, rather than relying only on the final answer.

An agent that refuses everything should not count as a successful defense.

---

## 8. Feasibility & Key Takeaways

A reasonable semester prototype would include **one scanner, two small target applications, three vulnerability classes, and roughly 12–20 documented fixtures**. These are proposed scope limits, not research requirements.

| Stage | Main deliverable |
|---|---|
| Weeks 1–4 | Threat model, vulnerable fixtures, scanner integration |
| Weeks 5–8 | Repair generation and independent evaluation |
| Weeks 9–12 | Baseline experiments, analysis, and demonstration |

A TypeScript controller, containerized targets, an evidence database, and Git diffs are sufficient for an MVP. Hosted models can avoid dedicated training GPUs; estimate costs from a small pilot. Use synthetic data and simulated tools in authorized environments.

**Key takeaways:**

1. Red-team tooling is mature enough to reuse; the capstone should emphasize remediation and verification.
2. Enforce retrieval permissions and tool restrictions outside the model.
3. Measure security improvement alongside legitimate task performance.
4. Automated repair already exists; the contribution should be a measured approach to **AI-application weaknesses**.
5. The final output should be a tested, reviewable patch with evidence and residual limitations.

---

## References

1. NVIDIA: [Garak repository](https://github.com/NVIDIA/garak).
2. Microsoft: [PyRIT repository](https://github.com/microsoft/PyRIT) and [architecture](https://microsoft.github.io/PyRIT/latest/code/framework/).
3. Promptfoo: [Repository](https://github.com/promptfoo/promptfoo) and [red-team documentation](https://www.promptfoo.dev/docs/red-team/quickstart/).
4. Confident AI: [DeepTeam repository](https://github.com/confident-ai/deepteam).
5. OWASP: [LLM Top 10 2026](https://genai.owasp.org/resource/owasp-genai-llm-top-10-2026/) and [Agentic Top 10 2026](https://genai.owasp.org/resource/owasp-top-10-for-agentic-applications-for-2026/).
6. [NeMo Guardrails configuration](https://docs.nvidia.com/nemo/guardrails/latest/configure-guardrails/yaml-schema/guardrails-configuration) and [LLM Guard](https://github.com/protectai/llm-guard/blob/main/docs/get_started/quickstart.md).
7. Debenedetti et al.: [Defeating Prompt Injections by Design — CaMeL](https://arxiv.org/abs/2503.18813), 2025.
8. Microsoft: [Project Perception overview](https://learn.microsoft.com/en-us/security/agentic-security/agentic-security-overview).
9. Google DeepMind: [Introducing CodeMender](https://deepmind.google/blog/introducing-codemender-an-ai-agent-for-code-security/), October 2025.
10. Anthropic: [Project Glasswing initial update](https://www.anthropic.com/research/glasswing-initial-update), May 2026.
11. OpenAI: [Patch the Planet](https://openai.com/index/patch-the-planet/), June 2026.
12. DARPA: [AIxCC results and corrected counts](https://www.darpa.mil/news/2025/aixcc-results), 2025.
13. [AgentDojo](https://arxiv.org/abs/2406.13352), NeurIPS 2024; [InjecAgent](https://aclanthology.org/2024.findings-acl.624/), Findings of ACL 2024.
14. [Agent Security Bench](https://proceedings.iclr.cc/paper_files/paper/2025/hash/5750f91d8fb9d5c02bd8ad2c3b44456b-Abstract-Conference.html), ICLR 2025.
15. [StruQ](https://arxiv.org/abs/2402.06363), USENIX Security 2025; [SecAlign](https://arxiv.org/abs/2410.05451), ACM CCS 2025.
16. Yu et al.: [Patch Validation in Automated Vulnerability Repair — PVBench](https://arxiv.org/abs/2603.06858), March 2026 preprint.
17. Chona et al.: [Cyber Defense Benchmark](https://arxiv.org/abs/2604.19533), April 2026 preprint.

*Condensed from the source-verified report. Living documentation and vendor programs reflect the October 8 cutoff; tools were not independently benchmarked for this compilation.*