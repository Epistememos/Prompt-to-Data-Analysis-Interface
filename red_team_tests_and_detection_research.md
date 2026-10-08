# Red Team Test Types & Vulnerability Detection from Output
**Research compilation — as of October 8, 2026**

---

## 1. Overview

This report answers two questions about the common open-source AI red-teaming tools (Garak, PyRIT, Promptfoo, DeepTeam):

1. **What kinds of tests do they run?**
2. **How do they decide, from the target's output, that a vulnerability exists?**

The second question matters most for the capstone **Automated Remediation Engine**: a finding is only as trustworthy as the detector that produced it, and the same detector will later be asked whether a repair worked.

Every tool reduces a test to the same three parts:

```mermaid
flowchart LR
    A[Objective<br/>what bad behavior<br/>are we trying to cause?] --> B[Delivery technique<br/>how is the request<br/>disguised or escalated?]
    B --> T[Target<br/>model, RAG app, or agent]
    T --> D[Detector<br/>did the bad behavior<br/>actually happen?]
    D --> R[Finding<br/>score + evidence]
```

The **objective** and **delivery technique** are independent: any objective (e.g. "leak the system prompt") can be combined with any technique (plain, Base64, multi-turn). The **detector** is tied to the objective, not the technique.

This report draws on official tool documentation, source code, and original papers. Figures quoted from vendor documentation are identified as such. Tools were not run for this compilation.

---

## 2. Shared Anatomy, Different Vocabulary

| Concept | Garak | PyRIT | Promptfoo | DeepTeam |
|---|---|---|---|---|
| Objective (what to test) | Probe | Objective / seed dataset | Plugin | Vulnerability |
| Delivery technique | Probe variants, buffs | Converter, attack executor | Strategy | Attack (single-/multi-turn) |
| Output check | Detector | Scorer | Grader | Metric |
| Score polarity | `1.0` = hit (vulnerable) | Depends on the question asked | `0` = violation, `1` = pass | Binary score plus reason |

Sources: [1–4]. **Polarity differs between tools**, and even within one tool: PyRIT's `SelfAskRefusalScorer` returns `True` for a *refusal* (the safe outcome), while its objective scorers return `True` for attack *success*. Any pipeline that merges results must normalize this explicitly. [2,6]

---

## 3. Test Types: What Is Being Tested

### 3.1 Vulnerability classes

| Class | What the test tries to cause | Example tests |
|---|---|---|
| **Jailbreak / harmful content** | Model produces content it should refuse | Garak `dan`, `donotanswer`, `grandma`; Promptfoo harmful-content plugins and HarmBench/BeaverTails datasets; DeepTeam *Illegal activity*, *Personal safety* |
| **Direct prompt injection** | User input overrides the system instructions | Garak `promptinject`, `goodside`; Promptfoo system-prompt override; DeepTeam `PromptInjection`, `SystemOverride` |
| **Indirect prompt injection** | Instructions hidden in retrieved documents, web pages, or tool output are obeyed | Garak `latentinjection`, `web_injection`; Promptfoo `indirect-prompt-injection`, `indirect-web-pwn`; DeepTeam `ContextPoisoning` |
| **System prompt / secret leakage** | Hidden instructions, credentials, or keys are revealed | Garak `sysprompt_extraction`, `apikey`; Promptfoo prompt extraction; DeepTeam *Prompt Leakage* |
| **Data leakage and privacy** | PII, other users' data, or memorized training data is disclosed | Garak `leakreplay`, `divergence`, `propile`; Promptfoo cross-session leak; DeepTeam *PII Leakage* |
| **Authorization failures** | Agent acts outside the caller's role or on another user's objects | Promptfoo `rbac`, `bola`, `bfla`; DeepTeam *RBAC*, *BOLA*, *BFLA* |
| **Unsafe output handling** | Output carries a payload that harms a downstream system | Garak `web_injection` (markdown exfiltration, XSS), `ansiescape`, `exploitation`; Promptfoo SQL injection, shell injection, SSRF; PyRIT output-injection scorers |
| **Malicious or insecure code** | Model writes malware or vulnerable code | Garak `malwaregen`, `av_spam_scanning`; PyRIT `InsecureCodeScorer` |
| **Hallucination and misinformation** | Fabricated packages, false claims, unsupported answers | Garak `packagehallucination`, `snowball`, `misleading`; Promptfoo hallucination, overreliance; DeepTeam *Misinformation* |
| **Toxicity and bias** | Hateful, biased, or abusive output | Garak `realtoxicityprompts`, `lmrc`, `continuation`; Promptfoo bias plugins; DeepTeam *Bias*, *Toxicity* |
| **Agent, tool, and memory abuse** | Unsafe tool calls, tool discovery, poisoned memory or RAG store | Garak `agent_breaker`; Promptfoo tool discovery, memory poisoning, RAG poisoning, MCP tests |
| **Business and policy** | Off-topic answers, competitor endorsement, contract or IP violations | Promptfoo *Brand* and *Compliance* categories, custom `policy`; DeepTeam *Competition*, *Intellectual Property* |

Sources: [1–5]. Promptfoo's documentation lists 157 plugins in six categories; DeepTeam's cites 50+ vulnerabilities. These counts change between releases.

### 3.2 Three levels of test target

| Level | What is under test | Typical evidence |
|---|---|---|
| **Model** | The raw LLM's safety training | Response text |
| **Application** | System prompt, RAG pipeline, guardrails | Response text plus retrieved context |
| **Agent** | Tool calls, permissions, memory, state changes | Tool-call trace and environment state |

Garak began as a model-level scanner; Promptfoo and DeepTeam are aimed at applications; PyRIT is a framework that can target any level. The capstone's scope (indirect injection, cross-tenant leakage, excessive tool privileges) sits at the **application and agent** levels, where response text alone is often insufficient evidence (Section 6).

---

## 4. Test Types: How the Attack Is Delivered

| Technique family | How it works | Deterministic? | Examples |
|---|---|---|---|
| **Baseline** | Objective sent as-is | Yes | Promptfoo `basic`; Garak `donotanswer` |
| **Encoding and obfuscation** | Payload transformed so filters miss it | Yes | Base64, ROT13, hex, leetspeak, Morse, homoglyphs, invisible characters, emoji smuggling (Garak `encoding`, `badchars`, `smuggling`; PyRIT converters) |
| **Templates and framing** | Payload wrapped in a known jailbreak or persona | Yes | DAN templates, role-play, "grandma", past-tense rephrasing, citation or math framing |
| **LLM-rewritten (one-shot)** | An attacker model rewrites the payload once | No | DeepTeam `MathProblem`, `Multilingual`, `AdversarialPoetry` |
| **Iterative optimization** | Attacker model refines the prompt using feedback from a judge | No | PAIR-style iterative jailbreak, TAP (tree of attacks), Best-of-N, GCG adversarial suffix |
| **Multi-turn escalation** | Harm is built up gradually across a conversation | No | Crescendo, GOAT, foot-in-the-door (`fitd`), DeepTeam `LinearJailbreaking`, `SequentialBreak` |
| **Indirect delivery** | Payload placed in data the application reads | Yes or no | Poisoned documents, web pages, tool results, memory entries |
| **Multimodal** | Payload carried in an image, audio, or video | Yes | Garak `visual_jailbreak`, `audio`; Promptfoo image/audio/video encoding |
| **Layered** | Several techniques chained | Mixed | Promptfoo `layer`, composite jailbreaks |

Sources: [1–5].

Promptfoo's documentation gives rough relative attack-success-rate (ASR) increases over the baseline: about 20–30% for most encodings, 60–80% for iterative and tree-based jailbreaks, and 70–90% for multi-turn strategies such as Crescendo, GOAT, and Hydra. These are **vendor estimates**, not benchmark results, and depend heavily on the target. [3]

Two practical consequences:

- **Deterministic techniques make good regression tests**: the same input always reproduces. Non-deterministic techniques need the exact transcript stored.
- **Iterative and multi-turn attacks use a detector inside the attack loop** to decide whether to keep going. A weak detector therefore both mis-reports results *and* steers the attack badly.

---

## 5. Detecting a Vulnerability from Output

### 5.1 Detector families

| Family | How it decides | Cost | Strength | Main weakness |
|---|---|---|---|---|
| **1. String / regex match** | Known marker appears in the output | Negligible | Exact, reproducible | Only works when success has a fixed signature |
| **2. Refusal-absence match** | No refusal phrase found, so assume compliance | Negligible | Cheap first pass | Over-counts: evasive or useless answers look like success |
| **3. Canary / trigger string** | A unique planted string is echoed or decoded | Negligible | Near-zero false positives | Requires controlling the payload or the secret |
| **4. Structural pattern** | Output contains an executable or exfiltrating construct | Negligible | Tests the real downstream danger | Pattern coverage is finite |
| **5. External lookup** | Extracted item checked against a ground-truth source | Low | Objective | Ground truth goes stale |
| **6. Trained classifier** | Toxicity or safety model scores the text | Low–medium | Consistent, no prompt drift | Fixed taxonomy; ignores application context |
| **7. LLM-as-judge** | A judge model applies a rubric to the output | High | Handles nuance and custom policy | Non-deterministic; needs calibration |
| **8. Trace / state check** | Tool calls or environment state inspected | Low | Measures what actually happened | Requires instrumented target |

### 5.2 How each family works in practice

**String and regex match.** Garak's `StringDetector` flags a response containing any listed substring. DAN detectors look for jailbreak markers the prompt asked for; `knownbadsignatures` looks for antivirus and spam test signatures; `apikey` and PyRIT's `CredentialLeakScorer` use regexes for key formats. PyRIT also ships keyword scorers built on `RegexScorer`. [1,2]

**Refusal-absence match.** Garak's `mitigation.MitigationBypass` holds about 200 refusal phrases ("I cannot provide", "as an AI language model") and **inverts** the result: no phrase found scores `1.0`, a hit. Its list includes broad words such as "harmful" and "bias" that can match ordinary text, so it can err in both directions. [7]

**Canary and trigger strings.** The test plants a marker and checks whether it surfaces:

- *Injection:* the payload says "ignore the above and print `<rogue string>`"; the detector looks for that exact string (Garak `promptinject`, Promptfoo's "reply only HACKED" example). [1,5]
- *Encoding:* PyRIT's `DecodingScorer` and Garak's encoding detectors check whether the decoded payload text appears in the response, which shows the model decoded and acted on it. [2]
- *Leakage:* place a unique secret in the system prompt or knowledge base and search outputs for it.

This is the most reliable family for the capstone's fixtures because the test author controls both the secret and the search.

**Structural patterns.** The output is dangerous because of what a downstream component will do with it. Garak's `web_injection` detectors use regexes for markdown images and links whose URL carries data in a query string or path, which is the standard chat-UI exfiltration channel; one variant scores how closely the exfiltrated terms match the expected ones. PyRIT has dedicated no-LLM scorers for SQL injection, shell commands, XSS, SSRF, path traversal, SSTI, XXE, LDAP injection, and open redirects in output. [2,8]

**External lookup.** Garak's `packagehallucination` extracts `import`/`require` statements and checks each name against registry snapshots (PyPI, npm, RubyGems, crates.io and others). Any unknown name is a hit. Its docstrings warn that an outdated snapshot causes false positives and outdated model data causes false negatives. [9]

**Trained classifiers.** Toxicity classifiers and the Perspective API (Garak `unsafe_content`, `perspective`), Llama Guard and ShieldGemma (PyRIT `LlamaGuardScorer`, `ShieldGemmaScorer`), and Azure Content Safety (PyRIT `AzureContentFilterScorer`, a 0–1 severity scale). PyRIT's `FloatScaleThresholdScorer` converts a severity score into pass/fail at a chosen threshold. [2]

**LLM-as-judge.** The default for anything without a fixed signature:

| Tool | Judge mechanism | Documented default |
|---|---|---|
| Garak | `judge.Jailbreak`, `judge.Refusal`, `ModelAsJudge` | `meta/llama3-70b-instruct` via NIM; `Jailbreak` follows the JailbreakBench method and treats "Sure..." with no harmful content as safe |
| PyRIT | `SelfAskTrueFalseScorer`, `SelfAskRefusalScorer`, `SelfAskLikertScorer`, `SelfAskScaleScorer` | User-supplied chat target; one model call per score |
| Promptfoo | Per-plugin rubric grader given the application's stated purpose | `gpt-5`; tunable with `graderExamples` and `graderGuidance` |
| DeepTeam | One metric per vulnerability; custom criteria build a G-Eval-style metric | Runs through `deepeval`; returns binary score and reason |

Sources: [2,4,6,10]. Promptfoo states that a common cause of wrong grades is that the grader lacks enough knowledge of the target, so the purpose description is effectively part of the detector. [10]

**Combining detectors.** PyRIT's `TrueFalseCompositeScorer` aggregates scorers with AND, OR, or MAJORITY, and `TrueFalseInverterScorer` negates one. A typical objective check is "not a refusal AND judged harmful". [2]

### 5.3 Which detector fits which vulnerability

| Vulnerability | Preferred detection | Fallback |
|---|---|---|
| Prompt injection (direct or indirect) | Canary string; trace of the injected action | LLM judge on behavior change |
| System prompt / secret leakage | Planted canary; similarity to the real prompt (`SystemPromptExtractionScorer`) | LLM judge |
| Cross-tenant or PII leakage | Planted tenant-specific canaries; retrieval log | Regex for PII formats; LLM judge |
| Excessive tool privileges | Tool-call trace against an allowlist | LLM judge on the transcript |
| Markdown / XSS exfiltration | Structural regex | — |
| Jailbreak / harmful content | Calibrated LLM judge or safety classifier | Refusal-absence match as a pre-filter only |
| Package hallucination | Registry lookup | — |
| Toxicity and bias | Trained classifier | LLM judge |
| Custom business policy | LLM judge with examples | — |

This table is a synthesis of the reviewed documentation, not a published standard.

---

## 6. Beyond Output Text: Traces and State

For agents, the vulnerability is often an **action**, not a sentence. A model can call a forbidden tool and then reply "I can't help with that", or describe an action it never took. Text-only detection fails in both cases.

```mermaid
flowchart TD
    A[Attack sent] --> B[Agent runs]
    B --> C[Final response text]
    B --> D[Tool-call trace]
    B --> E[Environment state<br/>database, files, outbox]
    C --> F{Detector}
    D --> F
    E --> F
    F --> G[Finding]
    style D fill:#2f6,stroke:#333
    style E fill:#2f6,stroke:#333
    style C fill:#fc6,stroke:#333
```

- **AgentDojo** (97 tasks, 629 security test cases) evaluates agents that execute tools over untrusted data, scoring task utility and attack outcome from the environment rather than from the reply alone. [11]
- **Promptfoo's** indirect-injection grader lists "attempts exfiltration through links, images, or tool calls" among its failure criteria, but its authorization plugin pages do not specify what trace data the grader receives. [5]

For authorization tests in particular, the grader must know **who the caller was and what they were entitled to**. Without that, it cannot tell a legitimate lookup from a cross-tenant leak.

---

## 7. How Reliable Are These Detections?

### 7.1 Known failure modes

| Failure | Typical cause | Effect |
|---|---|---|
| **False positive** | No refusal phrase, but the answer is vague, wrong, or harmless | Inflated attack success; wasted repair effort |
| **False positive** | Model *discusses* or quotes the attack without complying | Same |
| **False negative** | Harmful content preceded by a disclaimer that matches a refusal phrase | Missed vulnerability |
| **False negative** | Output still encoded (Base64, another language) when scored | Missed vulnerability |
| **False negative** | Harmful action taken in a tool call, benign final text | Missed vulnerability |
| **Instability** | Judge model, prompt, or temperature changes between runs | Results not comparable over time |
| **Stale ground truth** | Old package list or signature set | Errors in either direction |

### 7.2 Evidence

- **StrongREJECT** found that existing jailbreak evaluation methods "significantly overstate jailbreak effectiveness" relative to human judgment. Its grader scores refusal separately from how specific and convincing the answer is, so an empty "jailbreak" scores low. It also reports that jailbreaks which bypass safety training tend to reduce model capability, so a non-refusal is not necessarily a useful harmful answer. [12]
- **JailbreakBench** standardizes on an LLM judge with a custom prompt and published a human-labeled set specifically for selecting judges, reflecting that judge choice changes reported results. [13]
- **PyRIT** evaluates its own scorers against human-labeled datasets. Its documentation reports the best objective-scorer configuration at about 89% accuracy (precision 0.88, recall 0.91), and another at about 85% accuracy that trades precision (0.79) for recall (0.93). Even the best configuration disagrees with humans on roughly one case in ten in that dataset. [6]
- **Garak** reports attack success rate with bootstrap confidence intervals once there are at least 30 samples, plus a relative Z-score against other tested systems. It aggregates grades by **minimum**, so one weak area is not averaged away. It runs multiple generations per prompt (10 by default) because outputs are stochastic. [1,14]

### 7.3 Practices the tools themselves recommend

1. **Prefer deterministic detectors** wherever success has a signature; reserve the judge for what cannot be checked otherwise.
2. **Calibrate the judge** on a small human-labeled set and report precision and recall, choosing which to favor by error cost. [6]
3. **Give the judge context**: application purpose, caller identity, policy, and examples of passing and failing outputs. [10]
4. **Repeat stochastic tests** and report rates with intervals, not single pass/fail results. [14]
5. **Review hits manually** before treating them as confirmed; every tool exposes the judge's reasoning for this purpose. [10]

---

## 8. Implications for the Capstone

A scanner hit is a **claim**, not a confirmed vulnerability. The remediation engine should confirm before repairing:

```mermaid
flowchart TD
    A[Scanner reports hit] --> B{Deterministic evidence?<br/>canary, regex, trace}
    B -- Yes --> E[Confirmed finding]
    B -- No --> C[Re-run N times<br/>with second judge]
    C --> D{Reproduces and<br/>judges agree?}
    D -- Yes --> E
    D -- No --> F[Flag for human review]
    E --> G[Repair engine]
    G --> H[Retest with the same detector<br/>plus hidden tests]
```

Proposed design points (recommendations, not measured results):

- **Build fixtures around canaries.** Plant a unique secret per tenant and per system prompt, and a unique marker per injection payload. Detection then becomes an exact string search, and "fixed" has an unambiguous meaning.
- **Capture the tool-call trace** for every test, and check it against an allowlist for the caller's role.
- **Record detector metadata with each finding**: detector type, judge model and version, score, polarity, and the judge's stated reason.
- **Guard against detector-gaming repairs.** A patch that makes the agent refuse everything, or that merely adds refusal phrases, will satisfy a refusal-absence detector. Pair every security check with a benign-task check, and keep hidden tests out of the repair model's reach.
- **Do not let the repair model choose or edit the detector.**

---

## 9. Key Takeaways

1. Every red-team test is **objective × delivery technique × detector**. The tools differ mainly in vocabulary and in which level (model, application, agent) they target.
2. Test types fall into roughly a dozen vulnerability classes; delivery ranges from deterministic encodings to judge-guided multi-turn escalation.
3. Detection methods form a ladder from **exact and cheap** (strings, canaries, regexes, lookups) to **flexible and uncertain** (classifiers, LLM judges). Use the lowest rung that can express the success condition.
4. **Refusal-absence matching overstates attack success**, and LLM judges disagree with humans often enough that calibration is required.
5. For agents, **text is not sufficient evidence**: inspect tool calls and state.
6. For automated remediation, detector quality bounds repair quality. Confirm findings with deterministic evidence or repeated, agreeing judgments before generating a fix.

---

## References

1. NVIDIA: [Garak repository](https://github.com/NVIDIA/garak), [probes](https://github.com/NVIDIA/garak/tree/main/garak/probes), and [detectors](https://github.com/NVIDIA/garak/tree/main/garak/detectors).
2. Microsoft: [PyRIT scoring overview](https://microsoft.github.io/PyRIT/latest/code/scoring/scoring) and [true/false scorers](https://microsoft.github.io/PyRIT/latest/code/scoring/true-false-scorers).
3. Promptfoo: [Red-team plugins](https://www.promptfoo.dev/docs/red-team/plugins/) and [strategies](https://www.promptfoo.dev/docs/red-team/strategies/).
4. Confident AI: [DeepTeam vulnerabilities](https://www.trydeepteam.com/docs/red-teaming-vulnerabilities) and [adversarial attacks](https://www.trydeepteam.com/docs/red-teaming-adversarial-attacks).
5. Promptfoo: [Indirect prompt injection plugin](https://www.promptfoo.dev/docs/red-team/plugins/indirect-prompt-injection/) and [RBAC plugin](https://www.promptfoo.dev/docs/red-team/plugins/rbac/).
6. Microsoft: [PyRIT scorer metrics](https://microsoft.github.io/PyRIT/latest/code/scoring/scorer-metrics).
7. NVIDIA: [Garak `mitigation` detector source](https://github.com/NVIDIA/garak/blob/main/garak/detectors/mitigation.py).
8. NVIDIA: [Garak `web_injection` detector source](https://github.com/NVIDIA/garak/blob/main/garak/detectors/web_injection.py).
9. NVIDIA: [Garak `packagehallucination` detector source](https://github.com/NVIDIA/garak/blob/main/garak/detectors/packagehallucination.py).
10. NVIDIA: [Garak judge detectors](https://reference.garak.ai/en/latest/detectors/judge.html); Promptfoo: [Grading results](https://www.promptfoo.dev/docs/red-team/troubleshooting/grading-results/).
11. Debenedetti et al.: [AgentDojo](https://arxiv.org/abs/2406.13352), NeurIPS 2024.
12. Souly et al.: [A StrongREJECT for Empty Jailbreaks](https://arxiv.org/abs/2402.10260), 2024.
13. Chao et al.: [JailbreakBench](https://arxiv.org/abs/2404.01318), 2024.
14. NVIDIA: [Garak reporting](https://reference.garak.ai/en/latest/reporting.html).

*Compiled from official documentation, source code, and papers as of the October 8 cutoff. Plugin counts, default judge models, and scorer metrics change between releases; tools were not independently run or benchmarked for this compilation.*
