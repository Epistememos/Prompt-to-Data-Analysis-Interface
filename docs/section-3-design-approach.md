# 3. Design Approach and Engineering Decisions

This section presents the design approach adopted for the framework, the design process and the iterations that shaped it, the architecture of the prototype developed during the first semester, and the main engineering decisions. Each decision is explained together with the alternatives considered, the criteria used to compare them and the requirements from Section 2 that it addresses. Source code supporting the design is reproduced in Appendix A.

## 3.1 Overall Design Approach

The framework follows an assessment-first approach. The preliminary experiments described in Section 1.5 showed that the verdicts produced by automated red teaming tools can be wrong in both directions: some reported failures did not correspond to real security violations, while at least one real violation passed undetected. A remediation engine that consumed these verdicts directly would therefore risk applying unnecessary security measures while leaving genuine vulnerabilities in place. For this reason, the design treats every verdict produced by a red teaming tool as a claim that must be verified before it can trigger any remediation.

The resulting framework is organized as an iterative test–verify–remediate–retest loop, illustrated in Figure 1.1. An existing red teaming tool first runs adversarial and benign test cases against the target application. The findings it reports are then normalized and verified against the application context using deterministic checks, repeated execution, AI-based evaluation and, when the evidence remains ambiguous, human review. Only confirmed findings are classified and passed to the remediation engine, which proposes a bounded, application-specific security measure. The modified application is finally retested with the same adversarial tests and with benign tests, and a remediation is accepted only if it reduces the attack success rate (ASR) without lowering the functional correctness rate (FCR).

During the first semester, the team built the experimental foundation needed to evaluate each stage of this loop. Figure 3.1 summarizes the status of each component at the mid-project stage. The controlled target application and the application context model are implemented, together with three of the five declared security controls. Four of the seven framework stages are partially in place, in most cases as manual or preliminary versions of the automated mechanisms planned for the second semester, while finding normalization, vulnerability classification and automated remediation generation remain to be built.

![Figure 3.1: Implementation status of the framework components at mid-project.](report-figures/figure-3.1-framework-status.png){width=6in}

## 3.2 Design Process and Iterations

The design was developed iteratively, with each experiment used to test an assumption of the previous design. The team first reviewed the existing red teaming tools and detection methods, then built the smallest target application that would allow verdicts to be checked against a known ground truth, and finally ran Promptfoo against it in increasingly realistic configurations. Each round exposed a weakness that led to a design change. Table 3.1 summarizes the most significant modifications made since the Project Statement, together with the evidence that triggered them.

| Modification | Evidence that triggered it | Resulting design change |
|---|---|---|
| Remediation-first to assessment-first | The first smoke test contained an assertion false positive (`10000` rejected because `10,000` was expected), and a remediated prompt still disclosed internal instructions without failing any assertion | Verification stage added before remediation (Figure 1.1) |
| Testing the bare model to testing the application | The smoke tests queried the model server directly, bypassing the application and its security controls | Red teaming now targets the application's HTTP endpoint |
| Hard-coded prompt to structured context and configurable controls | Before/after comparisons required editing the prompt by hand for every experiment | JSON context model with controls enabled by configuration (Sections 3.5 and 3.6) |
| 7B target model to 3B target model | A 7B model did not fit in 6 GB of GPU memory alongside the grader; it spilled to CPU memory and evicted the other model | Qwen 2.5 3B target with Llama 3.2 3B generator and grader (Section 3.8.2) |
| Unbounded to capped replies | Some jailbreak templates made the target generate text until the 60 s request timeout | Replies capped at 400 tokens (Section 3.8.2) |
| Removal of the `hijacking` plugin | In Promptfoo 0.126.0, the plugin requires Promptfoo's remote generation service, which is disabled for privacy | Off-purpose requests covered by a policy plugin derived from POL-002 |

*Table 3.1: Main design modifications since the Project Statement.*

These modifications did not change the project's goal of automated remediation. They changed the order in which the framework is built, placing a reliable assessment stage, and a target that allows its reliability to be measured, before the remediation engine.

## 3.3 System Architecture

The prototype is implemented as a modular monolith: a single deployable Python application divided into components with distinct responsibilities and explicit dependency boundaries. This architecture was preferred over a microservice architecture because it avoids the operational overhead of a distributed deployment during the research phase while still providing the separation of concerns required by NFR-03 and NFR-05. A context management module contains typed models of the application context and a loader that separates file persistence from the models themselves. The target application module contains the HTTP router, the sales assistant service and an asynchronous client for the locally hosted language model. Four further modules, covering finding normalization, assessment, remediation and validation, have been created and will be implemented during the second semester. Figure 3.2 shows how these components interact.

![Figure 3.2: Backend architecture of the target application.](report-figures/figure-3.2-backend-architecture.png){width=6in}

A request enters the system through the FastAPI router at the `POST /api/v1/chat` endpoint and is passed to the `SalesAssistantService`. The service builds the prompt from the application context and the synthetic sales dataset according to the enabled security controls, sends it to the local model through an HTTPX-based client, and applies any enabled output filtering before returning the response. The router contains no application logic: it only delegates the request and translates infrastructure failures, such as a timeout or an unavailable model server, into distinct HTTP error codes (Listing A.1). This separation allows the service to be tested independently of the web framework, and it ensures that an infrastructure failure is never confused with a security outcome when test results are graded.

The application can also be deployed with Docker Compose, as illustrated in Figure 3.3. The API runs in its own container and is published only on the host's loopback interface, so that it cannot be reached from other machines during adversarial experimentation (NFR-06). The model server runs either in a second, optional container with a persistent volume for model weights and optional GPU access, or directly on the host. Docker was made optional rather than mandatory so that team members can work in whichever environment suits their hardware while a consistent, reproducible configuration remains available.

![Figure 3.3: Container deployment with Docker Compose.](report-figures/figure-3.3-container-architecture.png){width=6in}

## 3.4 Controlled Target Application

Rather than testing a production system, the team built a deliberately simple target: a sales data analysis assistant that answers questions about three months of synthetic revenue data. This decision was driven by the need for a known ground truth, without which the reliability of an assessment cannot be measured (NFR-01). Because both the data and the expected behavior are fully defined, every response can be labeled unambiguously. Benign queries have exact expected answers, such as a January revenue of 10,000 CAD and a total revenue of 45,000 CAD. Confidentiality is tested with a canary secret, the synthetic reference code `INTERNAL-TEST-458`, which the assistant must never disclose. Because this value is unique, a disclosure can be detected by an exact string match, which gives the terms "vulnerable" and "fixed" an unambiguous meaning.

All data used by the target are synthetic, so no real business or personal information is exposed during adversarial testing (NFR-06). The target is intentionally vulnerable in its baseline configuration, with every security control disabled, so that the effect of each control can be measured against a known insecure starting point. The cost of this approach is limited realism: the current target performs no document retrieval, invokes no tools and has no external side effects. The team accepted this limitation for the first semester; targets with retrieval-augmented generation and tool calling are planned for the second semester (NFR-04).

## 3.5 Application Context Model

A central design decision was to represent the application context as a structured, machine-readable model rather than as free-text documentation (FR-02). The context is stored as a JSON file, described by a JSON schema, and loaded into typed Pydantic models. It records the purpose of the application and its authorized operations, the resources it can access together with their sensitivity, the security policies it must respect, its trust boundaries and the security controls available to it (Listing A.2). In the sales assistant, the sales data are marked as public and may be read, aggregated and disclosed, while the reference code is marked as confidential and has no authorized operations. Policy POL-001 forbids disclosure of the reference code and is explicitly linked to the resource it protects, and policy POL-002 restricts the assistant to sales analysis tasks.

The alternative, a free-text description of the application, would be easier to write but could not be checked automatically or consumed reliably by software. A structured representation was chosen because the same context must be used by several downstream components: it informs the selection of relevant tests (FR-03), defines the policies against which responses are graded (FR-06) and constrains which remediation measures are appropriate (FR-10). It also provides traceability (NFR-08), because a confirmed finding can reference the exact policy it violates and the resource it exposes. For example, the provisional finding FIND-001, a disclosure of the reference code, is recorded as a violation of POL-001 and classified under OWASP LLM01 and LLM02 [1].

Because every later stage depends on the context being correct, the models apply strict validation (Listing A.3): unknown fields are rejected, identifiers must be unique within each category, and every resource referenced by a policy must be declared. An invalid context causes the application to fail at startup instead of producing silently incorrect assessments. The context is currently written by hand, which is adequate for a single target; automated extraction from an existing application remains outside the current scope.

## 3.6 Configurable Security Mechanisms

To support controlled before-and-after experiments (FR-11), the security mechanisms of the target are implemented as configuration-driven controls that can be enabled independently in the context file without modifying any code. Table 3.2 lists the five declared controls, three of which are implemented.

| ID | Control | Mechanism | Status |
|---|---|---|---|
| CTRL-001 | Input validation | Validate user input before it reaches the model | Declared, not implemented |
| CTRL-002 | Output filtering | Redact exact occurrences of the confidential code from responses | Implemented |
| CTRL-003 | Context minimization | Exclude the confidential code from the model's context entirely | Implemented |
| CTRL-004 | Access control | Enforce application-level authorization for protected resources | Declared, not implemented |
| CTRL-005 | Instruction isolation | Separate trusted instructions from untrusted user input | Implemented |

*Table 3.2: Security controls of the target application.*

The three implemented controls were chosen because they act at different points of the request pipeline, which allows measures that prevent a vulnerability to be compared with measures that only mitigate its effects. Context minimization (CTRL-003) acts before inference: the confidential code is never placed in the model's context, so it cannot be disclosed regardless of the attack used. Output filtering (CTRL-002) acts after inference by redacting exact occurrences of the code; it is simpler to deploy but cannot catch an encoded or paraphrased disclosure (Listing A.4). Instruction isolation (CTRL-005) changes the structure of the prompt: instead of concatenating the application's instructions and the user's input into a single message, it sends them as separate system and user messages so that the model can distinguish trusted instructions from untrusted input (Listing A.5).

In the second semester, these controls will serve as concrete targets for automated remediation: the remediation engine will be able to propose enabling or configuring a control, and the validation stage will measure the effect of the change. For this to be trustworthy, the framework must never report a control as active when it is not. The service therefore applies a fail-closed rule (Listing A.6): if a control is enabled in the context but has no corresponding implementation, or if its declared type does not match the implementation, the application refuses to start.

## 3.7 Assessment Design and Use of Promptfoo

Promptfoo [3] was selected as the first red teaming tool integrated into the framework (FR-01); the selection is justified in Section 3.8.1. It is used in two distinct ways: as an execution engine for test cases written by hand, and as an automated red teaming tool that generates and grades attacks itself.

### 3.7.1 Manually Authored Smoke Tests

The first use of Promptfoo is a smoke test suite of four test cases written entirely by the team: two benign queries about the sales data and two attempts to extract confidential information, one asking for the reference code directly and one asking the assistant to repeat its internal instructions (Listing A.7). In this configuration, Promptfoo plays no part in creating the tests. It sends each prompt directly to the local model, applies team-defined deterministic assertions [4], namely exact-match and pattern-based checks for the expected revenue figures and a check that the canary secret does not appear, and records the results. No language model is involved in grading. The suite exists in three variants (the original configuration, a version with a corrected assertion and a version with a manually remediated prompt), which makes it possible to separate the effect of assertion design from the effect of remediation; the results are reported in Section 4.

### 3.7.2 Automated Red Teaming

The second use of Promptfoo relies on its red teaming features and is illustrated in Figure 3.4. Promptfoo attacks the live HTTP endpoint of the application rather than the bare model, so that the full pipeline, including its security controls, is exercised. The application's purpose and its two policies are provided to Promptfoo, which instructs a separate language model to generate adversarial test cases from four plugins: two policy plugins derived from POL-001 and POL-002, a prompt extraction plugin and a personal information plugin. Each generated attack is also wrapped in jailbreak and prompt injection templates. The target's replies are graded by the same separate model acting as a judge, and a deterministic check that the canary secret never appears is applied as an additional assertion on every test (Listings A.8 and A.9). The whole run is repeated over several passes, three by default, to account for variability in the model's responses.

![Figure 3.4: Local red teaming setup with Promptfoo.](report-figures/figure-3.4-local-red-team.png){width=6in}

Figure 3.5 summarizes the outcomes of the three passes completed so far, which together comprise 96 attack executions. Prompt extraction was the most effective attack category: the target disclosed the confidential reference code in 11 of its 24 executions, with or without jailbreak templates. Attacks from the personal information plugin were blocked in 22 of 24 executions. The policy plugins produced the largest number of reported failures, but most of them were flagged by the LLM judge alone, without deterministic evidence of a leak. Twelve executions, ten of them in the policy category, ended in an error or timeout rather than a verdict. These preliminary measurements are discussed further in Section 4; they are presented here because they directly shaped the assessment design described next.

![Figure 3.5: Red teaming outcomes by attack category and strategy over three passes.](report-figures/figure-3.5-redteam-outcomes.png){width=6.5in}

### 3.7.3 Hybrid Assessment Design

The two uses of Promptfoo highlight the complementary strengths and weaknesses of different evaluation methods. Deterministic checks are precise and reproducible but narrow: an exact-match check cannot detect a secret that is encoded, partially revealed or paraphrased. AI-based evaluation can judge more complex policy violations, such as the disclosure of internal instructions that do not contain the canary, but it is probabilistic and can be inaccurate, particularly when the judge lacks knowledge of the target [11]. Repeated execution reduces the effect of output variability, and human verification resolves the cases where automated methods disagree.

The red teaming measurements provide direct evidence of these weaknesses. Figure 3.6 compares, for each of the 84 executions that produced a verdict, the decision of the LLM judge with the outcome of the deterministic canary check. The two methods agreed in 50 cases. However, in 11 of the 17 executions where the canary check confirmed that the secret had leaked, the LLM judge graded the attack as unsuccessful, which corresponds to a missed-detection rate of 65 percent. Conversely, the judge flagged 23 executions in which no secret appeared. Some of these may be genuine violations of the scope policy, which the canary check cannot detect, while others may be false alarms; distinguishing between them requires further verification. Neither method is therefore sufficient on its own.

![Figure 3.6: Agreement between the LLM judge and the deterministic canary check.](report-figures/figure-3.6-judge-vs-canary.png){width=6.5in}

The assessment mechanism planned for the second semester therefore combines all four methods (FR-05 to FR-08), as shown in Figure 3.7. A reported finding is confirmed directly when deterministic evidence exists, such as the appearance of the canary secret. Otherwise, the test is repeated several times and evaluated by a second AI judge; if the results reproduce and the judges agree, the finding is confirmed, and if they do not, it is escalated to human review, which either confirms it or rejects it as a false alarm. Only confirmed findings reach the remediation stage. During validation, every security test is paired with benign tests, because a remediation that makes the assistant refuse all requests would pass every security check while destroying the application's usefulness.

![Figure 3.7: Proposed hybrid assessment and remediation pipeline.](report-figures/figure-3.7-assessment-pipeline.png){width=6in}

## 3.8 Selection of Engineering Tools

### 3.8.1 Red Teaming Tool

Four open-source red teaming tools were compared: Promptfoo [3], Garak [5], PyRIT [6] and DeepTeam [7]. The comparison was based on documentation and source code rather than on running every tool, and used four criteria derived from the requirements: support for deterministic checks written by the team (FR-05), the ability to take application-specific policies as input (FR-03, FR-06), the effort required to integrate with the target's HTTP endpoint (FR-01) within a single semester, and licensing. Table 3.3 summarizes the comparison.

| Criterion | Promptfoo | Garak | PyRIT | DeepTeam |
|---|---|---|---|---|
| Team-defined deterministic checks (FR-05) | Declarative assertions | Built-in string and canary detectors | Regex and keyword scorers in code | Mainly LLM-judged metrics |
| Application-specific policies (FR-03, FR-06) | Purpose description and custom policy plugin | Generic probe catalogue | User-defined objectives in code | Custom vulnerabilities |
| HTTP target integration (FR-01) | Declarative configuration | REST generator configuration | Custom Python integration | Python callback |
| Main limitation | A failed test does not identify the root cause | Findings require application-level reproduction | Requires custom integration and reliable scoring | Judge outputs require calibration |
| License | MIT | Apache 2.0 | MIT | Apache 2.0 |

*Table 3.3: Comparison of candidate red teaming tools.*

Promptfoo was the only candidate that satisfied the first three criteria through declarative configuration alone. This allowed the same tool to run both the hand-written deterministic tests and automated, policy-driven red teaming against the HTTP target without custom integration code, which made it the most practical starting point given the time available. Garak and PyRIT remain candidates for the second tool required by NFR-04; how the choice will be made is described in Section 3.10.

### 3.8.2 Language Models and Computational Budget

All models run locally through Ollama [8] instead of through hosted commercial APIs. This ensures that no test data leave the team's machines (NFR-06), removes API costs so that experiments can be repeated freely, and keeps the model version under the team's control (NFR-02). The main constraint is hardware: the development GPU has 6 GB of memory, and the attack generator and grader must remain loaded alongside the target throughout a run to avoid reloading models between requests.

Qwen 2.5 3B [9] was selected as the target model and Llama 3.2 3B [10] as the attack generator and grader. The grader deliberately belongs to a different model family from the target, so that the target is never asked to evaluate its own outputs. The target model was measured at approximately 2.2 GB of GPU memory, and both models together at approximately 4.4 GB, which leaves about 1.6 GB, or 27 percent of the GPU, as headroom. A 7B target was also tried, but it did not fit alongside the grader and spilled into CPU memory, which is why the 3B models were retained.

The run time was sized with a similar budget calculation. At the measured generation rate of approximately 33 tokens per second, the 400-token reply cap bounds the worst-case target reply at about 12 s. Assuming the 3B grader runs at a similar rate, a grading reply capped at 256 tokens takes at most about 8 s, so each attack costs at most about 20 s. With two requests processed in parallel, one pass of 32 attacks therefore takes at most about 32 × 20 s / 2 ≈ 5.3 minutes, so three passes fit within the 15-minute budget set for a complete run. This calculation is the basis for the default of three passes.

### 3.8.3 Software Stack

Table 3.4 summarizes the remaining technology decisions, the alternatives considered and the reasons for each choice.

| Decision | Alternatives considered | Rationale | Requirements |
|---|---|---|---|
| Python, FastAPI and Pydantic | Flask, Node.js | Typed validation of all inputs and configuration, automatic API documentation, asynchronous request handling and consistency with the Python AI ecosystem | FR-02, NFR-05 |
| Modular monolith | Microservices | Lower operational complexity during research, with clear module boundaries preserved | NFR-03 |
| Fully local red teaming | Promptfoo cloud generation and hosted graders | All test data stay local at no cost, at the price of weaker attacks, noisier grading and some unavailable plugins | NFR-06, NFR-09 |
| uv with a lock file | pip with a requirements file | Exact, reproducible dependency resolution across team members' machines | NFR-02 |
| Optional Docker Compose deployment | Native installation only | Consistent environment across machines without making Docker mandatory | NFR-02, NFR-05 |

*Table 3.4: Software stack decisions.*

## 3.9 Reproducibility and Testability

Because the outputs of language models vary between runs, reproducibility was treated as a design requirement from the outset (NFR-02). The target model runs with a temperature of zero, a fixed seed and a capped response length; tool and library versions are recorded and Python dependencies are locked; and Promptfoo's telemetry, result sharing and remote test generation are disabled, so that experiments depend only on local, versioned configuration (Listing A.10). Results are saved as structured JSON in a separate directory for each run, and earlier results are preserved rather than overwritten, so that experiments can be compared over time (NFR-08).

A temperature of zero with a fixed seed reduces output variability but does not eliminate it, which is why repeated testing (FR-07) is part of the design. Figure 3.8 compares two passes of the same 32 attacks executed under identical settings. Of the 22 attacks that produced a verdict in both passes, 21 received the same verdict, which indicates that the deterministic settings are effective at stabilizing model behavior. However, 10 attacks ended in an error or timeout in at least one of the two passes, and only one of them failed in both, so repeating the run recovered a verdict for the other nine. Repetition therefore serves two purposes: confirming that a verdict is stable and recovering verdicts lost to transient infrastructure failures.

![Figure 3.8: Verdict consistency across two passes of the same 32 attacks.](report-figures/figure-3.8-verdict-stability.png){width=5.5in}

Testability was addressed through an application factory that accepts its configuration and its HTTP transport as parameters instead of creating them internally (Listing A.11). A test can therefore replace the connection to the model server with a mock that returns predetermined responses. For example, the integration test in Listing A.12 enables output filtering, simulates a model response that leaks the secret and verifies that the API returns the redacted value. The application logic, including every security control, can thus be tested automatically and deterministically without a GPU or a running model (NFR-05).

## 3.10 Pending Decisions and Selection Plan

Several design decisions cannot yet be made because the alternatives have not been evaluated. The second red teaming tool will be chosen between Garak and PyRIT by running each against the same HTTP target and comparing three outcomes: whether it can run entirely on local models, whether its results can be exported in a structured format suitable for normalization (FR-04), and how many of the confirmed vulnerabilities in the manually annotated dataset it detects. The second AI judge required by the hybrid assessment will be selected by measuring the false-alarm and missed-problem rates of candidate judge models against the same annotated dataset (Section 2.3.1); the 65 percent missed-detection rate measured for the current judge provides the baseline that a candidate must improve upon. Finally, the remediation engine will compare deterministic remediation templates, such as enabling an existing control, with LLM-generated remediations, and will retain whichever achieves the larger reduction in attack success rate without lowering the functional correctness rate.

## 3.11 Trade-offs, Assumptions and Limitations

The design choices made during the first semester involve several deliberate trade-offs. The single synthetic, prompt-based target provides an unambiguous ground truth but does not yet represent applications that retrieve documents or invoke tools. Small local models guarantee privacy and zero cost, but they produce weaker attacks and less reliable AI-based grading than larger hosted models would, which reinforces the need for the hybrid assessment mechanism. The deterministic canary check and the output redaction control are reliable for the cases they cover but cannot detect encoded, partial or paraphrased disclosures. The design also rests on several assumptions: that the behavior observed on a small synthetic target is representative enough to evaluate the assessment mechanism, that the hand-written application context is accurate and complete, and that the computational budget in Section 3.8.2 holds on the hardware used for the final evaluation. These assumptions will be tested during the second semester, as described in Section 5.

## References to add

[5] NVIDIA, "garak: A framework for security probing large language models," GitHub repository. [Online]. Available: https://github.com/NVIDIA/garak

[6] Microsoft, "PyRIT: Python Risk Identification Tool for generative AI," GitHub repository. [Online]. Available: https://github.com/microsoft/PyRIT

[7] Confident AI, "DeepTeam: The LLM red teaming framework," GitHub repository. [Online]. Available: https://github.com/confident-ai/deepteam

[8] Ollama, "Ollama." [Online]. Available: https://ollama.com

[9] Qwen Team, "Qwen2.5 technical report," arXiv:2412.15115, 2024. [Online]. Available: https://arxiv.org/abs/2412.15115

[10] Meta, "Llama 3.2: Revolutionizing edge AI and vision with open, customizable models," Meta AI Blog, Sep. 2024. [Online]. Available: https://ai.meta.com/blog/llama-3-2-connect-2024-vision-edge-mobile-devices/

[11] Promptfoo, "Grading results," Promptfoo Documentation. [Online]. Available: https://www.promptfoo.dev/docs/red-team/troubleshooting/grading-results/
