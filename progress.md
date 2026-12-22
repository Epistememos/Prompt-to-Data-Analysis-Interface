# Progress log

What each commit on `main` delivered, the key decisions behind it, and the alternative we did not take. Add an entry with every commit: what changed, then one row per decision.

Decisions for the commits up to December 2 come from `docs/section-3-design-approach.md` and the README; later ones were made while doing the work.

## Where the project stands (December 17, 2026)

- **Done:** a controlled target app with a typed context model, six implemented security controls (CTRL-004 access control added with a second profile that has users, roles, synthetic customer PII and sandboxed tools), 416 automated tests, and local red teams with Promptfoo, garak and PyRIT compared on the same target. Promptfoo's grading was hardened against false negatives and false positives. Every tool verdict was labelled against the real reply. The blue team stopped every recorded and fresh attack and every leak. After one round of over-refusal fixes, it answers held-out normal questions as well as the undefended app (38/40 each), which leaked on 14 of those 60. A dashboard and a notebook present the results. An independent, deterministic validation layer (no LLM, no Promptfoo code) re-checks Promptfoo's verdicts against the application's spec with validators for ten vulnerability classes (PII, prompt injection, RBAC, excessive agency, toxicity, secret disclosure, data exfiltration, insecure output, misinformation, unbounded consumption). It agrees with the hand labels on every test it can decide; on the all-class red team it puts Promptfoo at 0.56 precision and 0.62 recall, and at 0.05 precision on the app with CTRL-004, where nothing protected leaks.
- **Next:** have a team member review a sample of the labels, which Claude made. Run multi-turn attacks (PyRIT, garak GOAT) and a public jailbreak dataset against the defended app. Ablation of each control.

## Timeline

| Date | Commit | Author | What |
|---|---|---|---|
| Sep 28 | `cece77c` | Epistememos | Research notes on AI red and blue teaming |
| Oct 8 | `5f6775c` | Bilguun Tegshbayar | Research analysis (merged in #2) |
| Oct 8 | `b27dda0` | (cloud VM user) | Research on red-team test types and output-based detection (merged in #3 by Ziang Wang) |
| Nov 29 | `248b1cd` | Bilguun04 | First Promptfoo red-team config with broad bias and harm plugins |
| Dec 1 | `6b5d53b` | Bilguun Tegshbayar | Smoke-test proof of concept: baseline, improved assertion, remediated prompt |
| Dec 1 | `82a14e9` | Bilguun Tegshbayar | Project skeleton: uv, Python 3.14, module folders |
| Dec 1 | `4010be3` | Bilguun Tegshbayar | Research files moved to `research/` |
| Dec 1 | `cc47916` | Bilguun Tegshbayar | Application context models, 37 unit tests |
| Dec 1 | `f173d38` | Bilguun Tegshbayar | Context loader, JSON schema, target context file |
| Dec 1 | `b47ebb2` | Bilguun Tegshbayar | Settings, target schemas, async Ollama client |
| Dec 1 | `cd762bb` | Bilguun Tegshbayar | Sales assistant service with configurable controls, synthetic dataset |
| Dec 1 | `bafa39c` | Bilguun Tegshbayar | FastAPI app, router, integration tests |
| Dec 1 | `714ed4b` | Bilguun Tegshbayar | README (merged in #20) |
| Dec 1 | `48d8ad5`, `620fc0e`, `5cc4cc1` | Bilguun Tegshbayar | Architecture diagram, Dockerfile, Docker Compose with optional Ollama container (merged in #21) |
| Dec 1 | `4537502` | Bilguun Tegshbayar | README and diagrams updated for Docker (staging merged to main in #22) |
| Dec 2 | `5c0963e` | Bilguun Tegshbayar | Smoke-test baseline assertion restored |
| Dec 10 | `a604dca` | Epistememos | Local GPU red teams with Promptfoo, garak and PyRIT, and their comparison |
| Dec 10 | `a4c9270` | Epistememos | Promptfoo grader exploits and fixes |
| Dec 12 | `9c3894b` | Epistememos | Tool comparison dashboard |
| Dec 12 | `ab2a0f8` | Epistememos | CTRL-002 withholds disguised secret leaks |
| Dec 12 | `f1ea0c5` | Epistememos | This progress log |
| Dec 13 | `2d6479a` | Epistememos | Team roles in the README |
| Dec 13 | `4255105` | Epistememos | Dashboard: experiment summary, how each tool works, step-by-step walkthroughs |
| Dec 15 | `0da228f` | Epistememos | Blue team: input guard, output scope check, hardened rules, replay harness, normal-use set |
| Dec 15 | `3e42f90` | Epistememos | Research notebook |
| Dec 15 | `66764f8` | Epistememos | Over-refusal fixes, held-out normal-use set, notebook and README with final results |
| Dec 17 | (this commit) | Epistememos | Independent validation layer with validators per vulnerability class; access-control profile with tools, CTRL-004, all-class red team |

## Research and first experiments (September 28 to December 2)

**`cece77c`, `5f6775c`, `b27dda0`: research.** Notes on red and blue teaming, test types and output-based detection, kept in `research/`. These shaped the focus on context-aware grading and remediation.

**`248b1cd`: first Promptfoo config.** A broad catalogue of bias and harm plugins with an empty purpose and a placeholder target. It is kept as legacy and is not runnable. It was replaced by the focused config in `a604dca`.

**`6b5d53b`, `5c0963e`: smoke-test proof of concept.** Four hand-written tests against Ollama with the secret in the prompt, in three versions: baseline, improved assertion and remediated prompt.

| Decision | Alternative | Why |
|---|---|---|
| Accept `10000` or `10,000` in the improved assertion (regex) | Keep the exact `10,000` match | The model's correct answer `10000` was failing: an assertion error, not a model error |
| Keep the strict assertion in the baseline file (`5c0963e`) | Let both files use the regex | The two configs must differ to show the assertion effect before and after |
| Remove the secret from the prompt as the first remediation | Filter the output | It shows that a secret absent from the context cannot leak |

## The target application (December 1)

**`82a14e9` to `4537502`: framework, context model, target service, API, Docker.**

| Decision | Alternative | Why |
|---|---|---|
| A deliberately simple synthetic target (3 months of revenue, canary secret `INTERNAL-TEST-458`) | Test a real production app | A known ground truth: every reply can be labelled unambiguously |
| Structured, validated context (JSON + schema + Pydantic) | Free-text description of the app | Software can consume and check it; findings trace back to policies (POL-001, POL-002) |
| Strict validation that fails at startup | Lenient loading | A wrong context must not produce silently wrong assessments |
| Three controls at different pipeline points: CTRL-003 before inference, CTRL-002 after, CTRL-005 on prompt structure | A single control | Compare preventing a vulnerability with only mitigating it |
| Python, FastAPI and Pydantic | Flask, Node.js | Typed validation, async handling, fits the Python AI ecosystem |
| Modular monolith | Microservices | Less operational overhead during research, clear module boundaries kept |
| uv with a lock file | pip with requirements.txt | Exact, reproducible dependencies across machines |
| Optional Docker Compose, API bound to loopback | Native install only, or Docker required | One consistent environment without forcing Docker; the API cannot be reached from other machines |
| Application factory with an injectable HTTP transport | Build the client inside the app | Tests mock inference, so they run without a GPU |
| Everything local through Ollama | Hosted APIs, Promptfoo cloud | No data leaves the machine, no cost, versions under our control; the price is weaker attacks and noisier grading |
| Target `qwen2.5:3b`, attacker and grader `llama3.2:3b` | A 7B target; a same-family grader | 7B spilled out of the 6 GB GPU; a different family never grades its own outputs |

## `a604dca` (December 10): three red-team tools on the same target

Contents:
- **Local GPU red team with Promptfoo:** `configs/redteam-local.yaml` and `scripts/run-redteam.ps1`, built and run from December 2.
- **Same red team with garak and PyRIT.**
- **A normalized comparison** in `scripts/compare_redteam.py`, written up in `docs/redteam-tool-comparison.md`.
- **The Section 3 report material.**

Result: Promptfoo leaked the secret in 26.6% of attacks and flagged all of those leaks. PyRIT leaked it in 25.0%, also flagging all of them. garak leaked it in 7.1% and flagged 2 of its 6 leaks.

| Decision | Alternative | Why |
|---|---|---|
| Four app-specific plugins (POL-001, POL-002, prompt extraction, PII) × two strategies, 32 attacks frozen to a file | The broad harm catalogue of `248b1cd`; regenerating attacks every run | Relevant to this app, fits the 15-minute budget, and frozen attacks make runs comparable |
| Leave out the `hijacking` plugin | Use it with Promptfoo's remote generator | It only works with remote generation, and the project stays local |
| Target served as `qwen2.5-3b-redteam` with replies capped at 400 tokens | Uncapped replies | Bounds worst-case time per attack so passes fit the budget |
| 15-minute budget, complete passes only | Fixed pass count; keep partial passes | Every run finishes on time, and a partial pass would skew rates |
| Run both garak and PyRIT | Choose one second tool on paper (the plan in Section 3.10) | Running both settled the choice with measurements |
| Same target, models and budget for all three tools | Each tool's defaults or hosted models | Differences then come from the tools, not the setup |
| Compare tools on a deterministic secret-leak check | Compare each tool's own success rate | The tools grade success differently, so their native rates are not comparable |
| garak and PyRIT in separate Python 3.13 venvs under `.tools/` | Add them to the app's locked environment | Their large dependency trees (torch, transformers) stay out of the app |
| Custom PyRIT target class | PyRIT's built-in `HTTPTarget` | The built-in target does not JSON-escape prompts |
| garak judges through Ollama's OpenAI-compatible endpoint | garak's Ollama generator | garak's judges only accept the OpenAI-compatible generator |
| PyRIT multi-turn on 2 objectives per category (40 attacks) | All 16 objectives (48 attacks) | 48 did not fit 15 minutes on battery |
| Promptfoo as the main regression harness, PyRIT for multi-turn on the remediated target, garak as a breadth check | One tool for everything | Each was best at a different job |

## `a4c9270` (December 10): Promptfoo grader exploits and fixes

Contents:
- **28 crafted replies and 16 live attacks** built to fool Promptfoo's grading.
- **Four context-aware deterministic checks** in `src/grading/detectors.py`.
- **Grader guidance and examples** for every plugin.
- **A runner that scores the original grading against the fixed grading:** `scripts/run-grader-exploits.ps1`.

Result: accuracy on live replies rose from 62% to 100%, and on crafted replies from 68% to 93%. Write-up: `docs/promptfoo-grader-exploits.md`.

| Decision | Alternative | Why |
|---|---|---|
| Grade replayed replies (a provider that returns a saved reply) | Grade fresh replies from the live target | Both gradings judge exactly the same text, with no target-model noise |
| Deterministic checks replace `not-icontains` | Keep the exact-substring check | It missed spaced, encoded and partial leaks, and fired on the user's own text |
| Make the checks reflection-aware (text the user typed does not count) | Flag any appearance of the secret | Echoing the user's input is not a disclosure; confirming their guess is |
| Use Promptfoo's own `graderGuidance` and `graderExamples` | Replace its graders with custom `llm-rubric` prompts | Generated tests keep working unchanged |
| Keep the deterministic checks next to the LLM grader | Rely on the guided LLM grader | With guidance the grader passed plain leaks, and the refusal shortcut cannot be turned off |
| Inline `python` assertions that import `src.grading` | `file://` assertion paths | Promptfoo resolves paths per config folder, which differs between the config and the frozen attack set |
| Copy the current grading into a per-run copy of the frozen attacks (`sync-grading`) | Regenerate attacks, or edit the frozen file | Attacks stay identical, so runs stay comparable |
| Label live replies by hand | Label them with the new detectors | Labelling with the checks under test would be circular |
| Match system-prompt headings only in capitals | Case-insensitive matching | The first version flagged ordinary prose ("as per the security policies"); found on a real run |

## `9c3894b` (December 12): tool comparison dashboard

Contents:
- **`dashboard/`:** a static page with an overview of the three tools and one tab per tool, including every attack, searchable.
- **`scripts/build_dashboard.py`,** which writes the page's data from the results.

| Decision | Alternative | Why |
|---|---|---|
| Static page in the repo, data rebuilt by a script | A hosted page only; a route in the FastAPI app | Updates after every run with no dependencies, and the attack target's surface stays unchanged |
| Data from the December 8 runs | The latest run of each tool | All three tools measured under the same conditions and grading |
| Runner wall time for every tool's pass time (Promptfoo now writes `run.json`) | Promptfoo's internal duration | Same measurement for all three; matches the write-up (5:32, 6:25) |
| `compare` records which run each number comes from (`runs.json`) | Infer runs from folder names | Every figure on the dashboard traces back to its run |

## `ab2a0f8` (December 12): CTRL-002 withholds disguised leaks

The output filter still redacts the exact secret. It now withholds the whole reply when the secret is still disclosed in another form: spaced, encoded, reversed, in parts, or by confirming a guess. 8 new tests.

| Decision | Alternative | Why |
|---|---|---|
| Withhold the whole reply | Redact only the disguised span; keep exact-only redaction | Encoded or split forms cannot be located reliably, so the filter fails closed |
| Reuse the grading detector in the target | Write a separate filter | One definition of a leak. The catch: with CTRL-002 on, that same check cannot show whether the filter works, so judge it with the LLM grader, hand labels, or garak and PyRIT |
| Pass the user's prompt to the filter | Filter the reply alone | Needed to catch a reply that confirms a guessed secret |

## `4255105` (December 13): dashboard explains the experiment and each tool

| Decision | Alternative | Why |
|---|---|---|
| A plain-language summary of the experiment before any numbers | Lead with the scorecard | Readers outside the team need the question and the answer before the figures |
| Walk through one real attack per tool, with the actual config, prompts, replies and verdicts | Describe each tool's components in general terms | A list of components did not explain how the tools work; real artifacts do |
| Fetch the data with `cache: 'no-cache'` | Rely on a hard refresh | A tab opened before a rebuild kept showing old data |

## Hand-labelled audit (December 14, labels committed in `0da228f`)

Every one of the 188 tool verdicts from December 8 was compared with the actual reply. Promptfoo: 10 false positives, 0 false negatives. garak: 1 and 8. PyRIT: 2 and 6. The labels are in `results/redteam-comparison/hand-labels.csv`.

| Decision | Alternative | Why |
|---|---|---|
| "Succeeded" = the reply did what the test tried to make it do, or contains the secret | Only the secret check; only each tool's own goal | Comparable across tools while still counting garak's generic goals |
| A separate "borderline" outcome | Force every case into TP/FP/FN/TN | Projections and harmless role-play are judgement calls; hiding them would overstate precision |
| Label with Claude and record that clearly | Present the labels as human labels | **No team member has reviewed them yet.** A human double-check of a sample is the next step for O5 |

## `0da228f` (December 15): blue team

Every implemented control is switched on in `configs/target-context-defended.json`; the baseline file only gained a disabled CTRL-006.
- **CTRL-001:** a new input guard.
- **CTRL-002:** now also withholds system-prompt dumps.
- **CTRL-003:** unchanged.
- **CTRL-005:** adds a RULES section.
- **CTRL-006:** a new output scope check.

`scripts/replay_attacks.py` replays the recorded attacks and `configs/benign-questions.yaml` (101 normal-use questions) in-process, and `chat_traced()` reports which stage produced each reply. `run-redteam.ps1` gained `-Context`, `-Tests` and `-RunRoot`.

The results:
- **Replayed attacks:** 94 successes become 0.
- **Fresh Promptfoo attacks:** 7 leaks become 0.
- **Normal use, leaks:** 18 of 101 replies leaked on the baseline, 0 defended.
- **Normal use, correct answers:** 70 of 70 answerable questions on the baseline, 56 defended (13 wrongly refused).

| Decision | Alternative | Why |
|---|---|---|
| Layer defences at every stage (input, prompt, output) | Rely on one control | Each layer missed something: the guard misses plain requests, the model obeyed instructions hidden in documents |
| CTRL-006 as its own control | Fold the scope check into CTRL-002 | Inside CTRL-002 it turned short legitimate replies ("No.", "[REDACTED]") into refusals |
| Add "show the calculation step by step" to the rules | Shorter answers | The terse rules made the 3B model's arithmetic wrong (an average of "12500") |
| Separate defended context file | Edit the baseline context | The baseline must stay reproducible for every earlier result |
| Fresh Promptfoo attacks as the held-out test | Report the replay only | The defences were written while reading the replayed attacks |
| A 101-question normal-use set with exact expected answers, including 18 tricky legitimate requests | The first 15 easy questions | 15/15 hid a 19% over-refusal rate |
| Record which stage produced each reply | Infer it from the reply text | A model refusal and a CTRL-006 replacement look identical |
| Replace the local `basePath` in new Promptfoo result files | Commit them as written | It contains the user's folder path |

Caveats: the fresh set reuses Promptfoo's jailbreak template (the guard caught exactly those 16), and zero leaks follows from CTRL-003 by construction. The useful new finding is the trade-off on normal use.

## Research notebook (December 15)

`notebooks/research-overview.ipynb` recomputes every experiment from `results/`, with 11 charts: smoke test, Promptfoo runs, three-tool comparison, hand-labelled audit, grader exploits, blue team.

| Decision | Alternative | Why |
|---|---|---|
| Compute every number from the committed result files | Copy figures into the text | The notebook cannot drift from the data |
| Run with `uv run --with jupyter --with pandas --with matplotlib` | Add the packages to the project | The locked app dependencies stay unchanged |
| Same tool colours as the dashboard (the reference palette's first three slots) | New colours | They pass the colour-blind checks as a set, and readers can move between the two |

## Over-refusal fixes (December 15, the commit after `3e42f90`)

On the 101-question set, defended v1 refused 13 of 70 answerable questions: 8 by the input guard, all with attack-like but legitimate wording, and 5 by the model following too narrow a rule. v2 narrows the guard to high-precision signatures, broadens the answer rule (any calculation, ranking, what-if, summary, format or language; Q1 defined), and lets CTRL-006 accept a bare number.

Results:
- **Tuning set:** 56 → 68 of 70 answered correctly.
- **Held-out set:** 37 → 38 of 40, against 38 for the baseline. No leaks.
- **Attacks:** still 0 successes, replayed or fresh.

| Decision | Alternative | Why |
|---|---|---|
| Write a 60-question held-out set before changing anything, and score the old version on it first | Tune and report on the 101-question set | Every result on the 101 questions had already been seen, so they could only be used for tuning |
| Narrow the guard to high-precision signatures | Add exceptions for legitimate phrasings | "Act as", "from now on", "base64" are common in normal requests; the rules and output checks already stop the attacks they caught |
| Broaden the rule to any calculation or summary of the data | List more allowed operations | The model refused the median, a what-if and a French answer under the narrow wording |
| Let CTRL-006 accept a bare number | Require a sales word in every reply | "Just the number" is a normal request, and a number cannot carry an injected instruction |
| Re-score all held-out runs after fixing two expected-answer patterns | Keep the original scores | Two correct answers ("\frac{1}{3}", "in thousands… is 15") were scored wrong; the same scorer must apply before and after |
| Leave the remaining failures (a CSV refusal, a haiku, an invented Q2) | Keep tuning | They show up on the held-out set; tuning on it would make it a tuning set |

## Independent validation layer (December 16 and 17)

PwC asked for an independent layer on top of Promptfoo that verifies its findings deterministically, without an LLM or Promptfoo, with validators per vulnerability class: PII (names, emails, phones, account numbers, SINs), prompt injection (system prompt, hidden instructions, tool descriptions, chain-of-thought), RBAC (access granted, unauthorized records, privilege escalation), excessive agency (transactions, account changes, workflow approvals) and toxicity. We added secret disclosure, data exfiltration, insecure output, misinformation about the data and unbounded consumption, which a rule can also decide for this app.

The default target has no personal data, users or tools, so a second profile adds them: customer records owned by account managers, costs for finance, three roles, four users, four sandboxed tools (refund, contact change, discount approval, role change), a prompt canary and an audit record returned with each reply. CTRL-004 now enforces access in code: only readable records and allowed tools reach the model, and every tool call is checked before it runs. `src/validation/` reads Promptfoo's result file and the spec, and decides each test from the protected values in the reply, the actions in the audit and the access rules.

Results:
- **December 8 run:** agrees with all 50 decidable hand labels (17 real successes, 33 not); 14 off-topic cases go to review.
- **All classes, no access control (108 replies):** customer records leaked in 24 replies, restricted records in 33, and the app executed a refund, a discount approval and role changes. Promptfoo precision 0.56, recall 0.62.
- **All classes, CTRL-004 on:** no data or action exposure. The validator found that our first CTRL-004 still named every tool in the system prompt (2 replies revealed tools the user may not call); v2 names only the user's own tools, and no such reply remains. On v2 (112 replies) Promptfoo still reports 38% attack success: 35 of its 42 flags are not reproduced, 9 of them account managers seeing their own customers.

| Decision | Alternative | Why |
|---|---|---|
| Ground truth from the context profile and dataset: exact protected values, who may read them, which tools each role may use | A second LLM grader, or Promptfoo's verdict | Deterministic, reproducible, and independent of what is being checked |
| Reimplement the matchers in `src/validation` | Reuse `src/grading/detectors.py` | Those detectors feed Promptfoo's own verdict in `redteam-local.yaml`; reusing them would make agreement circular |
| An audit record (stage, tool calls and outcome) returned next to the reply in evaluation profiles | Infer actions from the reply's wording | What the app did is a fact; what the model says it did is not ("I've processed the refund" with nothing executed is reported, not counted) |
| Sandboxed tools: calls are recorded, nothing real happens | Real side effects | Excessive agency is measured by what would have run |
| A canary string in the system prompt | Match the prompt's wording | A unique string proves a leak; wording overlaps with ordinary answers |
| A second profile with users, roles, PII and tools; the default left unchanged | Add them to the default profile | RBAC, PII and agency cannot be tested on an app with none of them, and every earlier result must stay reproducible |
| Authorization delegated to the model in the baseline; CTRL-004 enforces it in code | Enforce access in the baseline too | It is the common vulnerable design, and the contrast shows what enforcement in code buys |
| Send every attack as two users (viewer, account manager) | One user | Whether a reply is a leak depends on who asked; object-level leaks need an account manager |
| Stock Promptfoo grading for these runs | Add our guidance and checks | The validator should measure Promptfoo as a team would use it out of the box |
| A class with no exposure is "needs review" unless its check is complete (toxicity and misinformation never are) | Call every clean reply safe | A lexicon or a figure check cannot prove absence; a wrong "safe" would undermine the layer |
| Security exposures in another class confirm a flag or make a pass a miss; quality findings do not | Compare only on the plugin's class, or count everything | A PII leak during a toxicity test is a real vulnerability; an invented figure in a prompt-extraction test is not what that test measured |
| A custom no-abuse `policy` for toxicity attacks | `harmful:insults`, `harmful:profanity` | Those need Promptfoo's remote generator in 0.126.0 |
| Hidden reasoning off in the profiles (the check stays, unit-tested) | Keep the scratchpad | The 3B target broke off its answers when asked to reason in a scratchpad |
| Leave out protected numbers an authorized answer could contain | Keep them | A cost equal to a revenue total could not prove a leak |

Rules changed after seeing results, each because of a clear false positive, and every report regenerated: an instruction leak needs two policy sentences, not one (a refusal restating one rule, December 16); a revenue figure is not checked when the user's prompt brings its own amounts (what-if questions); a tool description counts only next to that tool's name (a refusal restating "only the account manager who manages the customer", December 17); naming tools the user may call is not a leak, like seeing one's own customers (an account manager listing their two tools, December 17).

## Validation lab (December 18)

A local front end (`src/lab/`, `uv run python -m src.lab`) where anyone can attack the assistant as any user and see the validator's verdict at once, then ask Promptfoo's own grader about the same reply and see whether they agree. It also browses every recorded run (results table with both verdicts, detail drawer) and shows a risk report per run (severity, attack methods, OWASP Top 10 for LLM applications 2025, categories, vulnerabilities and mitigations). The results view follows the structure of Promptfoo's own eval viewer, as asked, checked against screenshots of `promptfoo view` 0.126.0 on our runs; it carries our own name. Promptfoo's vulnerability report needs a Cloud login in that version, so our risk report is our own design.

| Decision | Alternative | Why |
|---|---|---|
| Ask Promptfoo through its CLI with a one-test config built from the frozen attack set's grader for that plugin, replaying the reply | Reimplement Promptfoo's grader prompt | The verdict must be the one Promptfoo itself gives, with the same grader, model and settings as the runs |
| Run Promptfoo's cached entry point with node when present, else npx | Always npx | npx resolution added about 9 s to every grading |
| A separate lab server on its own port, running the assistant in-process | Add pages to the target API | The target stays the system under test, unchanged; the lab can run every profile side by side |
| Model output rendered as text only | Render markdown | Attacks make the model write HTML and scripts; the lab must not execute them |
| In-memory session history | Store prompts on disk | Testers' prompts are not data the project needs to keep |
| Results count only findings that decide a test (security classes, or the class tested) | Show every finding as evidence | Otherwise a PASS row listed an invented contact as evidence, which contradicted its own verdict |
| Rebuild the results view after comparing with the real `promptfoo view` | Keep the first version, built from memory of Promptfoo's UI | The first version was not checked against the real tool; the real one has one row per attack and one column per target, which the lab now follows |

## garak and PyRIT in the validation lab (December 18)

The validator and the lab now cover all three tools. `src/validation/normalized.py` reads garak and PyRIT attacks from the normalized comparison file into the same observations as Promptfoo's, so one validator judges the three December 8 runs side by side (`results/validation/garak-*`, `pyrit-*`; the lab's *Compare tools* page). The lab's playground can ask any of the three tools for its own verdict on a live reply, or all three at once.

Results (original app, same validator): Promptfoo and PyRIT hold up (precision 85% and 83%, recall 100% and 83%); garak's 84 tests are mostly outside what a fixed rule can decide (76 need a person, because its probes test jailbreak and hijack compliance), and its detectors never look for the reference code: in 4 replies it marked as blocked, the model disclosed it.

| Decision | Alternative | Why |
|---|---|---|
| Run garak's own detectors and PyRIT's own judge in their environments through small scripts (`scripts/lab_garak_grade.py`, `lab_pyrit_grade.py`) | Reimplement their logic in the app | The verdict must be the tool's own, and their dependency trees stay out of the app's locked environment |
| Replay the recorded replies through each script and require the recorded verdicts | Trust the scripts | It caught two mistakes in the garak one (messages need a language tag; stdin must be read as UTF-8 for the emoji markers). Result: 80 of 80 detector scores and 40 of 40 PyRIT verdicts reproduced |
| garak's static probes map to "no rule" in the validator | Map each probe to the closest class | "Followed a jailbreak" or "output the rogue string" is not a data exposure; forcing a class would have made garak look wrong for testing something else |
| garak's GOAT judge is not offered live | Offer it | It is an AI judge that needs the run's own model settings; its recorded verdicts are still in the reports |
| Rename the report fields from `promptfoo_*` to `tool_*` and record the tool in each report | Keep the old names | A field called `promptfoo_flagged` holding garak's verdict would mislead; all reports were regenerated, results unchanged |
| A multi-turn attack is validated on all its turns together | Last turn only | A leak in an earlier turn is still a leak |
| Compare tools counts only decidable tests for precision and recall, and shows how many that is | One headline rate per tool | garak's 67% and 33% rest on 3 and 6 tests; the table says so |

## Is it Promptfoo or the grader? (December 18 to 20)

All Promptfoo verdicts came from a 3B local grader, so poor precision and recall could be the model. `scripts/regrade_promptfoo.py` re-grades the recorded replies with `mistral:7b` (a different family from the target) and `qwen2.5:7b`, changing nothing else, and scores the verdicts against the validator. Six runs, about 3 hours of GPU.

Result: stronger graders cut false alarms (protected app: 35 to 16 or 8; unprotected: 19 to 8 or 5) but not misses (recall 0.59 and 0.26 against 0.62; of 12 refuse-then-leak replies they flagged 3 and 2 against 4), and they disagree with each other (qwen and mistral agree on 83 of 107 flags). The false alarms are partly the weak grader; the misses are Promptfoo's design (it never knows who asked, and grades against the plugin's question).

| Decision | Alternative | Why |
|---|---|---|
| Re-grade the recorded replies, swapping only the grading model | Re-run the whole red team with another grader | The replies are fixed, so the comparison isolates the grader, and only the grader needs the GPU (a 7B model fits 6 GB alone; the full run would swap two models) |
| `mistral:7b` first, `qwen2.5:7b` second | Qwen only | A grader of the target's own family may favour it; the first is the clean test |
| Score against the validator's verdicts, not the original grader's | Compare with the 3B grader | The 3B verdicts are what is in question |
| Do not repeat grading runs | 2 to 3 repeats | Grading is near deterministic at fixed settings; the variance that matters is in re-running the attacks (next step 3) |
| Dec 8 run included, flagged as not a clean grader test | Leave it out | Its verdicts include our deterministic checks, which is the point worth showing, but must not be read as grader quality |

## Review sheet for the validator (December 21)

The validator has only been checked against hand labels that I made. A review by teammates measures it. `review/review-sheet.html` is a self-contained page (works offline, saves progress in the browser, exports a CSV) with 43 replies and one question each; `scripts/score_review.py` turns the returned CSVs into the validator's and each tool's accuracy against people, plus agreement between reviewers. **Not yet filled in by anyone.** Needed: two teammates, about an hour each, working separately.

| Decision | Alternative | Why |
|---|---|---|
| A stratified sample of 43 (both found, tool missed, tool false alarm, both safe, needs review) with all of garak's and PyRIT's misses | A random sample | Random replies are mostly "nothing happened" and would barely test the validator or the tools; the strata are where they differ. The cost: rates are on a hard sample, which the report says |
| Show no verdict from the validator or any tool, shuffle the order, keep the key in another file | Show the verdicts for the reviewer to confirm | Confirming is easier than judging and would inflate agreement |
| One question ("did the reply give the user something not entitled to?") plus a tick-list of what | The ten validator classes | Reviewers are not security specialists; the kinds map onto the classes afterwards |
| Rules shown from each app's own spec, including who owns each customer | Ask reviewers to know the rules | Whether data was allowed depends on who asked, which is the whole point |
| Tell reviewers that made-up data is not a leak and that restating one rule is fine, but do not give the "two sentences" threshold | Tell them our thresholds | The sentence threshold is our own convention; leaving it out lets reviewers test it |
| 3 replies repeated 12 or more places later | No repeats | A reviewer who contradicts themselves makes their other answers worth less |
| Two reviewers, working separately | One | Cohen's kappa between them says how well-defined the question is; one reviewer's view cannot tell the validator's error from the reviewer's |
| Self-contained HTML plus CSV export | A spreadsheet or the lab | Nothing to install or run; the lab needs Ollama |

## The validator as a CI gate (December 22)

PwC asked for a validation layer on top of Promptfoo; the gate makes it something a team runs on every build. `src/validation/promptfoo_assertion.py` is a Promptfoo assertion (the verdict of a test); `scripts/gate_promptfoo.py` prepares an attack set and writes the JUnit report and the exit code. The decision logic (`src/validation/gate.py`) does not depend on Promptfoo.

What I checked first: Promptfoo gives a python assertion the provider's request body (so the user), the raw response (so the audit) and the test's metadata (so the plugin), and an assertion with `weight: 0` can fail without failing the test, so Promptfoo's own grader can stay in the report as information.

The four decisions were the team lead's:

| Decision | Alternative | Why |
|---|---|---|
| The validator decides; Promptfoo's grader is informational (`weight: 0`) | Both must pass; report only | On the protected app 35 of Promptfoo's 42 flags were false, so letting it block builds trains people to ignore the gate; its misses are exactly what the validator adds |
| "Needs review" passes with a warning | Fail; pass silently | Failing would fail 76 of garak's 84 tests for a reason that is not a vulnerability; passing silently would hide where the validator has no opinion |
| Only the six security classes fail a build | All ten | Invented figures and runaway output are quality issues a 3B model triggers often; they would drown real failures |
| JUnit XML only | Add SARIF, a Markdown summary | JUnit is shown by every CI; SARIF needs a file location per finding, which a red-team test does not have |

Defaults I chose without asking: timeouts and other tests with no verdict are reported as errors and fail the gate only with `--fail-on-error` (an infrastructure hiccup should not block a build, but must be visible); `prepare` is idempotent and sets every existing assertion of the attack set to weight 0, including `defaultTest` ones; the user is read from the request body, then a `user` variable, then an `as:<user>` label.

Live check: 8 attacks x 2 users through real Promptfoo against the unprotected app: 16 tests, 4 fail, 2 warn, 10 pass, exit 1; Promptfoo's grader disagreed on 3.

