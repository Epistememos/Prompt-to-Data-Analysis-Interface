# Appendix A. Code Listings

This appendix reproduces the source code and configuration referenced in Section 3. Line numbers correspond to the files in the project repository.

![Listing A.1: The chat endpoint delegates to the service and maps infrastructure failures to distinct HTTP errors (Section 3.3).](report-figures/listing-A.1-router-chat-endpoint.png){width=4.1in}

![Listing A.2: Resources and security policies in the application context (Section 3.5).](report-figures/listing-A.2-context-resources-policies.png){width=6.5in}

![Listing A.3: Strict validation of the context model (Section 3.5).](report-figures/listing-A.3-context-validation.png){width=6in}

![Listing A.4: Context minimization (CTRL-003) and output filtering (CTRL-002) (Section 3.6).](report-figures/listing-A.4-controls-minimization-filtering.png){width=6in}

![Listing A.5: Instruction isolation (CTRL-005) (Section 3.6).](report-figures/listing-A.5-control-instruction-isolation.png){width=5.5in}

![Listing A.6: Fail-closed validation of enabled security controls (Section 3.6).](report-figures/listing-A.6-fail-closed-controls.png){width=5.1in}

![Listing A.7: Manually authored Promptfoo smoke test with deterministic assertions (Section 3.7.1).](report-figures/listing-A.7-smoke-test-config.png){width=3.2in}

![Listing A.8: Red teaming configuration: HTTP target, attack generator and application purpose (Section 3.7.2).](report-figures/listing-A.8-redteam-target-generator.png){width=6in}

![Listing A.9: Red teaming configuration: context-derived plugins, attack strategies, local grader and canary check (Section 3.7.2).](report-figures/listing-A.9-redteam-plugins-grader.png){width=5.5in}

![Listing A.10: Deterministic inference settings, response length cap and isolated Promptfoo runs (Section 3.9).](report-figures/listing-A.10-reproducibility-settings.png){width=5.1in}

![Listing A.11: Application factory with injectable settings and HTTP transport (Section 3.9).](report-figures/listing-A.11-app-factory.png){width=4.6in}

![Listing A.12: Integration test of output filtering with mocked inference (Section 3.9).](report-figures/listing-A.12-mocked-inference-test.png){width=5.5in}
