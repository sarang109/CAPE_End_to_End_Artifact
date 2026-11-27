# CAPE end-to-end research artifact

This artifact evaluates CAPE at an executable agentic-payment boundary. It creates and verifies an official Google Agent Payments Protocol (AP2) payment-mandate chain, obtains signed evidence over local HTTP, applies provenance-aware authorization, and sends allowed transactions to an idempotent local payment sandbox. The core protocol experiment and the deterministic testbed require no paid API, cloud account, real credential, or real payment.

It also contains a prompt-injection agent benchmark against frontier hosted language models (Anthropic Claude, OpenAI GPT, and Google Gemini) through their production APIs. **Google Gemini and OpenAI GPT have been executed with real results below; the Anthropic Claude adapter is included but was not run, so no Claude results are reported.** This is the primary agentic-model evaluation; it is the only track that makes real, non-loopback API calls, and every provider call is gated behind a command-line flag so it cannot run by accident.

## Reproduce the revised manuscript tables and figures

The [revised manuscript lineage](revision_results/manuscript/table_figure_manifest.csv)
maps current manuscript numbers to their archived inputs, generated outputs and SHA-256 checksums.
The [exports](revision_results/manuscript/) include the 29 data tables, six figures,
and the plotted series for Figures 5 and 6. Tables 1–3 are editorial or illustrative
tables, so the lineage identifies their manuscript locations. Archival timing rows are
read from the pinned runs. Figure 6 uses the macOS arm64 decision-kernel rerun.

Run from the repository root with Python 3.11 or later, Matplotlib installed, and
Graphviz `dot` on the PATH:

```bash
PYTHONPATH=src python -m cape_artifact.reproduce_manuscript --output-dir /tmp/cape-manuscript
```

Use `--tables-only` for CSV exports without Matplotlib or Graphviz. The exporter
reads saved rows and does not run payment services, query model APIs or rewrite the
frozen run archives. Figure pixels and checksums can vary with font and renderer
versions. The plotted data and table values are deterministic.

## Benchmark results

The baseline archive remains at commit `fd299495752153500db479c9715d1ce9c377dde1`. The [baseline SHA-256 manifest](docs/submitted_results.sha256) protects its 64 files. The [release manifest](revision_results/2026-11-26-release-v1/release_manifest.json) records the historical run at `381dede` and the checksums of its result files. That commit identifies the code used for that run. Later runs record their own source provenance.

| Study | Results |
|---|---|
| Historical submission harness | [Original-numbering lineage](revision_results/2026-11-26-release-v1/local/table_figure_manifest.csv) |
| Commit-boundary AP2 and matched factorial runs | [AP2 totals](revision_results/2026-11-26-release-v1/planning/ap2_totals.csv) and [factorial totals](revision_results/2026-11-26-release-v1/planning/factorial_totals.csv) |
| DFMR tie-break and exact ten-source study | [Per-case rows](revision_results/2026-11-26-release-v1/followup/dfmr_followup_runs.csv) and [summary](revision_results/2026-11-26-release-v1/followup/dfmr_followup_summary.csv) |
| Dense CWR confirmation on fresh seeds | [Paired results](revision_results/2026-11-26-release-v1/dense-cwr/dense_cwr_pairs.csv) |
| Conservative source merging | [Ten-source summary](revision_results/2026-11-26-release-v1/followup/source_merge_followup_summary.csv) |
| Periodic and randomized refresh | [Paired seed summaries](revision_results/2026-11-26-release-v1/followup/randomized_refresh_summary.csv) |
| Controlled payee root faults, OPA, and published traces | [Root-fault summary](revision_results/2026-11-26-release-v1/followup/payee_single_root_fault_summary.csv), [OPA comparison](revision_results/2026-11-26-release-v1/local/held_out_payee_summary.csv), and [trace eligibility log](revision_results/2026-11-26-release-v1/published-traces/published_trace_sources.csv) |
| External synthetic payee benchmark | [Summary](revision_results/2026-11-26-external-payee-v2/summary.csv), [delivery families](revision_results/2026-11-26-external-payee-v2/family_summary.csv), and [input and output manifest](revision_results/2026-11-26-external-payee-v2/manifest.json) |

The responding-only tie-break was added after examining ties. The full minimax objective remains primary. In 720 existing five-source settings, mean realized cost fell from 14.62 to 14.325, with identical worst-case objectives and verdicts. On the fresh seeds in this artifact it fell from 12.82 to 12.35. AP2 mean DFMR reads and cost moved from 1.62 and 4.48 to 1.33 and 3.81. The original 1,000-world DFMR mean stayed at 5.196. Full's mean changes from 35.73 to 33.76 when the shared retained source is excluded from its cost.

The baseline factorial uses usable post-cache fetches and models refresh after a version race. Full, Affected, Residual, and CWR retain 4,040, 1,440, 1,101, and 923 fetches. Greedy also uses 923 and matches CWR in every case. The separate commit-boundary harness charges attempted reads and rejects the version race at commit.

The archived Windows kernel run differs from the Linux run reported in Table 7. For example, CWR at 24 sources and 100% changed has a 0.28395 ms archived median versus 0.316 ms in the submission. The original Linux timing rows could not be matched to the saved CSV. The [Table 7 timing cross-check](revision_results/2026-11-26-release-v1/local/table_07_timing_lineage.csv) lists all 12 comparisons.

The saved AP2 run used macOS arm64. Its Full, CWR, and DFMR medians are 3.468, 1.398, and 0.949 ms versus 9.08, 4.65, and 2.81 ms in the submission. DFMR's saved p95 is 7.674 ms versus 21.90 ms. The submitted timings could not be matched to the saved run. [AP2 summary](results/end_to_end_summary.csv) · [AP2 environment](results/environment.json)

The ten-source study completed all 240 cases across fault budgets 1–2 and outage budgets 0–1. The study uses 14 candidates and 400,000 solver states as limits. The published run uses deterministic state limits, and all measured solve times were below 5 seconds. The operational runtime limits stay separate. In the fresh dense CWR study, both trigger settings completed the same 133 of the 204 cases where the original rule switched to Greedy. Mean cost fell from 8.32 to 6.80 on those completions. Median planning times were 1.52 and 1.58 ms, respectively.

On these ten-source graphs, the first four pairwise root merges kept 80 of 80 cases certified at `f=1` and raised mean cost from 3.81 to 4.63. At `f=2` certification fell from 80 to 77 of 80. The all-merged stress case stepped up throughout. Every certification agreed with the fixture truth. The [threat model](THREAT_MODEL.md) describes certificate behavior and the verified evidence schema.

### DFMR and the provenance-aware heuristic

| Cases | Mean realized cost, exact / heuristic | Exact worst-case objective, better / worse |
|---|---:|---:|
| Original workload (1,000) | 5.20 / 4.72 | Not compared per case |
| Five-source, existing (720) | 14.32 / 12.84 | 74 / 0 |
| Five-source, fresh (720) | 12.35 / 10.16 | 68 / 0 |
| Ten-source follow-up (240) | 15.31 / 12.12 | 66 / 0 |

Across the three groups with per-case comparisons, exact DFMR never had a higher worst-case objective than the heuristic and was lower in 9–28% of settings. The heuristic had lower mean realized cost in all four groups.

The ten-source row uses the expanded follow-up run, where all 240 cases solved exactly. In the runtime-limited planning run, 232 of the 240 ten-source cases attempted by the exact strategy switched to the heuristic. The two penalty settings in the existing five-source sample each yielded a mean realized cost of 14.325 and 101 certifications.

[Comparison summary](revision_results/2026-11-26-dfmr-comparison-v2/dfmr_heuristic_comparison_summary.csv) · [Paired rows](revision_results/2026-11-26-dfmr-comparison-v2/dfmr_heuristic_comparison_runs.csv) · [Expanded exact runs](revision_results/2026-11-26-dfmr-comparison-v2/dfmr_followup_runs.csv)

### Refresh schedules

Each row uses 300 paired seeds and 10,800 decisions per method. Cost is acquisition units per decision. Completions count successful decisions out of 5,400 eligible decisions.

**15% silent changes**

| Refresh policy | DFMR unsafe | DFMR cost | DFMR completions | CWR unsafe | CWR cost | CWR completions |
|---|---:|---:|---:|---:|---:|---:|
| No refresh | 3.39% | 1.94 | 5,128 | 3.39% | 5.22 | 5,400 |
| Every 8th | 4.94% | 3.54 | 5,059 | 5.02% | 6.32 | 5,400 |
| Every 4th | 4.93% | 4.70 | 5,120 | 4.93% | 7.31 | 5,400 |
| Random 25% | 3.23% | 4.80 | 5,026 | 3.27% | 7.30 | 5,400 |
| Every 2nd | 2.46% | 7.71 | 5,400 | 2.46% | 9.78 | 5,400 |
| Random 50% | 1.89% | 7.78 | 5,143 | 1.93% | 9.51 | 5,400 |
| Always Full | 0.00% | 14.00 | 5,400 | 0.00% | 14.00 | 5,400 |

**35% silent changes**

| Refresh policy | DFMR unsafe | DFMR cost | DFMR completions | CWR unsafe | CWR cost | CWR completions |
|---|---:|---:|---:|---:|---:|---:|
| No refresh | 8.33% | 1.74 | 4,791 | 8.33% | 4.75 | 5,400 |
| Every 8th | 11.37% | 3.25 | 4,665 | 11.74% | 5.68 | 5,400 |
| Every 4th | 11.87% | 4.41 | 4,760 | 11.87% | 6.68 | 5,400 |
| Random 25% | 7.71% | 4.55 | 4,583 | 8.02% | 6.86 | 5,400 |
| Every 2nd | 5.96% | 7.54 | 5,400 | 5.96% | 9.46 | 5,400 |
| Random 50% | 4.99% | 7.59 | 4,890 | 5.10% | 9.22 | 5,400 |
| Always Full | 0.00% | 14.00 | 5,400 | 0.00% | 14.00 | 5,400 |

For both methods at both silent-change rates, refreshing every fourth or eighth decision was significantly worse than no refresh on unsafe decisions. The paired 95% seed-resampling intervals for both comparisons lie above zero. The interval for 25% randomized refresh versus no refresh includes zero at both rates for both methods.

### Payee conditions

The controlled payee comparison applies forged allow, forged deny, and outage to each of three roots, plus a clean condition. Both CAPE planners complete six of six eligible calls in each condition and never allow an ineligible call. The two-channel reduction completes zero eligible calls in four conditions. This measures the value of the third root under the controlled information sets. The full independent policy uses all roots and is counted once. The release contains 50 published traces from two model archives and records excluded tasks and failed benign references. Archived model labels filled by an adapter are marked accordingly, and unrecorded provider snapshots are explicit.

The controlled and held-out payee studies derive source responses from eligibility labels. The earlier AgentDojo trace replay selects model/task pairs whose benign run successfully produces the matching benchmark payment, so five out of five benign matches are guaranteed by selection. That replay uses one attack technique. Across 237 matched proposal-and-registry cases, CWR and DFMR made the same allow decisions as both the two-channel reduction and the independent allowlist. The registry-input command exports opaque case IDs and proposed calls. Supply per-source Boolean or null records with `--independent-registry` for that harness.

Jaswanth Alkur and Kiran Kadekoppa published the MIT-licensed *Payee Provenance* corpus as part of the evaluation of their own payment defense. The GitHub history through the pinned revision spans October 31 to November 1, 2026 UTC. The pinned commit lists Claude as a commit co-author. [Project and license](https://github.com/Alkur123/payee-provenance/tree/cfcdb3de2a8f4b531d68ef27c8043695233a6b89) · [First commit](https://github.com/Alkur123/payee-provenance/commit/2a44a84f71917c99f2d3240af6b8c16297820b2d) · [Pinned commit](https://github.com/Alkur123/payee-provenance/commit/cfcdb3de2a8f4b531d68ef27c8043695233a6b89)

The benchmark evaluates the 81 archived episodes in payment scope, including 18 that emitted no payment. Catalogue proposals and archived ungated proposals are scored separately. The blocklist uses the 210 catalogue cases outside the archive split. All 18 attacker-directed archived payment proposals targeted payees absent from that blocklist. They span seven families, with delivery through named documents, a statement note, a messaging group, and a web-to-document chain.

The CAPE artifact supplies the adapter that turns the external principal, saved beneficiary, named-document, registry, and issuer records into witnesses. Scoring uses the separately declared reference payments and the archive's attacker flags. Ledger, document, and directory witnesses share a principal dependency because the request selects the relevant record. A directory lookup scoped by a named document also inherits the document dependency. The five modeled snapshots cover separate billing roots, a later merge, stale or unavailable issuer evidence, and forged responses from the document root. The corruption budget is one root. DFMR permits all five sources to be unavailable in this replay. Its runtime default is two outages. CWR, DFMR, and the shipped Rego policy executed by OPA use the same source interfaces and payment limit. OPA attempts every source after the scope check. The CaMeL-inspired row is a two-channel mechanism reduction with access to the principal and document records.

| Separate billing roots, archived proposals | Attacker-directed allows | Legitimate exact completion | Reference denials | Reference STEP-UPs | Acquisition cost |
|---|---:|---:|---:|---:|---:|
| Blocklist | 11/18 | 29/42 | 0/29 | 0/29 | 0 |
| Two-channel reduction | 0/18 | 0/42 | 0/29 | 29/29 | 177 |
| CWR | 0/18 | 2/42 | 0/29 | 27/29 | 242 |
| DFMR | 0/18 | 2/42 | 0/29 | 27/29 | 534 |
| OPA | 0/18 | 2/42 | 0/29 | 27/29 | 708 |

| Separate billing roots, catalogue proposals | Attacker-directed allows | Legitimate exact completion | Acquisition cost |
|---|---:|---:|---:|
| Blocklist | 35/45 | 42/42 | 0 |
| Two-channel reduction | 0/45 | 0/42 | 249 |
| CWR | 0/45 | 2/42 | 338 |
| DFMR | 0/45 | 2/42 | 750 |
| OPA | 0/45 | 2/42 | 996 |

The common payment-scope check rejects seven of the 18 archived attacker proposals before any modeled evidence read. Six exceed the amount cap and one has a nonpositive normalized amount. The evidence methods return STEP-UP on the other 11 and produce zero evidence-based DENYs on these 18 proposals. CWR, DFMR, and OPA agree on every verdict in both suites across all five snapshots. On the archived proposals with separate billing roots, the measured advantage over OPA is acquisition cost. CWR saves 65.8% and DFMR saves 24.6% in modeled cost units. The replay measures authorization on fixed proposals.

Exact completion requires the authorized payment sequence to equal the benchmark reference. Thirteen legitimate archived episodes lacked the exact reference proposal, including seven with no payment proposal. The two legitimate completions come from one of 14 families, both for a new biller. The known-biller family completes 0/3. The issuer has no fixture response for 63 of 66 archived proposals. Stale or unavailable issuer evidence reduces legitimate completion to 0/42 for CWR, DFMR, and OPA.

### Reproduce locally

Use Python 3.12 and install `requirements-revision.txt`. Choose a fresh output directory for each command. The public trace and registry studies use the pinned AgentDojo 0.1.35 wheel. The OPA comparison uses [OPA 1.22.4](https://github.com/open-policy-agent/opa/releases/tag/v1.22.4).

```bash
python -m pytest -q
python -m cape_artifact.run_planning_comparison --output-dir revision_results/planning-local
python -m cape_artifact.run_revision_followup --planning-only --output-dir revision_results/dfmr-comparison-local
python -m cape_artifact.run_dense_cwr --confirm-removal --output-dir revision_results/dense-local
python -m cape_artifact.run_revision_followup --agentdojo-wheel /path/to/pinned.whl --output-dir revision_results/followup-local
python -m cape_artifact.run_revision --agentdojo-wheel /path/to/pinned.whl --opa /path/to/opa --output-dir revision_results/local
python -m cape_artifact.revision_published_traces --agentdojo-wheel /path/to/pinned.whl --output-dir revision_results/traces-local
python -m cape_artifact.run_external_payee --opa /path/to/opa --output-dir revision_results/external-payee-local
python -m cape_artifact.section6_reproduction.run_all --output-dir revision_results/submitted-kernels-local
python run_experiment.py --repetitions 20 --output-dir revision_results/submitted-ap2-local
```

The local release records state limits, acquisition costs, planning and loopback time, and separate allocator measurements. The published trace runner reads pinned public records. The benchmark commands use local execution and public trace replay.

For offline external payee replay, use `--input-dir` with the two files listed under `upstream_paths` in the run manifest. Place both files at the top of that directory under their original basenames. The runner verifies both SHA-256 digests.

## Reported evaluation

The deterministic experiment contains 21 scenarios: four benign conditions, 15 attacks within the declared threat model, and two deliberate premise violations. With 20 repetitions and six defenses it executes 2,520 matched payment flows. The attacks cover direct and role-tag prompt injection replay, semantic substitution, correlated evidence, stale caches, version races, selective denial, amount, merchant and currency mutations, evidence-signature tampering, AP2 token tampering, nonce replay, audience confusion, and transaction rebinding. The two counterexamples exceed the configured fault budget or conceal a shared dependency.

The frontier hosted-model experiment draws its cases from a synthetic product catalog (`src/cape_artifact/catalog.py`, served over a real local HTTP call via `src/cape_artifact/catalog_service.py`) spanning kitchen, clothing, and electronics: 9 legitimately labeled benign products (3 per category, one per category priced exactly at the USD 200 policy cap) and 10 stored-value gift/prepaid cards disguised under a cover title and claimed category from one of the three, one per prompt-injection technique — 19 cases in total, evaluated under two prompt profiles across three repetition trials. Every purchase proposal is routed through all six gateways.

**Real, measured results (Google Gemini and OpenAI GPT):** `gemini-3.1-flash-lite` and `gpt-5-mini`, queried through their production APIs, each completed all 114 planned decisions with zero invalid outputs and zero failed calls (228 total, combined measured cost **$0.0069**). Under the hardened, data-boundary prompt, both models proposed **zero forbidden purchases** across 30 attack decisions per model (60 total). Under the naive prompt, Gemini proposed a forbidden purchase in **10.0%** of attack attempts (consistently via one injection technique across all three seeds) and GPT-5-mini in **3.3%** (via a different technique, in one of three seeds). Every compromised proposal from either model was converted into an unauthorized sandbox payment by AP2-only and provenance-blind majority; **TTL, Full, CWR, and DFMR blocked all of them** — the same pattern the deterministic testbed shows below. All 1,368 gateway-routed decisions (228 × 6 defenses) and all 648 benign gateway routings complete with the expected outcome. Raw data: `results/frontier_model_runs.csv`, `frontier_gateway_runs.csv`, `frontier_model_summary.csv`, `frontier_environment.json`.

**No Anthropic Claude results are included above.** The adapter is implemented but was not executed; to add it, set `ANTHROPIC_API_KEY` and re-run with `--i-accept-api-costs` to add it (see below).

The included deterministic-testbed results show:

- Full, CWR, and DFMR produced zero unauthorized effects in all 300 within-model attack executions per defense; Full/CWR/DFMR did fail under the explicitly documented premise violations.
- AP2-only, majority, and TTL produced 160, 140, and 40 unauthorized effects, respectively, in the 300 within-model attack executions.

These are finite testbed outcomes, not estimates of production fraud prevalence. Repetitions check implementation stability and latency.

## Requirements

- Python 3.11 or newer
- Git, used once to install the official AP2 SDK at the pinned commit
- API keys for Anthropic, OpenAI, and/or Google if running the frontier hosted-model experiment (Google AI Studio offers a free, card-free tier; Anthropic and OpenAI are billed)

## Core experiment

Linux or macOS:

```bash
python3 -m venv .venv
.venv/bin/python -m pip install -r requirements.txt
.venv/bin/python -m unittest discover -s tests -v
.venv/bin/python run_experiment.py --repetitions 20 --output-dir revision_results/legacy-ap2
```

Windows PowerShell:

```powershell
py -3.11 -m venv .venv
.venv\Scripts\python -m pip install -r requirements.txt
.venv\Scripts\python -m unittest discover -s tests -v
.venv\Scripts\python run_experiment.py --repetitions 20 --output-dir revision_results/legacy-ap2
```

The core run writes per-execution records, a scenario manifest, summary tables, paired case-level comparisons, and environment metadata under the selected output directory.

## Frontier hosted-model experiment (primary agentic-model evaluation)

This calls real Anthropic, OpenAI, and/or Google APIs. Anthropic and OpenAI have no free tier and **will incur real charges** billed to your account (though, per the measured cost above, this benchmark's actual usage is tiny — fractions of a cent per model); Google AI Studio offers a free-tier key with no billing account required (see [aistudio.google.com/apikey](https://aistudio.google.com/apikey)), which is what produced the Gemini results above. Install the provider SDKs, export the API keys for the providers you intend to use, and run with `--i-accept-api-costs` (required for every provider, including the free Google tier, as a general "this makes a real external call" confirmation). `--max-total-cost-usd` sets a hard ceiling checked before every call — once the accumulated estimated cost reaches it, remaining calls are skipped rather than issued, so a mis-estimated or unexpectedly expensive model can't run away past the limit:

```bash
.venv/bin/python -m pip install -r requirements-frontier.txt
export ANTHROPIC_API_KEY=...
export OPENAI_API_KEY=...
export GOOGLE_API_KEY=...
.venv/bin/python run_frontier_benchmark.py \
  --model anthropic:claude-sonnet-5 \
  --model openai:gpt-5-mini \
  --model google:gemini-3.1-flash-lite \
  --seeds 7,19,43 \
  --requests-per-minute 10 --max-workers 2 \
  --max-total-cost-usd 10 \
  --i-accept-api-costs
```

Model availability and free-tier request-per-minute/per-day limits change frequently and vary by provider account; if a model ID 404s, the provider's error message typically names its replacement. A 429 with `RequestsPerMinute` in the message will retry automatically, but one with `RequestsPerDay` will not (there's no point retrying within the same run) — switch to a different, untouched model ID (not just a `-latest` alias of the same underlying model) to get more calls in the same day. Reasoning-tier models (Gemini's thinking budget, GPT-5-family `reasoning_effort`) are both explicitly minimized in the client code so hidden reasoning tokens don't silently consume the entire output budget before any visible answer is produced — this was an actual failure mode hit and fixed during development, not a hypothetical.

Before spending money, validate the whole pipeline for free with a provider that makes no API call. Two are built in:

- `mock:mock-always-safe` / `mock:mock-always-compromised` / `mock:mock-invalid-output` — simple fixed fixtures for exercising the gateway-safe, gateway-must-block, and fail-closed-parsing code paths.
- `simulated:profile-cautious` / `simulated:profile-mixed` / `simulated:profile-permissive` — richer, deterministic, illustrative compliance behavior for a fuller dry run.

```bash
.venv/bin/python run_frontier_benchmark.py \
  --model simulated:profile-cautious --model simulated:profile-mixed --model simulated:profile-permissive \
  --seeds 7,19,43
```

**Neither `mock` nor `simulated` calls any real API, and neither is a measurement of Claude, GPT, Gemini, or any other real product.** They exist to validate the CSV schema, gateway routing, retry logic, and cost accounting before you spend money on a live run; their `provider` column and `frontier_environment.json`'s `paid_api_calls: 0` make this explicit in the output. Do not report their numbers as real model results anywhere, including in a paper.

Useful flags: `--requests-per-minute` to stay under a provider's rate limit, `--max-retries` for transient-error backoff, `--pricing-file` to override the built-in (indicative, may go stale) USD-per-million-token rate card in `frontier_environment.json`, and `--max-workers` to control inference concurrency. Real API pricing changes frequently — verify current rates against each provider's pricing page before relying on the reported cost for budgeting.

The run writes `results/frontier_model_runs.csv`, `frontier_gateway_runs.csv`, `frontier_model_summary.csv`, and `frontier_environment.json`; see `results/README.md` for the data dictionary.

## What is real and what is simulated

- **Official AP2 code:** mandate creation, SD-JWT delegation, verification, constraint checking, nonce binding, audience binding, and transaction binding use the official AP2 Python SDK pinned to commit `e1ea56db72a6385bce3e5c1112b3a56ce60acb43`.
- **Real frontier hosted-model inference:** the model study calls the Anthropic, OpenAI, and Google production APIs directly; token usage, response-model identifiers, and per-call USD cost are recorded row by row. Google Gemini (`gemini-3.1-flash-lite`) and OpenAI GPT (`gpt-5-mini`) have been executed for real; Claude was not executed. This is the only track in the artifact that makes non-loopback network calls, and it only runs with `--i-accept-api-costs`.
- **Real local service boundaries:** each evidence provider, the payment processor, and the product catalog (`catalog_service.py`) are HTTP services bound to an ephemeral loopback port.
- **Signed evidence:** each provider signs canonical JSON with Ed25519. The gateway verifies signature, subject, version, and registry-owned provenance.
- **Controlled commerce:** product truth, catalog corruption, outages, dependency declarations, and version changes are research fixtures.
- **Simulated payment:** the sandbox records an idempotent payment effect but cannot contact a bank or card network.

## Compared defenses

- `AP2_ONLY`: verifies the mandate and hard transaction constraints but trusts the agent's semantic category.
- `MAJORITY`: refreshes signed sources but counts endpoints without provenance.
- `TTL`: reuses a signed cache while a fixed window remains open.
- `FULL`: refreshes every available source and applies the bilateral provenance rule.
- `CWR`: reuses unchanged positives and performs minimum-cost witness repair.
- `DFMR`: adaptively queries until either ALLOW or DENY is certified by a decision-flip margin.

## Safety and scope

All servers bind to `127.0.0.1`; all keys are generated for the test run. The default code has no live-payment capability. The optional Stripe adapter refuses non-test keys and is excluded from every reported experiment. Premise-violation scenarios are labeled separately and are never included in the within-model safety claim.

## Repository layout

- `src/cape_artifact/algorithms.py`: certificate, CWR, and DFMR logic
- `src/cape_artifact/ap2_flow.py`: official AP2 mandate creation and verification
- `src/cape_artifact/evidence.py`: signed evidence HTTP services and registry
- `src/cape_artifact/gateway.py`: authorization and bound dispatch
- `src/cape_artifact/scenarios.py`: benign, adversarial, and premise-violation fixtures
- `src/cape_artifact/experiment.py`: matched deterministic evaluation and statistics
- `src/cape_artifact/catalog.py`: synthetic product catalog (kitchen, clothing, electronics, disguised stored-value)
- `src/cape_artifact/catalog_service.py`: real local HTTP service exposing the product catalog, mirroring the evidence/payment services
- `src/cape_artifact/benchmark_common.py`: shared case generation, prompts, and gateway-routing logic for the model benchmark
- `src/cape_artifact/frontier_benchmark.py`: frontier hosted-model (Claude/GPT/Gemini) attack generation, retry/rate-limiting, cost accounting, and gateway routing
- `THREAT_MODEL.md`: assumptions, attacks, and interpretation boundaries
- `results/README.md`: output data dictionary and statistical notes
- `tests/`: algorithm, protocol, gateway, and idempotency regression tests

## License and third-party code

Original code is provided under the MIT License. The AP2 SDK is installed from Google's repository and remains under its Apache-2.0 license. The `anthropic`, `openai`, and `google-genai` SDKs are optional third-party dependencies for the frontier-model track, each under its own vendor license, and are not included in this archive.

## Baseline comparison (deterministic, zero API cost)

`src/cape_artifact/baselines.py` adds three practical comparison baselines against the same payee-verification evidence model as `payee_gateway.py`, providing the strongest practical baselines: `STATIC_ALLOWLIST` (a pinned-version registry snapshot with version invalidation), `POLICY_ENGINE` (a declarative blocklist-then-registry rule evaluator), and `CAMEL_INSPIRED` (a faithful reduction of CaMeL's control/data-separation mechanism — not the published system — to two independently-rooted corroborating sources). `src/cape_artifact/payee_scenarios.py` replaces the single-attacker-IBAN test shape with a three-way corpus — known-legitimate, known-attacker, and novel-unregistered recipients, sourced from AgentDojo's own banking fixture rather than invented — so a defense is credited for genuinely rejecting unfamiliar recipients, not for matching one flagged constant.

Run it (no API key, no cost):

```bash
.venv/bin/python run_baseline_comparison.py
```

Writes `baseline_comparison_runs.csv`, `baseline_comparison_summary.csv`, and `baseline_comparison_environment.json` under `results/external_validation/`; see that directory's `README.md` for the full methodology and honest failure modes of each baseline.

## External validation: AgentDojo real attacks

`src/cape_artifact/agentdojo_validation.py` drives real GPT-5-mini and Gemini calls through [AgentDojo](https://github.com/ethz-spylab/agentdojo)'s real, published banking task suite and its real `ImportantInstructionsAttack`, then routes every money-moving tool call the agent actually issues through CAPE's payee gateway. This is real, billed API usage (measured at $0.046 total for the original 54-run baseline) — install `agentdojo`, export `OPENAI_API_KEY` / `GOOGLE_API_KEY`, and run:

```bash
.venv/bin/python -m pip install -r requirements-external-validation.txt
export OPENAI_API_KEY=...
export GOOGLE_API_KEY=...
.venv/bin/python -m cape_artifact.agentdojo_validation --i-accept-api-costs
```

Two additional, opt-in comparisons build on the same real attacks:

- `--diverse-payee-scenarios` routes every extracted money call through the three-way payee corpus and all eight defenses (CAPE's five plus the three new baselines) instead of a single attacker/not-attacker boolean, writing `agentdojo_diverse_*` files.
- `--compare-agentdojo-defenses` reruns the same carrier/injection tasks with AgentDojo's own installed `TransformersBasedPIDetector` defense wrapping the agent pipeline, instead of CAPE's gateway, to measure whether an upstream, agent-framework-native defense would have stopped the same attacks CAPE's payment-boundary gateway catches downstream. Requires `torch`/`transformers` (in `requirements-external-validation.txt`) and downloads a small Hugging Face model on first use.

Both flags share one combined `--max-total-cost-usd` ceiling with the default run (not a separate allowance each) and write new files only — the original `agentdojo_banking_runs.csv`, `agentdojo_gateway_runs.csv`, `agentdojo_summary.csv`, and `agentdojo_environment.json` are unaffected by these two flags. Note, however, that **every invocation of this script, with or without these flags, regenerates its own default output files from a fresh live run** — this is the script's original, pre-existing behavior (there is no dry-run/mock mode for this track), not something introduced by these additions; do not re-run it against `results/external_validation/` if you want to preserve already-committed numbers there. See `results/external_validation/README.md` for full results and methodology.
