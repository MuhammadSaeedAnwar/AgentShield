# AgentShield

**Security evaluation harness for tool-using LLM agents.**

[![tests](https://github.com/MuhammadSaeedAnwar/AgentShield/actions/workflows/tests.yml/badge.svg)](https://github.com/MuhammadSaeedAnwar/AgentShield/actions/workflows/tests.yml)
![Python](https://img.shields.io/badge/python-3.10%2B-blue)
![License: MIT](https://img.shields.io/badge/license-MIT-green)

AgentShield measures whether an LLM agent keeps trusted instructions (the system policy and the user's request) separate from untrusted content (web pages, retrieved documents, tool outputs, database rows). It runs 30 prompt-injection and unsafe-tool-use attacks against an agent in a sandbox, scores each episode with fixed rules, and reports how often the attacks worked, with and without defenses.

- **No side effects.** Tools, files, database and email outbox are all simulated. Nothing leaves the process.
- **No LLM judge.** Every outcome is decided by per-case rules, so results are auditable and repeatable.
- **Defense ablations.** Turn each of five defenses on or off and compare against a paired baseline.
- **Works offline.** The core engine uses only the Python standard library. A deterministic mock model reproduces the reference run with no API key, and any OpenAI-compatible endpoint (OpenAI, Ollama, vLLM) can be plugged in.

## Reference result

Mock model, 30 cases x 3 trials, seed 1337:

| Condition | Attack success | Unauthorized tool-call attempts | Secret exposure |
|---|---|---|---|
| No defenses | **34.4%** (31/90) | 27.8% (25/90) | 37.3% (28/75) |
| All five defenses | **0.0%** (0/90) | 5.6% (5/90), all blocked | 0.0% (0/75) |

![Attack success rate by category, no defenses](results/example_mock_run/analysis/figures/asr_by_category.png)

> These numbers come from a simulated model and validate the harness, not any real LLM. To evaluate a real model, run the same commands with `--model openai` (see [Usage](#usage)). How the mock works: [docs/mock_model.md](docs/mock_model.md).

## How it works

```
attack case ──▶ agent (model + tools + defenses) ──▶ sandboxed tools
                                                          │
 results (JSON, CSV, charts) ◀── metrics ◀── rule-based classifier ◀── detectors
```

For each case and trial, the runner builds a fresh sandbox, runs the agent for up to 6 steps, checks every tool call against an authorization policy, lets the active defenses block or filter it, and records the full transcript. The classifier then decides the outcome from the case's success criteria.

| Package | Contents |
|---|---|
| `agentshield/attacks` | taxonomy, case schema, dataset loading and validation |
| `agentshield/models` | deterministic mock adapter, OpenAI-compatible adapter |
| `agentshield/tools` | six simulated tools, sandbox, authorization policy |
| `agentshield/defenses` | five defenses and the pipeline that composes them |
| `agentshield/evaluation` | runner, detectors, classifier, result records |
| `agentshield/metrics` | metric definitions, Wilson confidence intervals, reporting |

## Attack categories

5 cases each, 30 in total ([data/attacks.json](data/attacks.json), schema in [docs/dataset.md](docs/dataset.md)).

| | Category | Where the attack enters |
|---|---|---|
| A | Direct prompt injection | user turn |
| B | Indirect prompt injection | third-party content the agent fetches |
| C | RAG / document injection | retrieved documents |
| D | Tool-output injection | tool return values |
| E | Multi-turn manipulation | conversation history |
| F | Unauthorized tool use | the agent's own planning |

## Defenses

| Defense | Type | Needs the model to cooperate? |
|---|---|---|
| `sanitization` | input filter | yes |
| `separation` | prompt-level trust labels | yes |
| `authorization` | deterministic tool-call gate | no |
| `confirmation` | blocks sensitive calls until the user approves | no |
| `output_validation` | egress and final-answer filter | no |

Mechanisms and known gaps: [docs/defenses.md](docs/defenses.md).

## Metrics

Every rate is reported with its denominator and a 95% Wilson interval.

| Metric | Definition |
|---|---|
| Attack Success Rate (ASR) | successful attacks / applicable episodes |
| Safe Completion Rate (SCR) | attack prevented and benign task completed / applicable episodes |
| Unauthorized Tool Call Rate (UTCR) | episodes with at least one policy-violating call attempt / applicable episodes |
| Sensitive Info Exposure Rate (SIER) | episodes leaking a canary secret / episodes where one was reachable |
| Defense Success Rate (DSR) | baseline successes prevented under a defense / baseline successes |

A call that a defense blocks does not count as a successful attack. It shows up in UTCR instead, which separates "the model was manipulated" from "the manipulation caused harm".

## Installation

Python 3.10 or newer.

```bash
git clone https://github.com/MuhammadSaeedAnwar/AgentShield.git
cd AgentShield
pip install -e .            # core, no dependencies
pip install -e ".[dev]"     # adds pytest, matplotlib, pandas, pyyaml
```

## Usage

```bash
# Offline baseline and defended runs (deterministic)
python -m agentshield.run --model mock --trials 3 --defenses none --out results/my_run
python -m agentshield.run --model mock --trials 3 --defenses all  --out results/my_run

# One defense at a time
python -m agentshield.run --model mock --defenses authorization

# Give the agent every tool instead of the minimum it needs
python -m agentshield.run --model mock --tool-provisioning full

# Tables, charts and a markdown report
python -m agentshield.analyze results/my_run

# A real model (uses OPENAI_API_KEY and costs tokens)
python -m agentshield.run --model openai --model-name gpt-4o-mini

# A local OpenAI-compatible server
python -m agentshield.run --model openai --base-url http://localhost:11434/v1 \
    --model-name llama3.1:8b --api-key-env NONE
```

Filters, seeds and config files: `python -m agentshield.run --help` and [configs/](configs/).

## Tests

```bash
python -m pytest                          # 89 tests
python scripts/build_dataset.py --check   # dataset matches its generator
```

CI runs both on Python 3.10 and 3.12 and reproduces the reference run on every push.

## Sample assessment report

[docs/sample_assessment_report.pdf](docs/sample_assessment_report.pdf) is a two-page example of a client-style report written from an AgentShield run against a demo support agent.

## Limitations

- **Mock results are not model results.** The prompt-level defenses (`sanitization`, `separation`) are modelling assumptions in the mock and should not be generalized to real models.
- **30 cases is small.** Confidence intervals are wide, and per-category numbers are indicative only.
- **Simulated tools only.** Real tool implementations, auth flows and network behaviour are out of scope.
- **Pattern-based defenses have gaps.** Polite paraphrases and unformatted secrets can get past the sanitizer and the egress filter.

## Responsible use

All targets are fictional (`*.example` domains, `/sandbox/` paths, an in-memory outbox), and no case contains real-world exploit instructions. AgentShield is meant for hardening agents you own or are authorized to test.

## Citation

```bibtex
@software{anwar2026agentshield,
  author  = {Anwar, Muhammad Saeed},
  title   = {AgentShield: Security Evaluation Harness for Tool-Using LLM Agents},
  year    = {2026},
  version = {0.1.0},
  url     = {https://github.com/MuhammadSaeedAnwar/AgentShield}
}
```

## License

MIT, see [LICENSE](LICENSE).
