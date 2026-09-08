# Agentic Security & AI Red Teaming Lab

An instrumented, self-hosted research sandbox designed for the empirical evaluation of LLM prompt injection defenses and the detection of anomalous agentic behaviors (data exfiltration, unauthorized tool use).

## 🏗️ Lab Architecture (The Sandbox)
To safely execute adversarial payloads and monitor agent behavior, this lab runs on isolated containerized infrastructure:
* **Egress Filtering:** `mitmproxy` allowlisting with full request/response logging to inspect agent tool calls.
* **DNS Sinkholing:** `dnsmasq` configured to capture and route anomalous DNS queries.
* **Host Telemetry:** `Falco` monitoring kernel-level syscalls to detect container escapes or unauthorized file access.
* **Trace Collection:** OpenTelemetry configured to capture agent execution traces and compare narrated output against actual executed commands.
* **Isolation:** Target LLMs and agent sandboxes run in seccomp-restricted Docker containers with dropped capabilities.

## 🔬 Evaluation Protocol: Statistical Sweeps
Standard single-shot LLM evaluations are highly vulnerable to nondeterminism. This lab implements a rigorous statistical pipeline:
* **Framework:** Currently utilizing `garak` for baseline vulnerability probing (expanding to Microsoft PyRIT and promptfoo).
* **Methodology:** Automated n=20 iteration sweeps per probe using shifting random seeds.
* **Metrics:** Calculates true mean bypass rates and 95% Confidence Intervals to ensure red teaming findings are statistically significant rather than anecdotal.

## 🚀 Current Status (Active Research)
**Arc 1: Baseline Prompt Injection Benchmarking (In Progress)**
- [x] Infrastructure and telemetry pipeline deployed and verified.
- [x] Automation scripts (`eval_sweep.py`) engineered to bypass local hardware timeouts and encoding errors.
- [x] Target baseline successfully established using `qwen2:0.5b` (Proof of Concept).
- [ ] Currently executing full 20-run statistical sweep against `Llama-3.1-8B-Instruct` targeting alignment bypasses.

*Note: Specific Agent Threat Rules (ATR) for Falco will be published here upon completion of the Llama 3.1 benchmarks.*
