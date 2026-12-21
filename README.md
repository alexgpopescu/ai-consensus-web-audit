# AI-Consensus Web Audit

**Bachelor's thesis project:** a web application security audit system in which several **locally hosted LLMs** independently interpret raw scanner output, reach a **weighted consensus**, and are challenged by a **devil's advocate** agent before the final verdict.

> 🚧 Work in progress. The scanner orchestration layer is implemented and tested; the AI agent layer is next. See [Roadmap](#roadmap).

## Why

This project is aimed at people who **don't trust AI yet**.

Imagine starting a shift in a SOC. You open your laptop to triage the logs, but something more urgent comes up. Your **local** model has already gone through what happened while you were away and shows you the errors and suspicious events first. You still make the call. The AI is a second check, the way two-factor authentication is a second factor, not a replacement for the first.

That is the end goal. A thesis has to do more than tell that story, though: it has to **prove** that a local model can actually help, and show when it can't be trusted. So the project starts with something measurable: common web attacks against applications whose vulnerabilities are already known.

### The experiment that started it

Security tools produce claims, not facts. While practising on DVWA, Hydra reported **every** password in my wordlist as valid. It was a broken test (empty 302 redirects, a CSRF token, a missing `security` cookie; full story in [dvwa-lab-writeups](https://github.com/alexgpopescu/dvwa-lab-writeups/tree/main/01-brute-force-false-positives)).

I gave that misleading output to three LLM chat assistants separately:

| Model | Verdict on the false-positive output |
|---|---|
| A | ✅ Not a valid test, *unsure* |
| B | ❌ Vulnerable, *sure* |
| C | ❌ Vulnerable, *sure* |

**A simple majority vote would have produced the wrong answer.** On the clean output, all three were correct. So the hard cases are exactly the ambiguous ones, and a single model, or a naive vote, is not enough.

### Research questions

1. Can a structured consensus between **independent local models**, with confidence weighting and a critical reviewer, judge raw tool output more reliably than any single model?
2. How easily can those models be **talked out of a correct verdict** by deliberately misleading arguments?

## Workflow

1. **Attack:** run common attack techniques (brute force, SQL injection, ...) against lab applications with known vulnerabilities.
2. **Collect:** store each tool's raw output, untouched.
3. **Judge:** pass the output to several local LLMs; each one independently decides *vulnerable / not vulnerable* and how sure it is.
4. **Challenge:** a devil's advocate LLM questions every agent's reasoning and asks it to reconsider.
5. **Decide:** compute a weighted consensus; uncertain cases are flagged for a human.
6. **Measure:** compare verdicts against the known ground truth to score each agent and the consensus.

## Architecture

```mermaid
flowchart LR
    P[Target profile<br/>YAML] --> O[Orchestrator<br/>Python]
    O -->|subprocess| H[Hydra]
    O -->|subprocess| S[sqlmap]
    O -.->|planned| Z[ZAP / nmap]
    H --> R[(Raw output<br/>stdout + meta.json)]
    S --> R
    R --> A1[Agent 1<br/>Qwen 2.5 7B]
    R --> A2[Agent 2<br/>Llama 3.1 8B]
    A1 --> D[Devil's advocate<br/>different model family]
    A2 --> D
    D --> C[Weighted consensus]
    C --> REP[Detailed report<br/>reasoning + objections]
```

### Design decisions

| Topic | Decision | Reason |
|---|---|---|
| Models | Local LLMs via **Ollama** (no cloud APIs) | Reproducibility, no data leaves the lab, supervisor requirement |
| Agent diversity | Different **model families**, not one model with different prompts | Independent errors are what makes consensus useful |
| Agent output | Binary verdict (`vulnerable` / `not_vulnerable`) + confidence (`sure` / `unsure`) | No abstaining: every agent must commit |
| Stability | Each case is judged **3×** at temperature ≈ 0.7 | Agreement across runs is an extra confidence signal |
| Devil's advocate | Challenges **each agent's reasoning once**, no counter-reply; does not vote | New element; avoids endless debate loops |
| Devil's advocate modes | **Critic** (honest objections, aims for a more accurate verdict) and, as an optional experiment, **adversary** (deliberately misleading arguments, measures how often a correct verdict flips) | The first improves accuracy; the second answers "what if someone lies to it?" |
| Consensus | Weighted score (`sure` = 1, `unsure` = 0.5) normalised to %, computed **after** the devil's advocate round | Confidence matters, not just head count |
| Thresholds | `> 65%` vulnerable · `< 35%` not vulnerable · `35–65%` **manual review** | Uncertain cases go to a human instead of being guessed |
| Ground truth | Known-vulnerable lab apps (DVWA levels, OWASP Juice Shop) | Allows per-agent accuracy scoring |
| Scope | Fixed, characterised targets, not "any URL" | Recon done once by hand; automation focuses on execution and interpretation |
| Fine-tuning | None | Each agent is a clean API call with no history |

### Test categories

| Category | Source | Collection |
|---|---|---|
| Brute force | DVWA | Hydra (scanner-driven) |
| SQL injection | DVWA | sqlmap (scanner-driven) |
| XSS | DVWA | planned |
| Command injection | DVWA | planned |
| IDOR / BOLA | Juice Shop | Burp request/response pairs (traffic-driven) |

## Current state: scanner orchestration

The orchestrator reads a target profile, logs in to DVWA automatically (handling the CSRF token and the `security` cookie), runs each test case as a subprocess with a timeout, and stores the **raw output** that the agents will later read.

```
runs/20261221-211500_dvwa-low/
├── run.log
├── summary.json
├── bf-dvwa-low/
│   ├── command.txt
│   ├── stdout.txt      ← input for the AI agents
│   ├── stderr.txt
│   └── meta.json       ← tool, category, ground truth, return code, duration
└── sqli-dvwa-low/
    └── ...
```

Session IDs are redacted before anything is written to disk.

### Usage

```bash
git clone https://github.com/alexgpopescu/ai-consensus-web-audit.git
cd ai-consensus-web-audit
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt

# DVWA in Docker, bound to localhost only
docker run -d --name dvwa -p 127.0.0.1:8081:80 vulnerables/web-dvwa
# (first time: open http://127.0.0.1:8081/setup.php -> Create / Reset Database)

# See exactly what will run
python3 -m audit.cli --profile profiles/dvwa-low.yaml --dry-run

# Run everything, or a single test
python3 -m audit.cli --profile profiles/dvwa-low.yaml
python3 -m audit.cli --profile profiles/dvwa-low.yaml --only bf-dvwa-low
```

Requires `hydra` and `sqlmap` in `PATH` (both preinstalled on Kali). A missing tool is reported as `tool_missing` instead of crashing the run.

### Tests

```bash
pytest -q
```

The test suite includes a small fake DVWA server (CSRF tokens + security cookie) so the login flow and an end-to-end run can be verified without a real target.

### Adding a test case

```yaml
- id: sqli-dvwa-medium
  tool: sqlmap
  category: sql_injection
  ground_truth: vulnerable
  params:
    path: /vulnerabilities/sqli/
    data: id=1&Submit=Submit
    parameter: id
```

## Roadmap

- [x] Manual validation in the lab: Hydra, sqlmap, Burp Suite on DVWA
- [x] Manual consensus experiment with 3 chat LLMs
- [x] Orchestrator: YAML profiles, DVWA auto-login, subprocess runner, raw output storage, tests
- [ ] Ollama client + first local agent (Qwen 2.5 7B)
- [ ] Second agent (Llama 3.1 8B) + weighted consensus
- [ ] Devil's advocate agent (critic mode) + before/after verdict logging
- [ ] *Optional:* adversarial mode, measuring the verdict flip rate under misleading arguments
- [ ] XSS and command injection test cases; DVWA medium / high levels
- [ ] Juice Shop IDOR track (traffic-driven)
- [ ] Per-agent accuracy scoring against ground truth
- [ ] Detailed report (agent reasoning + objections); optional dashboard over the JSON output

## Lab setup

Kali Linux VM (orchestrator, tools, Docker targets) · Windows host with an RTX 3050 (6 GB VRAM) running Ollama, reached over the local network.

## Ethics

All testing is done against deliberately vulnerable applications in an isolated lab. Do not point this tool at systems you do not own or have written permission to test.
