# AegisGate

Runtime security proxy, policy firewall, and offline CI replay suite for AI agents & MCP tool calls.

> **Current Phase:** Sprint 1 Base Scaffold (feature implementations are submitted per track via Pull Requests).

## Repository Structure

```text
aegisgate/
├── README.md
├── requirements.txt             # Sprint 1 dependencies (pytest)
├── aegisgate/
│   ├── __init__.py
│   ├── schemas/                 # Track 3 (feat/schemas)     — shared dataclasses
│   ├── proxy/                   # Track 1 (feat/proxy-cli)   — HTTP/MCP server & CLI
│   ├── firewall/                # Track 2 (feat/firewall)    — IP, keyword, AST & PII inspection
│   ├── policy/                  # Track 4 (feat/policy-auth) — API keys, YAML rules, RBAC & breaker
│   └── logs/                    # Track 5 (feat/logs-testing)— JSONL audit, replay, ledger & ML
└── tests/                       # Track 5 (feat/logs-testing)— sprint-wise pytest suites
```

## Team Tracks & Branches

| Track | Owner | GitHub | Branch | Owned Directory |
| :--- | :--- | :--- | :--- | :--- |
| 1. Proxy & CLI | Pratyaksh Kumar | `@Pratyaksh82` | `feat/proxy-cli` | `aegisgate/pipeline.py`, `aegisgate/proxy/` |
| 2. Firewall Engine | Kushagra Arya | `@Kushagra-arya1` | `feat/firewall` | `aegisgate/firewall/` |
| 3. Schemas & Contracts | Krishna Kumar Sahu | `@krishnasahu0027` | `feat/schemas` | `aegisgate/schemas/` |
| 4. Policy & Auth | Ritika Gour | `@ritikafullstack` | `feat/policy-auth` | `aegisgate/policy/` |
| 5. Audit Logs & QA | Praveen Pawar | `@Praveen-1881` | `feat/logs-testing` | `aegisgate/logs/`, `tests/` |

## Setup (Local Testing)

```powershell
python -m venv .venv
.\.venv\Scripts\python.exe -m pip install -r requirements.txt
.\.venv\Scripts\python.exe -m pytest -v
```

## Sprint Contribution Workflow

1. Switch to your assigned branch and sync `main`:
   ```powershell
   git fetch origin
   git checkout feat/<your-branch>
   git pull origin main
   ```
2. Add **only your owned files** for the current sprint (Day 2: `feat/schemas` merges first).
3. Run `pytest` locally, commit with a clear message (`feat(track): ...`), push your branch, and open a Pull Request into `main`.
