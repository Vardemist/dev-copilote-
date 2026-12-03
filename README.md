# Ares
this is ares
# ARES

ARES (Autonomous Research & Ethical Security) is a local-first, authorization-controlled Bug Bounty research agent.

## Phase 1 status

Phase 1 provides:

- Python package and terminal entry point
- Local SQLite database and migrations
- Audit logging with secret redaction
- Local configuration
- Fail-safe network mode settings
- Ollama/Qwen health checks
- Platform keyring integration
- Installation verification

No external target or security test is executed by Phase 1.

## Development setup

Requires Python 3.13 or newer.

```bash
python3 -m venv .venv
.venv/bin/python -m pip install --upgrade pip
.venv/bin/python -m pip install -e ".[test]"
pytest
```

## Windows setup

```powershell
py -3.13 -m venv .venv
.venv\Scripts\python.exe -m pip install --upgrade pip
.venv\Scripts\python.exe -m pip install -e ".[test]"
ares doctor
```

## Commands

```text
ares start
ares status
ares doctor
ares network status
ares network set direct|tor|offline
ares config show
```
