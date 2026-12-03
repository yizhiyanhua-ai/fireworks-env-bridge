# Contributing

`fireworks-env-bridge` welcomes new contract validators, recipe playbooks, harness hook adapters, and parity checks.

## Local Checks

Requirements: Python 3.9+ (`git`, `kubectl`, and `openssl` recommended for live checks).

```bash
python3 -m unittest discover -s tests -v
python3 -m py_compile scripts/*.py tools/*.py
python3 tools/distribution.py --check
./bin/feb doctor
```

## Rules for Contributors

1. All behavioral changes must ship with isolated temporary-directory tests in `tests/test_feb.py` using `FEB_STATE_DIR` isolation.
2. Never persist or echo raw secret values, kubeconfig credentials, or personal machine paths (`/Users/*`).
3. Keep destructive guardrails fail-closed (`deny` / `ask`).
4. Run `python3 tools/distribution.py --sync` after changes so `skills/fireworks-env-bridge/` stays byte-identical.
