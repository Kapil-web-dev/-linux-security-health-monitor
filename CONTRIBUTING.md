# Contributing to Linux Security Health Monitor

Thank you for helping improve this project!

## Design Principles

1. **Read-only by design:** Checks must never alter system settings, services, or packages.
2. **Standard library first:** Keep zero external runtime dependencies so anyone can run or install `lshm` offline on Python 3.10+.
3. **Graceful degradation:** Missing tools or insufficient permissions must return `Unknown` or `Not applicable`, never crash.
4. **Cross-platform safety:** Guard POSIX-only calls (`os.geteuid`, `os.fchmod`) so the package imports and runs cleanly on Windows as well as Linux.

## Running Tests Locally

```bash
python3 -m unittest discover -s tests -v
```

Before opening a pull request:
- Add or update `unittest` tests in `tests/`.
- Ensure no real system logs, personal data, or generated `reports/` / `baseline.json` files are committed.
