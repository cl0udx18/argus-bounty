# Contributing to Argus

Thanks for considering a contribution. Argus is a security testing tool, so changes that touch scope enforcement, authorization, or request handling get extra scrutiny.

## Development setup

```bash
uv venv .venv
uv pip install --python .venv/bin/python -e ".[dev]"
.venv/bin/python -m pytest
```

Python 3.11+ is required. The test suite must stay fully offline: use loopback HTTP servers, `httpx.MockTransport`, fake resolvers and fake clocks instead of live internet or LLM calls.

## Guidelines

- **Safety first.** Every network-touching action must go through `GuardContext` / `ScopedHttpClient`. Never add a code path that sends traffic before authorization. Do not catch authorization errors just to keep going — budget exhaustion and the kill switch must stop the caller.
- **Add tests.** Bug fixes and new tools/features should include offline tests in `tests/`. Run the full suite before opening a pull request.
- **Keep the agent layer provider-agnostic.** New providers implement the `LLMClient` protocol; tool handlers return JSON-serializable dicts and raise `ValueError` for invalid input.
- **Scope creep check.** Triage workflows and report generation are intentionally out of scope for this project. Discussion and companion tools are welcome, but keep the core focused on recon → probing → validation.
- **Docs.** Update `README.md` (scope/config/tool references) when behavior changes.

## Reporting security issues

Do not open public issues for vulnerabilities in Argus. See [SECURITY.md](SECURITY.md).

## License

By contributing, you agree that your contributions are licensed under the MIT License (see [LICENSE](LICENSE)).
