# Security Policy

## Reporting a vulnerability in Argus

Please report security vulnerabilities in **Argus itself** privately, not in a public issue. Examples include:

- A way to bypass scope enforcement, the active-testing gate, forbidden methods/categories, or the private-IP guard
- Redirect handling that reaches an out-of-scope host or private address
- Path traversal / URL parsing tricks that escape a path-restricted scope rule
- Credential or API-key leakage in stored state, logs, CLI output, or error messages
- Any other issue that could cause Argus to send traffic outside the configured scope

### How to report

Use GitHub's private vulnerability reporting: open the **Security** tab of the repository and select **Report a vulnerability**. If that option is unavailable, open a minimal public issue asking for a private channel — do not include exploit details in the issue.

Please include:

- Affected version or commit hash
- A description of the issue and its impact
- Reproduction steps (a minimal scope file and request/command is ideal)
- Any suggested fix or mitigation

This is a volunteer project, so response times are best-effort. Please allow time for a fix to be released before any public disclosure.

## Scope

This policy covers the Argus codebase and its published package. It does **not** cover third-party systems you choose to test with Argus — only test systems you own or have explicit written authorization to test.

## Supported versions

| Version | Supported |
|---|---|
| 0.1.x (latest `main`) | Yes |
| Older commits | No |
