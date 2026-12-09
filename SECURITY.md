# Security Policy

TraceGuard is an early developer preview. Do not rely on it as the sole security control for production systems.

## Reporting a vulnerability

Please do not publish exploitable details in a public issue. Use GitHub's private vulnerability reporting feature for this repository if it is enabled. Otherwise, contact the repository maintainer privately through GitHub.

Include:
- affected version or commit;
- deployment context and relevant configuration;
- minimal reproduction steps;
- impact and any known mitigations.

Do not include real secrets, customer data, or personal information.

## Scope and limitations

TraceGuard only governs calls that are routed through its execution boundary. It does not sandbox tools, secure host credentials, prevent direct bypasses, or provide tamper-proof audit storage. Please describe the actual boundary and threat model when reporting an issue.
