# Security Policy

## Supported Versions
| Version | Supported |
| ------- | --------- |
| `1.x`   | Yes       |

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for security vulnerabilities.
Instead, report vulnerabilities privately via GitHub Security Advisories (**Security -> Advisories -> Report a vulnerability**) on this repository.

Include:
- Description of the vulnerability and potential impact
- Steps to reproduce or minimal proof-of-concept
- Affected version/commit and suggested remediation (if known)

## Security & Hardening Baseline
- Compiled with stack protection (`-fstack-protector-strong`), `_FORTIFY_SOURCE=3`, PIE, and full RELRO where supported.
- Zero secrets, tokens, private keys, or credentials should ever be committed to this repository.
