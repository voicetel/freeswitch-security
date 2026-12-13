# Security Policy

## Supported Versions

| Version | Supported |
| ------- | --------- |
| 1.6.x   | ✅        |
| < 1.6   | ❌        |

## Reporting a Vulnerability

Please **do not** open a public issue for security vulnerabilities.

Use GitHub's private vulnerability reporting for this repository:
**Security → Report a vulnerability** (or
<https://github.com/voicetel/freeswitch-security/security/advisories/new>).

Include, where possible:

- A description of the issue and its impact
- Steps to reproduce or a proof of concept
- Affected version(s) and configuration

You can expect an acknowledgement within a few business days. Please allow
reasonable time for a fix before any public disclosure.

## Scope Notes

This service manages host firewall state (iptables) and connects to the
FreeSWITCH Event Socket. Deployment hardening expectations:

- Bind the HTTP API to a trusted interface (default `127.0.0.1`)
- Keep the pprof diagnostics listener disabled or loopback-only (the default)
- Restrict the ESL allowed-command list to read-only commands
- Keep the ESL CVE guard enabled (`security.cve.protection_enabled`) so
  CVE-2026-116779 / CVE-2026-116786 / CVE-2026-116572 / CVE-2026-116573
  exploit attempts ban their endpoints — it is a compensating control, not
  a substitute for upgrading FreeSWITCH (>= 1.11.4) and applying the
  CVE-2026-119293 RTP channel-variable settings
- Run with the least privilege required to manage the configured iptables chain
