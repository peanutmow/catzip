# Security policy

## Reporting a vulnerability

Please do not open a public issue for a security problem.

Use GitHub's private vulnerability reporting for this repository: open the
**Security** tab and choose **Report a vulnerability**. Include:

- the affected version or commit and platform;
- a minimal reproducer or archive if possible;
- what you expected and what happened;
- any suggested fix or mitigation.

The latest release and the current `master` branch are supported. CAT encryption
is not provided: archive digests detect corruption, not tampering, and CAT is not
a substitute for an encrypted transport or storage layer.

## Scope

Useful reports include archive parser crashes or hangs, extraction path escapes,
wrong-byte decodes that pass verification, and memory or resource exhaustion from
untrusted archives. General performance issues and ratio regressions can be
opened as normal issues.
