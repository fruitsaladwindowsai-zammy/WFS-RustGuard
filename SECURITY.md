# Security Policy

## Supported Scope
Security reports are welcomed across all components of **WFS-RustGuard**, especially:
- Windows Filtering Platform (WFP) bypasses or leak conditions
- Named Pipe (`\\.\pipe\rustguard-ipc`) ACL / SDDL privilege escalation
- Local Root CA private key storage (DPAPI) or TLS MITM leaf-cert validation issues
- DNS proxy amplification, cache poisoning, or anti-bypass leaks
- Userscript / `GM_*` sandbox escapes or CSP nonce bypasses

## Reporting a Vulnerability
Please **do not** open a public GitHub issue for unpatched security vulnerabilities.
Instead, use GitHub's **Private Vulnerability Reporting** ("Security" tab -> "Report a vulnerability") or contact the maintainers privately with:
1. Affected crate(s) and Windows version
2. Clear reproduction steps or proof-of-concept
3. Expected vs. actual security boundary behavior
