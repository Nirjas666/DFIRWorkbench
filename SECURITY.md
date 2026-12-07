# Security

## Reporting a vulnerability

Please open a private security advisory on GitHub (Security → Report a vulnerability) rather than a public issue.

## Security model

DFIRWorkbench handles evidence and case data, so it is built to be safe to run on an analyst workstation or a
small internal server.

| Threat | Control |
|---|---|
| Password theft or cracking | scrypt (salted, memory-hard) password hashes; minimum length 12 |
| Stolen database used to log in | only the SHA-256 of session tokens is stored; tokens expire and can be revoked (logout) |
| Brute-force login | lockout after 5 failures in 15 minutes; failed logins are audited |
| Privilege escalation | role check on every route (viewer < analyst < lead < admin); the last admin cannot be removed |
| Repudiation / spoofing | the acting user is always taken from the session; requests that name another actor are rejected |
| Tampering with evidence | read-only preserved originals, re-hash before every analysis, integrity failures recorded |
| Tampering with history | hash-chained audit log; `audit verify` reports the first broken entry |
| Path traversal | sanitised file names, `safe_join` on every store path, server-side import restricted to `DFIR_IMPORT_DIR` |
| Denial of service by upload | streamed uploads with a size limit, 1 MiB limit on JSON bodies, record caps per module |
| Stored XSS from evidence content | the UI renders with `textContent` only; CSP `default-src 'self'`; reports are HTML-escaped and served with CSP `default-src 'none'` |
| Command injection | no shell; only allow-listed tools run, with argument vectors and timeouts |
| Malware execution | samples are only parsed statically; nothing is ever executed |
| Information leakage | generic error responses; stack traces only in the server log |
| Accidental exposure | `serve` binds to 127.0.0.1 by default and warns otherwise; the Docker port is published on 127.0.0.1 |
| Data leaving the case | MISP lookups send IOC values only with explicit confirmation; internal addresses are never sent |

## Limits

- The read-only flag on preserved originals prevents accidental edits by the platform. It is **not** a forensic
  write-blocker; acquire evidence with proper tooling first.
- The audit chain is tamper-*evident*: someone with write access to the database can rebuild the whole chain.
  Record the `head_hash` from `audit verify` outside the system (e.g. in the case notes or a ticket).
- There is no built-in TLS. Use a reverse proxy (nginx, Caddy) if the service is reachable from other machines.
- Secrets (MISP key) are read from environment variables and never stored in the database or logs.
