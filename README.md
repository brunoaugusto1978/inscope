# scoped-recon

A safety-first toolkit for **authorized** web security testing: a scope-enforcing
HTTP transport, a canonical scope model, and a set of confirmation-oriented
application-layer probes. Every component is built so that discovery never
implicitly grants active authorization, and no finding is ever auto-submitted
anywhere.

> **Authorized use only.** These tools are intended for systems you own or are
> explicitly authorized to test (e.g. a bug bounty program whose policy permits
> tool-assisted testing). Running them against systems you are not authorized to
> test may be illegal. You are responsible for staying within scope and policy.

## What's inside

| Module | Purpose |
|---|---|
| `scope_guard.py` | Canonical scope model — exact (`=host`), wildcard (`*.host`), legacy (`host`). Blocks out-of-scope destinations. |
| `scoped_http.py` | Scope-enforcing HTTP transport. Blocks private/loopback/link-local/reserved destinations (anti-SSRF), enforces TLS verification, revalidates scope on every redirect, bounds redirect chains. |
| `hunt_capabilities.py` | Tier → capability model (Tier 1 discovery, Tier 2 non-destructive, Tier 3 active). Capability gating by tier. |
| `xss_probe.py` | Reflected XSS — canary reflection with unencoded HTML metacharacters. |
| `cors_probe.py` | CORS misconfiguration — attacker-origin reflection together with `Access-Control-Allow-Credentials: true`. |
| `ssti_probe.py` | SSTI — arithmetic oracle (product of distinct primes) to separate template evaluation from plain reflection. |
| `graphql_probe.py` | GraphQL introspection exposure and field-suggestion leakage. |

## Design principles

- **Scope is enforced at the transport, not by convention.** Every request made
  through `scoped_http` is validated against the authorized roots before it
  leaves, and again after each redirect.
- **No SSRF surface.** Private, loopback, link-local and reserved destinations
  are refused; TLS verification cannot be disabled through the transport.
- **Confirmation over noise.** The probes emit a finding only on a
  confirmed-exploitable signal, and every finding is marked `review_required` —
  there is no auto-submission path anywhere in this toolkit.
- **Human-in-the-loop by construction.** The output is evidence for a human to
  verify, never an action taken on your behalf.

## Install

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
```

## Tests

```bash
python3 -m unittest discover -s tests -v
```

## License

MIT — see `LICENSE`.
