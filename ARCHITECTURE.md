# Architecture

This toolkit is organized around one idea: **authorization is a property the
code enforces, not a convention the operator is trusted to follow.**

## Scope model (`scope_guard.py`)

Three root forms, with distinct semantics:

- `=example.com` — exact hostname only.
- `*.example.com` — descendants only (not the apex).
- `example.com` — legacy: apex plus descendants.

Passive discovery of a host does **not** by itself authorize active requests to
it. A host is in scope only if it matches a configured root under these rules.

## Scope-enforcing transport (`scoped_http.py`)

All target HTTP goes through a single transport that:

- resolves and validates the destination against the authorized roots before
  the request is sent;
- refuses private, loopback, link-local and reserved destinations (anti-SSRF),
  so a redirect or a hostile DNS answer cannot pull a request to an internal
  address;
- enforces TLS verification (it cannot be disabled through this transport);
- re-validates scope on every followed redirect, and bounds the redirect chain;
- can observe a redirect without following it.

The result is that no component built on this transport can be tricked into
leaving scope or reaching an internal service, regardless of what the target
returns.

## Capability tiers (`hunt_capabilities.py`)

Capabilities are gated by tier, so aggression is an explicit, auditable choice:

- **Tier 1** — discovery and surface mapping only.
- **Tier 2** — non-destructive discovery and validation (the probes here).
- **Tier 3** — active validation (gated behind explicit confirmation).

## Probe design

Each probe is **confirmation-oriented**: it emits a finding only when the
observed behavior is a positive signal of the specific class, not merely a
suspicious pattern. This keeps the false-positive rate low enough that the
output is worth a human's time.

- **Reflected XSS** — a canary is reflected with its HTML metacharacters
  unencoded in an HTML context (encoded or JSON reflections are not flagged).
- **CORS misconfiguration** — the server reflects an attacker-supplied `Origin`
  *and* returns `Access-Control-Allow-Credentials: true` (a reflected origin
  alone, or a wildcard, is not treated as exploitable).
- **SSTI** — an arithmetic oracle based on the product of distinct primes
  distinguishes genuine template evaluation from plain string reflection.
- **GraphQL** — introspection being enabled, or field-suggestion leakage, is
  surfaced as information for review.

Every probe:

- sends all traffic through `scoped_http` (so scope and anti-SSRF hold);
- marks findings `review_required` and never submits them anywhere;
- writes evidence for a human to verify.

## What this toolkit is not

It is not an autonomous exploitation framework. There is no component that
chains findings into an attack, talks to a bug bounty platform, or acts on a
finding without a human. That separation is deliberate.
