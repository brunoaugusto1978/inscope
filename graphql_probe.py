#!/usr/bin/env python3
"""
graphql_probe.py

Descoberta e análise de endpoints GraphQL nas origens vivas de um run.

Para cada origem viva, testa caminhos GraphQL comuns e, quando encontra um
endpoint que responde a GraphQL, verifica dois problemas de alto valor:

  1. introspection_enabled : a query de introspection retorna o schema
     (`__schema`). Expõe toda a superfície da API — ponto de partida para
     IDOR/BOLA, campos sensíveis e mutations não documentadas.
  2. field_suggestions      : mesmo com introspection off, o servidor sugere
     nomes de campos ("Did you mean ...") — vaza estrutura do schema.

Ambos são informacionais/low por si sós na maioria dos programas, mas são a
chave que destrava achados pagos (acesso a campos/mutations sensíveis). Por
isso introspection habilitada é marcada `review_required` para orientar a
exploração manual do schema. Nenhuma mutation é executada — apenas queries de
leitura e uma query inválida proposital.
"""
import os
import json
import time
import pathlib
import argparse
import requests
from datetime import datetime, timezone
from urllib.parse import urlparse

from scoped_http import ScopedHttpError, scoped_request

EVENTS_DIR = pathlib.Path("events")
EVENTS_DIR.mkdir(exist_ok=True)

UA = os.getenv("UA", "BugBounty-r3xssss/1.0 (HackerOne)")
H1_HEADER = os.getenv("H1_HEADER", "X-HackerOne-Research: r3xssss")
TIMEOUT = int(os.getenv("GQL_PROBE_TIMEOUT", "10"))
SLEEP = float(os.getenv("GQL_PROBE_SLEEP", "0.2"))
MAX_ORIGINS = int(os.getenv("GQL_PROBE_MAX_ORIGINS", "60"))

# Caminhos GraphQL mais comuns.
GQL_PATHS = [
    "/graphql", "/graphql/", "/api/graphql", "/v1/graphql", "/v2/graphql",
    "/query", "/api/query", "/gql", "/api/gql", "/graphql/v1",
    "/graphql-api", "/api/graphql/v1", "/console/graphql", "/.netlify/functions/graphql",
]

# Query de introspection mínima (não puxa o schema inteiro — só o suficiente
# para provar que introspection está habilitada).
INTROSPECTION_QUERY = {
    "query": "query{__schema{queryType{name} types{name}}}"
}

# Query inválida proposital para disparar field suggestions.
INVALID_FIELD_QUERY = {
    "query": "query{__r3xssss_invalid_field_probe__}"
}


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def h1_headers():
    headers = {"User-Agent": UA, "Content-Type": "application/json"}
    if ":" in H1_HEADER:
        k, v = H1_HEADER.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def _post_json(session, url, handle, payload):
    return scoped_request(
        session, "POST", url, handle=handle,
        headers=h1_headers(), json=payload,
        timeout=TIMEOUT, follow_redirects=False,
    )


def _origins_from_run(run_dir):
    """Deriva origens (scheme://host[:port]) a partir das URLs vivas."""
    origins = []
    seen = set()
    for fname in ["alive_urls_probe.txt", "alive_urls.txt"]:
        path = run_dir / "http" / fname
        if not path.exists():
            continue
        for line in path.read_text().splitlines():
            line = line.strip()
            if not line.startswith("http"):
                continue
            p = urlparse(line)
            origin = f"{p.scheme}://{p.netloc}"
            if origin not in seen:
                seen.add(origin)
                origins.append(origin)
        break
    return origins


def _looks_like_graphql(resp) -> bool:
    """Heurística: resposta é de um servidor GraphQL?"""
    ctype = resp.headers.get("Content-Type", "").lower()
    if "json" not in ctype and "graphql" not in ctype:
        # ainda pode ser GraphQL retornando text/html em erro; checa corpo.
        pass
    body = (resp.text or "")[:2000].lower()
    return ('"data"' in body or '"errors"' in body or "__schema" in body
            or "must provide query" in body or "graphql" in body)


def probe_origin(handle: str, origin: str, session: requests.Session | None = None):
    if not handle:
        raise ValueError("handle autoritativo é obrigatório para GraphQL probe")

    session = session or requests.Session()
    findings = []

    for path in GQL_PATHS:
        url = origin + path

        # 1) Introspection
        try:
            r = _post_json(session, url, handle, INTROSPECTION_QUERY)
        except (ScopedHttpError, requests.RequestException):
            time.sleep(SLEEP)
            continue

        if r.status_code >= 500 or not _looks_like_graphql(r):
            time.sleep(SLEEP)
            continue

        body = r.text or ""
        introspection = '"__schema"' in body or '"queryType"' in body

        suggestions = False
        if not introspection:
            # 2) Field suggestions com query inválida
            try:
                r2 = _post_json(session, url, handle, INVALID_FIELD_QUERY)
                b2 = (r2.text or "").lower()
                suggestions = "did you mean" in b2
            except (ScopedHttpError, requests.RequestException):
                suggestions = False

        if introspection or suggestions:
            findings.append({
                "endpoint": url,
                "introspection_enabled": introspection,
                "field_suggestions": suggestions,
                "status_code": r.status_code,
                "risk": "review_required" if introspection else "informational",
                "type": "graphql_exposure",
            })
            # Endpoint encontrado nesta origem — não testa os demais paths.
            time.sleep(SLEEP)
            break

        time.sleep(SLEEP)

    return findings


def write_run_findings(run_dir, findings):
    sec_dir = pathlib.Path(run_dir) / "security"
    sec_dir.mkdir(parents=True, exist_ok=True)
    out = sec_dir / "graphql_exposure.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for item in findings:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return out, len(findings)


def append_finding(finding):
    path = EVENTS_DIR / "graphql_exposure_findings.jsonl"
    with path.open("a", encoding="utf-8") as f:
        f.write(json.dumps({"ts": now_utc(), **finding}, ensure_ascii=False) + "\n")


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--run", required=True, help="Run directory")
    ap.add_argument("--handle", required=True, help="Program handle autoritativo")
    args = ap.parse_args()

    run_dir = pathlib.Path(args.run)
    handle = args.handle
    session = requests.Session()

    origins = _origins_from_run(run_dir)[:MAX_ORIGINS]

    print(f"[+] GraphQL Probe — handle={handle}")
    print(f"[+] Origens a testar: {len(origins)}")

    all_findings = []
    for i, origin in enumerate(origins, 1):
        if i % 10 == 0:
            print(f"    [{i}/{len(origins)}] …")
        for finding in probe_origin(handle, origin, session):
            finding["handle"] = handle
            all_findings.append(finding)
            append_finding(finding)
            flag = "!" if finding["risk"] == "review_required" else "i"
            print(f"    [{flag}] GraphQL {finding['endpoint']} "
                  f"introspection={finding['introspection_enabled']} "
                  f"suggestions={finding['field_suggestions']}")

    if all_findings:
        out, count = write_run_findings(run_dir, all_findings)
        print(f"    Findings no run: {count} → {out}")

    review = [f for f in all_findings if f["risk"] == "review_required"]
    print(f"\n[+] Resultado:")
    print(f"    Origens testadas : {len(origins)}")
    print(f"    Endpoints GraphQL: {len(all_findings)}")
    print(f"    Introspection ON : {len(review)}")
    print(f"    Findings em      : events/graphql_exposure_findings.jsonl")


if __name__ == "__main__":
    main()
