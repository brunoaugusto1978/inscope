#!/usr/bin/env python3
"""
ssti_probe.py

Detecção de Server-Side Template Injection via oráculo aritmético.

Estratégia de baixo falso positivo:
  1. Para cada parâmetro GET, injeta expressões de template de vários motores
     envolvendo uma multiplicação de dois primos distintos escolhidos por
     execução (ex.: `{{A*B}}`, `${A*B}`, `#{A*B}`, `<%= A*B %>`, `${{A*B}}`).
  2. Marca candidato SOMENTE quando o PRODUTO (A*B) aparece na resposta E a
     expressão literal (`A*B`) NÃO aparece. Isso prova que o servidor avaliou a
     expressão em vez de apenas refletir o texto.
  3. Ignora respostas onde o produto já aparecia na página base (baseline),
     eliminando colisões numéricas naturais.

O produto é único o suficiente para tornar colisão natural improvável. Nunca
usa payloads destrutivos (sem acesso a arquivos, sem RCE) — apenas aritmética.
Confirmação de RCE permanece manual. safe_to_report nunca é emitido aqui.
"""
import os
import json
import time
import random
import pathlib
import argparse
import requests
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from scoped_http import ScopedHttpError, scoped_get

EVENTS_DIR = pathlib.Path("events")
EVENTS_DIR.mkdir(exist_ok=True)

UA = os.getenv("UA", "BugBounty-r3xssss/1.0 (HackerOne)")
H1_HEADER = os.getenv("H1_HEADER", "X-HackerOne-Research: r3xssss")
TIMEOUT = int(os.getenv("SSTI_PROBE_TIMEOUT", "8"))
SLEEP = float(os.getenv("SSTI_PROBE_SLEEP", "0.15"))
MAX_URLS = int(os.getenv("SSTI_PROBE_MAX_URLS", "120"))
MAX_PARAMS_PER_URL = int(os.getenv("SSTI_PROBE_MAX_PARAMS", "20"))

# Primos de 4 dígitos — produto de 7-8 dígitos, improvável de colidir.
_PRIME_POOL = [3187, 3191, 3203, 3209, 3217, 3221, 3229, 3251, 3253, 3257,
               3259, 3271, 3299, 3301, 3307, 3313, 3319, 3323, 3329, 3331]

# Parâmetros comumente avaliados por engines de template.
TEMPLATE_PARAMS = [
    "q", "query", "search", "name", "message", "msg", "title", "text",
    "content", "value", "input", "data", "page", "template", "tpl", "view",
    "lang", "locale", "format", "id", "user", "username", "email", "subject",
    "description", "comment", "label", "greeting", "welcome",
]

# Motores cobertos pelas expressões (Jinja2, Twig, Freemarker, Velocity,
# ERB, Smarty, Mako, Thymeleaf, Handlebars, etc.).
def _build_payloads(a: int, b: int) -> list[tuple[str, str]]:
    """Retorna lista de (engine_hint, payload). O produto esperado é a*b."""
    return [
        ("jinja2_twig", f"{{{{{a}*{b}}}}}"),        # {{A*B}}
        ("jsp_el_spring", f"${{{a}*{b}}}"),         # ${A*B}
        ("freemarker_dollar", f"#{{{a}*{b}}}"),     # #{A*B}
        ("erb_jsp", f"<%= {a}*{b} %>"),             # <%= A*B %>
        ("nested_el", f"${{{{{a}*{b}}}}}"),         # ${{A*B}}
        ("smarty_razor", f"{{{a}*{b}}}"),           # {A*B}
    ]


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def h1_headers():
    headers = {"User-Agent": UA}
    if ":" in H1_HEADER:
        k, v = H1_HEADER.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def _fetch_baseline(handle, url, session):
    """Busca a resposta base (sem injeção) para detectar colisão numérica."""
    try:
        r = scoped_get(session, url, handle=handle, headers=h1_headers(),
                       timeout=TIMEOUT, follow_redirects=False)
        return r.text or ""
    except (ScopedHttpError, requests.RequestException):
        return ""


def probe_url(handle: str, url: str, session: requests.Session | None = None):
    if not handle:
        raise ValueError("handle autoritativo é obrigatório para SSTI probe")

    session = session or requests.Session()
    findings = []
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)

    # Só vale a pena testar URLs com parâmetros (GET) ou nomes conhecidos.
    params_to_test = list(qs.keys()) + [p for p in TEMPLATE_PARAMS if p not in qs]
    params_to_test = params_to_test[:MAX_PARAMS_PER_URL]
    if not params_to_test:
        return findings

    baseline = _fetch_baseline(handle, url, session)

    tested = set()
    for param in params_to_test:
        if param in tested:
            continue
        tested.add(param)

        # Primos distintos por parâmetro → produto único.
        a, b = random.sample(_PRIME_POOL, 2)
        product = str(a * b)
        literal = f"{a}*{b}"

        # Se o produto já existe na baseline, pula (colisão possível).
        if product in baseline:
            continue

        for engine, payload in _build_payloads(a, b):
            new_qs = dict(qs)
            new_qs[param] = [payload]
            test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))

            try:
                r = scoped_get(session, test_url, handle=handle,
                               headers=h1_headers(), timeout=TIMEOUT,
                               follow_redirects=False)
            except (ScopedHttpError, requests.RequestException):
                time.sleep(SLEEP)
                continue

            body = r.text or ""
            # Oráculo: produto presente E expressão literal ausente.
            if product in body and literal not in body:
                idx = body.find(product)
                snippet = body[max(0, idx - 40): idx + 40].replace("\n", " ")
                findings.append({
                    "url": url,
                    "test_url": test_url,
                    "param": param,
                    "engine_hint": engine,
                    "payload": payload,
                    "expected_product": product,
                    "status_code": r.status_code,
                    "evidence_snippet": snippet[:160],
                    "risk": "review_required",
                    "type": "ssti",
                })
                # Um engine confirmado por parâmetro já basta para triagem.
                break

            time.sleep(SLEEP)

    return findings


def load_urls_from_run(run_dir):
    for fname in ["alive_urls_probe.txt", "alive_urls.txt"]:
        path = run_dir / "http" / fname
        if path.exists():
            return [l.strip() for l in path.read_text().splitlines()
                    if l.strip().startswith("http")]
    return []


def write_run_findings(run_dir, findings):
    sec_dir = pathlib.Path(run_dir) / "security"
    sec_dir.mkdir(parents=True, exist_ok=True)
    out = sec_dir / "ssti.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for item in findings:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return out, len(findings)


def append_finding(finding):
    path = EVENTS_DIR / "ssti_findings.jsonl"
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

    urls = load_urls_from_run(run_dir)
    urls = urls[:MAX_URLS]

    print(f"[+] SSTI Probe (oráculo aritmético) — handle={handle}")
    print(f"[+] URLs a testar: {len(urls)}")

    all_findings = []
    for i, url in enumerate(urls, 1):
        if i % 20 == 0:
            print(f"    [{i}/{len(urls)}] …")
        for finding in probe_url(handle, url, session):
            finding["handle"] = handle
            all_findings.append(finding)
            append_finding(finding)
            print(f"    [!] SSTI {finding['url']} param={finding['param']} "
                  f"engine={finding['engine_hint']} produto={finding['expected_product']}")

    if all_findings:
        out, count = write_run_findings(run_dir, all_findings)
        print(f"    Findings no run: {count} → {out}")

    print(f"\n[+] Resultado:")
    print(f"    URLs verificadas : {len(urls)}")
    print(f"    SSTI candidatos  : {len(all_findings)}")
    print(f"    Findings em      : events/ssti_findings.jsonl")


if __name__ == "__main__":
    main()
