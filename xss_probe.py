#!/usr/bin/env python3
"""
xss_probe.py

Detecção de XSS refletido de alto sinal nas URLs vivas de um run.

Estratégia (orientada a baixo falso positivo):
  1. Injeta um canário único contendo os metacaracteres que importam para XSS
     (< > " ' / ( ) ;) em cada parâmetro GET.
  2. Só considera candidato quando o canário é refletido na resposta COM pelo
     menos um metacaractere perigoso NÃO codificado (ou seja, `<` aparece como
     `<` e não como `&lt;`).
  3. Classifica o contexto da reflexão (html_body, attribute, script, comment)
     para orientar a verificação manual.

Nunca confirma execução — apenas identifica reflexão explorável e marca
`review_required`. A confirmação (payload executável no browser) permanece
manual. safe_to_report nunca é emitido por este probe.
"""
import os
import re
import json
import time
import pathlib
import argparse
import secrets
import requests
import html as _html
from datetime import datetime, timezone
from urllib.parse import urlparse, parse_qs, urlencode, urlunparse

from scoped_http import ScopedHttpError, scoped_get

EVENTS_DIR = pathlib.Path("events")
EVENTS_DIR.mkdir(exist_ok=True)

UA = os.getenv("UA", "BugBounty-r3xssss/1.0 (HackerOne)")
H1_HEADER = os.getenv("H1_HEADER", "X-HackerOne-Research: r3xssss")
TIMEOUT = int(os.getenv("XSS_PROBE_TIMEOUT", "8"))
SLEEP = float(os.getenv("XSS_PROBE_SLEEP", "0.15"))
MAX_URLS = int(os.getenv("XSS_PROBE_MAX_URLS", "150"))
MAX_PARAMS_PER_URL = int(os.getenv("XSS_PROBE_MAX_PARAMS", "25"))

# Parâmetros comumente refletidos em respostas HTML
REFLECTIVE_PARAMS = [
    "q", "query", "search", "s", "keyword", "k", "term", "name", "message",
    "msg", "comment", "title", "text", "content", "value", "input", "data",
    "lang", "language", "page", "id", "ref", "callback", "redirect", "url",
    "error", "err", "info", "notice", "debug", "preview", "view", "filter",
    "sort", "order", "category", "tag", "label", "description", "subject",
]

# Metacaracteres que, se refletidos sem encoding, indicam contexto explorável.
DANGEROUS_CHARS = ["<", ">", '"', "'"]


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def h1_headers():
    headers = {"User-Agent": UA}
    if ":" in H1_HEADER:
        k, v = H1_HEADER.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def _make_canary() -> tuple[str, str]:
    """Gera um token único e o payload de teste. O token é alfanumérico e
    improvável de colidir naturalmente; o payload embute os metacaracteres."""
    token = "r3x" + secrets.token_hex(4)
    # Ordem fixa dos metacaracteres para permitir análise determinística.
    payload = f"{token}'\"></script><svg/onload=1>{token}"
    return token, payload


def _classify_context(body: str, token: str) -> str:
    """Classifica grosseiramente o contexto onde o token refletiu.
    Serve apenas de dica para o triador — não é prova de exploração."""
    idx = body.find(token)
    if idx == -1:
        return "unknown"
    window = body[max(0, idx - 80): idx + 80]
    low = window.lower()
    if "<script" in low or (window.count("{") and "function" in low):
        return "script"
    if "<!--" in window and "-->" in window:
        return "comment"
    # Reflexão dentro de um valor de atributo: procura `="…token`
    if re.search(r'=\s*["\'][^"\']*' + re.escape(token), window):
        return "attribute"
    return "html_body"


def _unencoded_chars_present(body: str, token: str) -> list[str]:
    """Retorna os metacaracteres perigosos que aparecem CRUS logo após o token.

    Pega a janela imediatamente após a primeira ocorrência do token (onde o
    payload injeta `'"></script>...`). Se o servidor codificou a saída, veremos
    `&lt;`/`&gt;`/`&quot;`/`&#39;` em vez dos caracteres crus.
    """
    idx = body.find(token)
    if idx == -1:
        return []
    # Janela após o token, do tamanho do trecho perigoso do payload.
    window = body[idx + len(token): idx + len(token) + 40]
    survived = []
    for ch in DANGEROUS_CHARS:
        if ch in window:
            survived.append(ch)
    return survived


def _is_html_like(resp) -> bool:
    ctype = resp.headers.get("Content-Type", "").lower()
    return ("html" in ctype) or ("xml" in ctype) or (ctype == "")


def probe_url(handle: str, url: str, session: requests.Session | None = None):
    if not handle:
        raise ValueError("handle autoritativo é obrigatório para XSS probe")

    session = session or requests.Session()
    findings = []
    parsed = urlparse(url)
    qs = parse_qs(parsed.query, keep_blank_values=True)

    params_to_test = list(qs.keys()) + [p for p in REFLECTIVE_PARAMS if p not in qs]
    params_to_test = params_to_test[:MAX_PARAMS_PER_URL]

    tested = set()
    for param in params_to_test:
        if param in tested:
            continue
        tested.add(param)

        token, payload = _make_canary()
        new_qs = dict(qs)
        new_qs[param] = [payload]
        test_url = urlunparse(parsed._replace(query=urlencode(new_qs, doseq=True)))

        try:
            r = scoped_get(
                session,
                test_url,
                handle=handle,
                headers=h1_headers(),
                timeout=TIMEOUT,
                follow_redirects=False,
            )
        except (ScopedHttpError, requests.RequestException):
            time.sleep(SLEEP)
            continue

        body = r.text or ""
        if token not in body:
            time.sleep(SLEEP)
            continue

        if not _is_html_like(r):
            # Refletiu em JSON/texto puro: sem contexto de execução HTML.
            time.sleep(SLEEP)
            continue

        survived = _unencoded_chars_present(body, token)
        if not survived:
            # Token refletiu mas todos os metacaracteres foram codificados.
            # Output encoding presente → não explorável. Descartado.
            time.sleep(SLEEP)
            continue

        context = _classify_context(body, token)
        idx = body.find(token)
        snippet = body[max(0, idx - 40): idx + 80]

        findings.append({
            "url": url,
            "test_url": test_url,
            "param": param,
            "reflected_token": token,
            "unencoded_chars": survived,
            "context": context,
            "status_code": r.status_code,
            "evidence_snippet": snippet.replace("\n", " ")[:160],
            "risk": "review_required",
            "type": "reflected_xss",
        })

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
    out = sec_dir / "reflected_xss.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for item in findings:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return out, len(findings)


def append_finding(finding):
    path = EVENTS_DIR / "reflected_xss_findings.jsonl"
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

    print(f"[+] Reflected XSS Probe — handle={handle}")
    print(f"[+] URLs a testar: {len(urls)}")

    all_findings = []
    for i, url in enumerate(urls, 1):
        if i % 25 == 0:
            print(f"    [{i}/{len(urls)}] …")
        for finding in probe_url(handle, url, session):
            finding["handle"] = handle
            all_findings.append(finding)
            append_finding(finding)
            print(f"    [!] XSS refletido {finding['url']} "
                  f"param={finding['param']} ctx={finding['context']} "
                  f"chars={''.join(finding['unencoded_chars'])}")

    if all_findings:
        out, count = write_run_findings(run_dir, all_findings)
        print(f"    Findings no run: {count} → {out}")

    print(f"\n[+] Resultado:")
    print(f"    URLs verificadas : {len(urls)}")
    print(f"    XSS refletido    : {len(all_findings)}")
    print(f"    Findings em      : events/reflected_xss_findings.jsonl")


if __name__ == "__main__":
    main()
