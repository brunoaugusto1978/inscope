#!/usr/bin/env python3
"""
cors_probe.py

Detecção de CORS misconfiguration de alto sinal nas URLs vivas de um run.

Testa cada origem viva com um header `Origin` controlado e inspeciona a
resposta. Classifica os padrões clássicos exploráveis:

  - reflect_credentials : ACAO reflete a origem arbitrária E ACAC=true
                          (o pior caso — permite ler respostas autenticadas)
  - null_credentials    : ACAO=null E ACAC=true (explorável via iframe sandbox)
  - reflect_no_creds    : ACAO reflete a origem arbitrária, sem ACAC
                          (explorável apenas para dados não autenticados)
  - prefix_suffix_bypass: ACAO confia em `alvo.com.evil.com` ou `evilalvo.com`
                          (regex de validação frouxa)

Só padrões com ACAC=true são marcados como `review_required`; os demais ficam
como `informational` para o triador avaliar. Nunca envia credenciais reais.
"""
import os
import json
import time
import pathlib
import argparse
import requests
from datetime import datetime, timezone
from urllib.parse import urlparse

from scoped_http import ScopedHttpError, scoped_get

EVENTS_DIR = pathlib.Path("events")
EVENTS_DIR.mkdir(exist_ok=True)

UA = os.getenv("UA", "BugBounty-r3xssss/1.0 (HackerOne)")
H1_HEADER = os.getenv("H1_HEADER", "X-HackerOne-Research: r3xssss")
TIMEOUT = int(os.getenv("CORS_PROBE_TIMEOUT", "8"))
SLEEP = float(os.getenv("CORS_PROBE_SLEEP", "0.15"))
MAX_URLS = int(os.getenv("CORS_PROBE_MAX_URLS", "200"))

EVIL_ORIGIN = os.getenv("H1_CORS_EVIL_ORIGIN", "https://r3xssss-cors.example.invalid")


def now_utc():
    return datetime.now(timezone.utc).isoformat()


def h1_headers(extra=None):
    headers = {"User-Agent": UA}
    if ":" in H1_HEADER:
        k, v = H1_HEADER.split(":", 1)
        headers[k.strip()] = v.strip()
    if extra:
        headers.update(extra)
    return headers


def _origin_variants(target_url: str) -> list[tuple[str, str]]:
    """Gera variações de Origin para testar diferentes falhas de validação.
    Retorna lista de (label, origin)."""
    host = (urlparse(target_url).hostname or "").lower()
    variants = [
        ("arbitrary", EVIL_ORIGIN),
        ("null", "null"),
    ]
    if host:
        # Confiança por sufixo: evil-<host> / <host>.evil
        variants.append(("prefix_bypass", f"https://evil{host}"))
        variants.append(("suffix_bypass", f"https://{host}.evil.example.invalid"))
    return variants


def _classify(acao: str, acac: str, injected_origin: str, host: str) -> str | None:
    """Classifica o padrão de CORS a partir dos headers refletidos."""
    if not acao:
        return None
    acao_l = acao.strip().lower()
    acac_true = acac.strip().lower() == "true"
    inj_l = injected_origin.strip().lower()

    if acao == "*":
        # Wildcard não é explorável para credenciais (navegador bloqueia *+creds).
        return None

    if acao_l == "null" and inj_l == "null":
        return "null_credentials" if acac_true else "null_no_creds"

    if acao_l == inj_l:
        if inj_l == EVIL_ORIGIN.lower():
            return "reflect_credentials" if acac_true else "reflect_no_creds"
        # Bypass de prefixo/sufixo refletido de volta.
        return "bypass_credentials" if acac_true else "bypass_no_creds"

    return None


# Padrões que merecem revisão (potencial roubo de dados autenticados).
_REVIEW_PATTERNS = {"reflect_credentials", "null_credentials", "bypass_credentials"}


def probe_url(handle: str, url: str, session: requests.Session | None = None):
    if not handle:
        raise ValueError("handle autoritativo é obrigatório para CORS probe")

    session = session or requests.Session()
    findings = []
    host = (urlparse(url).hostname or "").lower()

    for label, origin in _origin_variants(url):
        try:
            r = scoped_get(
                session,
                url,
                handle=handle,
                headers=h1_headers({"Origin": origin}),
                timeout=TIMEOUT,
                follow_redirects=False,
            )
        except (ScopedHttpError, requests.RequestException):
            time.sleep(SLEEP)
            continue

        acao = r.headers.get("Access-Control-Allow-Origin", "")
        acac = r.headers.get("Access-Control-Allow-Credentials", "")
        if not acao:
            time.sleep(SLEEP)
            continue

        pattern = _classify(acao, acac, origin, host)
        if not pattern:
            time.sleep(SLEEP)
            continue

        is_review = pattern in _REVIEW_PATTERNS
        findings.append({
            "url": url,
            "injected_origin": origin,
            "variant": label,
            "acao": acao,
            "acac": acac or "(ausente)",
            "pattern": pattern,
            "status_code": r.status_code,
            "risk": "review_required" if is_review else "informational",
            "type": "cors_misconfig",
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
    out = sec_dir / "cors_misconfig.jsonl"
    with out.open("w", encoding="utf-8") as f:
        for item in findings:
            f.write(json.dumps(item, ensure_ascii=False) + "\n")
    return out, len(findings)


def append_finding(finding):
    path = EVENTS_DIR / "cors_misconfig_findings.jsonl"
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

    print(f"[+] CORS Misconfig Probe — handle={handle}")
    print(f"[+] URLs a testar: {len(urls)}")

    all_findings = []
    for i, url in enumerate(urls, 1):
        if i % 25 == 0:
            print(f"    [{i}/{len(urls)}] …")
        for finding in probe_url(handle, url, session):
            finding["handle"] = handle
            all_findings.append(finding)
            append_finding(finding)
            flag = "!" if finding["risk"] == "review_required" else "i"
            print(f"    [{flag}] CORS {finding['pattern']} {finding['url']} "
                  f"ACAO={finding['acao']} ACAC={finding['acac']}")

    if all_findings:
        out, count = write_run_findings(run_dir, all_findings)
        print(f"    Findings no run: {count} → {out}")

    review = [f for f in all_findings if f["risk"] == "review_required"]
    print(f"\n[+] Resultado:")
    print(f"    URLs verificadas : {len(urls)}")
    print(f"    CORS (total)     : {len(all_findings)}")
    print(f"    Review required  : {len(review)}")
    print(f"    Findings em      : events/cors_misconfig_findings.jsonl")


if __name__ == "__main__":
    main()
