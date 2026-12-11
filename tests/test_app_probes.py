"""
Testes das probes de aplicação: XSS refletido, CORS, SSTI, GraphQL.

Foco nos guard-rails de baixo falso positivo — provar que cada probe NÃO
dispara em respostas seguras (output encoding, wildcard CORS, reflexão literal,
introspection desabilitada) e dispara apenas no padrão explorável.
"""
import re
import html
import unittest
from urllib.parse import urlparse, parse_qs

import xss_probe
import cors_probe
import ssti_probe
import graphql_probe


class FakeResp:
    def __init__(self, text="", headers=None, status_code=200):
        self.text = text
        self.headers = headers or {}
        self.status_code = status_code


# --------------------------------------------------------------------------
# XSS
# --------------------------------------------------------------------------
class XssDetectionTests(unittest.TestCase):
    def _run(self, reflect_mode):
        """reflect_mode: 'raw' | 'encoded' | 'json'"""
        def fake_get(session, url, *, handle, headers=None, timeout=None,
                     follow_redirects=True, **kw):
            qs = parse_qs(urlparse(url).query, keep_blank_values=True)
            # pega o payload de qualquer parâmetro injetado
            payload = next((v[0] for v in qs.values() if "r3x" in v[0]), "")
            if reflect_mode == "raw":
                return FakeResp(f"<div>{payload}</div>",
                                {"Content-Type": "text/html"})
            if reflect_mode == "encoded":
                return FakeResp(f"<div>{html.escape(payload)}</div>",
                                {"Content-Type": "text/html"})
            if reflect_mode == "json":
                return FakeResp('{"q":"' + payload + '"}',
                                {"Content-Type": "application/json"})
            return FakeResp("", {"Content-Type": "text/html"})

        orig = xss_probe.scoped_get
        xss_probe.scoped_get = fake_get
        try:
            return xss_probe.probe_url("acme", "https://acme.test/s?q=1")
        finally:
            xss_probe.scoped_get = orig

    def test_raw_reflection_is_flagged(self):
        findings = self._run("raw")
        self.assertTrue(findings)
        f = findings[0]
        self.assertEqual(f["type"], "reflected_xss")
        self.assertEqual(f["risk"], "review_required")
        self.assertIn("<", f["unencoded_chars"])

    def test_encoded_reflection_is_not_flagged(self):
        # Output encoding presente → não explorável → nenhum finding.
        self.assertEqual(self._run("encoded"), [])

    def test_json_reflection_is_not_flagged(self):
        # Sem contexto HTML de execução → descartado.
        self.assertEqual(self._run("json"), [])

    def test_context_classifier_attribute(self):
        body = '<input value="r3xABCD more">'
        self.assertEqual(xss_probe._classify_context(body, "r3xABCD"), "attribute")


# --------------------------------------------------------------------------
# CORS
# --------------------------------------------------------------------------
class CorsDetectionTests(unittest.TestCase):
    def _run(self, policy):
        """policy(origin) -> dict de headers de resposta"""
        def fake_get(session, url, *, handle, headers=None, timeout=None,
                     follow_redirects=True, **kw):
            origin = (headers or {}).get("Origin", "")
            return FakeResp("", policy(origin))

        orig = cors_probe.scoped_get
        cors_probe.scoped_get = fake_get
        try:
            return cors_probe.probe_url("acme", "https://acme.test/api/me")
        finally:
            cors_probe.scoped_get = orig

    def test_reflect_with_credentials_is_review(self):
        def policy(origin):
            return {
                "Access-Control-Allow-Origin": origin,
                "Access-Control-Allow-Credentials": "true",
            }
        findings = self._run(policy)
        review = [f for f in findings if f["risk"] == "review_required"]
        self.assertTrue(review)
        self.assertEqual(review[0]["pattern"], "reflect_credentials")

    def test_wildcard_is_not_flagged(self):
        def policy(origin):
            return {"Access-Control-Allow-Origin": "*",
                    "Access-Control-Allow-Credentials": "true"}
        self.assertEqual(self._run(policy), [])

    def test_reflect_without_credentials_is_informational(self):
        def policy(origin):
            return {"Access-Control-Allow-Origin": origin}
        findings = self._run(policy)
        self.assertTrue(findings)
        self.assertTrue(all(f["risk"] == "informational" for f in findings))


# --------------------------------------------------------------------------
# SSTI
# --------------------------------------------------------------------------
class SstiDetectionTests(unittest.TestCase):
    def _run(self, evaluate):
        """evaluate=True simula avaliação (produto); False reflete o literal."""
        def fake_get(session, url, *, handle, headers=None, timeout=None,
                     follow_redirects=True, **kw):
            qs = parse_qs(urlparse(url).query, keep_blank_values=True)
            payload = next((v[0] for v in qs.values()), "")
            m = re.search(r"(\d{4})\*(\d{4})", payload)
            if not m:
                return FakeResp("baseline", {"Content-Type": "text/html"})
            if evaluate:
                prod = int(m.group(1)) * int(m.group(2))
                return FakeResp(f"<p>{prod}</p>", {"Content-Type": "text/html"})
            # reflete o literal sem avaliar
            return FakeResp(f"<p>{payload}</p>", {"Content-Type": "text/html"})

        orig = ssti_probe.scoped_get
        ssti_probe.scoped_get = fake_get
        try:
            return ssti_probe.probe_url("acme", "https://acme.test/p?name=x")
        finally:
            ssti_probe.scoped_get = orig

    def test_evaluated_expression_is_flagged(self):
        findings = self._run(evaluate=True)
        self.assertTrue(findings)
        self.assertEqual(findings[0]["type"], "ssti")
        self.assertEqual(findings[0]["risk"], "review_required")

    def test_literal_reflection_is_not_flagged(self):
        # Servidor só reflete o texto → produto ausente → nenhum finding.
        self.assertEqual(self._run(evaluate=False), [])


# --------------------------------------------------------------------------
# GraphQL
# --------------------------------------------------------------------------
class GraphqlDetectionTests(unittest.TestCase):
    def _run(self, mode):
        """mode: 'introspection' | 'suggestions' | 'closed' | 'not_graphql'"""
        def fake_request(session, method, url, *, handle, headers=None,
                         timeout=None, follow_redirects=True, json=None, **kw):
            if mode == "not_graphql":
                return FakeResp("<html>404</html>", {"Content-Type": "text/html"}, 404)
            q = (json or {}).get("query", "")
            if "__schema" in q and mode == "introspection":
                return FakeResp('{"data":{"__schema":{"queryType":{"name":"Query"}}}}',
                                {"Content-Type": "application/json"}, 200)
            if "invalid_field_probe" in q and mode == "suggestions":
                return FakeResp('{"errors":[{"message":"Cannot query. Did you mean \\"user\\"?"}]}',
                                {"Content-Type": "application/json"}, 200)
            # endpoint graphql mas introspection off e sem sugestão
            return FakeResp('{"errors":[{"message":"must provide query string"}]}',
                            {"Content-Type": "application/json"}, 200)

        orig = graphql_probe.scoped_request
        graphql_probe.scoped_request = fake_request
        try:
            return graphql_probe.probe_origin("acme", "https://acme.test")
        finally:
            graphql_probe.scoped_request = orig

    def test_introspection_enabled_is_review(self):
        findings = self._run("introspection")
        self.assertTrue(findings)
        self.assertTrue(findings[0]["introspection_enabled"])
        self.assertEqual(findings[0]["risk"], "review_required")

    def test_field_suggestions_is_informational(self):
        findings = self._run("suggestions")
        self.assertTrue(findings)
        self.assertTrue(findings[0]["field_suggestions"])
        self.assertEqual(findings[0]["risk"], "informational")

    def test_closed_graphql_is_not_flagged(self):
        self.assertEqual(self._run("closed"), [])

    def test_non_graphql_endpoint_is_not_flagged(self):
        self.assertEqual(self._run("not_graphql"), [])


if __name__ == "__main__":
    unittest.main()
