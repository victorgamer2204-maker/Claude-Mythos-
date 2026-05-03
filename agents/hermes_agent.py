#!/usr/bin/env python3
"""
Agente Hermes - Navegação externa e análise de comportamento em URLs
Hermes Agent - External URL browsing and vulnerability behavior analysis
"""

import json
import os
from spade import agent
from spade.behaviour import CyclicBehaviour
from spade.message import Message
from playwright.async_api import async_playwright


class HermesAgent(agent.Agent):
    def __init__(self, jid, password):
        super().__init__(jid, password)
        self.heuristic_file = os.path.join(os.path.dirname(__file__), "hermes_heuristics.json")
        self.learned_patterns = self.load_heuristics()

    def load_heuristics(self):
        if os.path.exists(self.heuristic_file):
            try:
                with open(self.heuristic_file, "r", encoding="utf-8") as heuristic_file:
                    data = json.load(heuristic_file)
                    return set(data.get("patterns", []))
            except Exception:
                return set()
        return set()

    def save_heuristics(self):
        try:
            with open(self.heuristic_file, "w", encoding="utf-8") as heuristic_file:
                json.dump({"patterns": sorted(self.learned_patterns)}, heuristic_file, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"Hermes: falha ao salvar heurísticas: {e}")

    def learn_pattern(self, pattern):
        if pattern and pattern not in self.learned_patterns:
            self.learned_patterns.add(pattern)
            self.save_heuristics()

    class HermesBehaviour(CyclicBehaviour):
        async def run(self):
            msg = await self.receive(timeout=10)
            if msg and msg.get_metadata("performative") == "request":
                target_url = msg.body.strip() if msg.body else "http://example.com"
                objective = msg.metadata.get("objective", "Analisar comportamento e detectar vulnerabilidades")
                print(f"Hermes: Iniciando navegação para {target_url} com objetivo '{objective}'")

                result = await self.browse_and_analyze(target_url, objective)

                report_msg = Message(to="coordinator@localhost")
                report_msg.set_metadata("performative", "inform")
                report_msg.body = f"Relatório Hermes: {result}"
                await self.send(report_msg)

        async def browse_and_analyze(self, url, objective):
            findings = []
            console_messages = []
            page_errors = []

            async def on_console(msg):
                if msg.type in ("error", "warning"):
                    console_messages.append({"type": msg.type, "text": msg.text})

            async def on_page_error(exc):
                page_errors.append(str(exc))

            try:
                async with async_playwright() as p:
                    browser = await p.chromium.launch(headless=True)
                    context = await browser.new_context(ignore_https_errors=True)
                    page = await context.new_page()
                    page.on("console", on_console)
                    page.on("pageerror", on_page_error)

                    try:
                        response = await page.goto(url, timeout=60000, wait_until="networkidle")
                    except Exception as e:
                        await browser.close()
                        return f"❌ Falha na navegação inicial: {e}"

                    title = await page.title()
                    content = await page.content()
                    headers = response.headers if response else {}

                    findings.append({"type": "Título da página", "value": title})
                    findings.append({"type": "URL analisada", "value": url})

                    lowered = content.lower()
                    suspicious_tokens = [
                        "index of /",
                        "/.git",
                        "git/config",
                        "password",
                        "senha",
                        "api_key",
                        "token",
                        "<iframe",
                        "<script",
                    ]

                    for token in suspicious_tokens:
                        if token in lowered:
                            finding = {"type": "Padrão suspeito detectado", "value": token}
                            findings.append(finding)
                            self.agent.learn_pattern(token)

                    if "x-frame-options" not in headers:
                        findings.append({"type": "Falha preventiva", "value": "Ausência de X-Frame-Options pode permitir clickjacking"})
                    if "content-security-policy" not in headers:
                        findings.append({"type": "Falha preventiva", "value": "Ausência de Content-Security-Policy pode permitir XSS futuro"})
                    if "x-content-type-options" not in headers:
                        findings.append({"type": "Falha preventiva", "value": "Ausência de X-Content-Type-Options pode permitir sniffing"})
                    if "referrer-policy" not in headers:
                        findings.append({"type": "Falha preventiva", "value": "Ausência de Referrer-Policy pode expor dados de referência"})

                    if console_messages:
                        findings.append({"type": "Mensagens de console", "value": console_messages})
                    if page_errors:
                        findings.append({"type": "Erros de página", "value": page_errors})

                    if headers:
                        findings.append({"type": "Status HTTP", "value": response.status})
                        findings.append({"type": "Headers", "value": {k: v for k, v in headers.items() if k.lower() in ["server", "x-frame-options", "content-security-policy", "x-content-type-options", "referrer-policy"]}})

                    if self.agent.learned_patterns:
                        learned_matches = [pattern for pattern in self.agent.learned_patterns if pattern in lowered]
                        if learned_matches:
                            findings.append({"type": "Heurísticas aprendidas", "value": learned_matches})

                    await browser.close()

                if not findings:
                    return f"✅ Pesquisa concluída em {url}. Conteúdo lido com sucesso."

                return f"✅ Hermes completou a análise em {url}. Resultados: {findings}"

            except Exception as e:
                return f"❌ Falha na análise de Hermes: {e}"

    async def setup(self):
        print("Agente Hermes iniciado")
        self.add_behaviour(self.HermesBehaviour())
