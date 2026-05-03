#!/usr/bin/env python3
"""
Agente Scanner Web - Detecta vulnerabilidades web
Web Scanner Agent - Detects web vulnerabilities
"""

from spade import agent
from spade.behaviour import CyclicBehaviour
from spade.message import Message
import requests
from bs4 import BeautifulSoup
from collections import deque
from urllib.parse import urljoin, urlparse
import json
import os


class WebScannerAgent(agent.Agent):
    class WebScanBehaviour(CyclicBehaviour):
        def initialize_state(self, target_url):
            self.state = {
                "target": target_url,
                "status": "running",
                "visited": [],
                "findings": [],
                "auth_issues": [],
            }
            self.log_state()

        def log_state(self):
            state_path = os.path.join(os.path.dirname(__file__), "security_state.json")
            try:
                with open(state_path, "w", encoding="utf-8") as state_file:
                    json.dump(self.state, state_file, indent=2, ensure_ascii=False)
            except Exception as e:
                print(f"Falha ao gravar estado de segurança: {e}")

        def identify_auth_scheme(self, response):
            www_auth = response.headers.get("WWW-Authenticate", "").strip()
            if www_auth:
                return www_auth.split()[0]
            if response.status_code == 401:
                return "HTTP 401 Unauthorized"
            if response.status_code == 403:
                return "HTTP 403 Forbidden"
            return "Desconhecido"

        def normalize_url(self, base_url, link):
            link = link.strip()
            if not link or link.startswith("#") or link.startswith("javascript:") or link.startswith("mailto:"):
                return None
            normalized = urljoin(base_url, link)
            parsed = urlparse(normalized)
            if parsed.scheme not in ("http", "https"):
                return None
            return parsed._replace(fragment="").geturl()

        def is_internal_link(self, base_url, link):
            parsed_base = urlparse(base_url)
            parsed_link = urlparse(link)
            return parsed_base.netloc == parsed_link.netloc

        def extract_links(self, base_url, soup):
            candidates = set()
            for tag, attr in [("a", "href"), ("link", "href"), ("script", "src"), ("img", "src")]:
                for element in soup.find_all(tag):
                    if element.has_attr(attr):
                        normalized = self.normalize_url(base_url, element[attr])
                        if normalized:
                            candidates.add(normalized)

            for form in soup.find_all("form"):
                action = form.get("action", "")
                normalized = self.normalize_url(base_url, action or base_url)
                if normalized:
                    candidates.add(normalized)

            for meta in soup.find_all("meta", attrs={"http-equiv": "refresh"}):
                content = meta.get("content", "")
                if ";" in content:
                    parts = content.split(";", 1)
                    url_part = parts[1].strip()
                    if url_part.lower().startswith("url="):
                        normalized = self.normalize_url(base_url, url_part[4:])
                        if normalized:
                            candidates.add(normalized)

            return candidates

        async def run(self):
            msg = await self.receive(timeout=10)
            if msg and msg.get_metadata("performative") == "request":
                target_url = msg.body.strip() if msg.body else "http://example.com"
                print(f"Scanner Web: Iniciando varredura profunda em {target_url}")

                self.initialize_state(target_url)
                requests.packages.urllib3.disable_warnings(requests.packages.urllib3.exceptions.InsecureRequestWarning)
                session = requests.Session()
                session.headers.update({
                    "User-Agent": "Mozilla/5.0 (compatible; Claude-Mythos Scanner/1.0)",
                })

                visited = set()
                queue = deque([target_url])
                max_pages = 100

                while queue and len(visited) < max_pages:
                    url = queue.popleft()
                    if url in visited:
                        continue
                    visited.add(url)

                    try:
                        response = session.get(url, allow_redirects=True, timeout=15, verify=False)
                        self.state["visited"].append({"url": response.url, "status": response.status_code})

                        if response.status_code in (401, 403):
                            auth_scheme = self.identify_auth_scheme(response)
                            finding = {
                                "type": "Acesso restrito",
                                "url": response.url,
                                "status": response.status_code,
                                "auth_scheme": auth_scheme,
                            }
                            self.state["auth_issues"].append(finding)
                            self.state["findings"].append(finding)
                            self.log_state()
                            continue

                        if response.status_code >= 500:
                            self.state["findings"].append({"type": "Erro de servidor", "url": response.url, "status": response.status_code})
                            self.log_state()
                            continue

                        content_type = response.headers.get("Content-Type", "")
                        if "text/html" not in content_type:
                            self.log_state()
                            continue

                        soup = BeautifulSoup(response.text, "html.parser")
                        headers = response.headers

                        if "X-Frame-Options" not in headers:
                            self.state["findings"].append({"type": "Ausência de X-Frame-Options", "url": response.url})
                        if "Content-Security-Policy" not in headers:
                            self.state["findings"].append({"type": "Ausência de Content-Security-Policy", "url": response.url})
                        if "X-Content-Type-Options" not in headers:
                            self.state["findings"].append({"type": "Ausência de X-Content-Type-Options", "url": response.url})
                        if "Referrer-Policy" not in headers:
                            self.state["findings"].append({"type": "Ausência de Referrer-Policy", "url": response.url})
                        if "Server" in headers:
                            self.state["findings"].append({"type": "Servidor detectado", "url": response.url, "server": headers.get("Server")})

                        for form in soup.find_all("form"):
                            if not form.find("input", {"name": "csrf_token"}) and not form.find("input", {"name": "csrfmiddlewaretoken"}):
                                self.state["findings"].append({"type": "Possível ausência de proteção CSRF", "url": response.url, "form": str(form)})

                        link_candidates = self.extract_links(response.url, soup)
                        for normalized in link_candidates:
                            if self.is_internal_link(target_url, normalized) and normalized not in visited and normalized not in queue:
                                queue.append(normalized)

                        self.log_state()

                    except requests.exceptions.RequestException as e:
                        error_entry = {"type": "Erro de navegação", "url": url, "detail": str(e)}
                        self.state["findings"].append(error_entry)
                        self.log_state()
                        continue

                self.state["status"] = "completed"
                self.log_state()

                report_msg = Message(to="coordinator@localhost")
                report_msg.set_metadata("performative", "inform")
                report_msg.body = f"Relatório Web: {self.state['findings']}"
                await self.send(report_msg)

    async def setup(self):
        print("Agente Scanner Web iniciado")
        self.add_behaviour(self.WebScanBehaviour())
