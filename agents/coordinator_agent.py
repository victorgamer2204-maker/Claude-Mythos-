#!/usr/bin/env python3
"""
Agente Coordenador - Coordena as atividades dos outros agentes
Coordinator Agent - Coordinates the activities of other agents
"""

import os
import json
import time
from spade import agent
from spade.behaviour import CyclicBehaviour
from spade.message import Message


class CoordinatorAgent(agent.Agent):
    def __init__(self, jid, password, target_url=None):
        super().__init__(jid, password)
        self.target_url = target_url or "http://example.com"
        self.expected_reports = {"network_scanner", "web_scanner", "code_analyzer", "detecta", "hermes"}
        self.state = {}
        self.dispatched = False

    def initialize_state(self):
        self.state = {
            "target": self.target_url,
            "status": "pending",
            "created_at": time.time(),
            "last_update": time.time(),
            "pending_agents": list(self.expected_reports),
            "reports": [],
            "summary": [],
        }
        self.log_state()

    def log_state(self):
        state_path = os.path.join(os.path.dirname(__file__), "orchestrator_state.json")
        self.state["last_update"] = time.time()
        try:
            with open(state_path, "w", encoding="utf-8") as state_file:
                json.dump(self.state, state_file, indent=2, ensure_ascii=False)
        except Exception as e:
            print(f"Falha ao gravar estado do orquestrador: {e}")

    class CoordinatorBehaviour(CyclicBehaviour):
        async def run(self):
            if not self.agent.dispatched:
                self.agent.initialize_state()
                self.agent.state["status"] = "scanning"
                self.agent.log_state()

                print(f"Coordenador: Disparando varredura autônoma para {self.agent.target_url}")

                tasks = [
                    ("network_scanner@localhost", "Scan network for vulnerabilities"),
                    ("web_scanner@localhost", self.agent.target_url),
                    ("code_analyzer@localhost", "Analyze code for vulnerabilities"),
                    ("detecta@localhost", "Perform advanced vulnerability detection"),
                    ("hermes@localhost", self.agent.target_url),
                ]

                for jid, body in tasks:
                    msg = Message(to=jid)
                    msg.set_metadata("performative", "request")
                    msg.body = body
                    await self.send(msg)
                    self.agent.state["summary"].append({"agent": jid, "status": "sent", "body": body})

                self.agent.dispatched = True
                self.agent.log_state()
                await self.sleep(5)
                return

            msg = await self.receive(timeout=10)
            if msg and msg.get_metadata("performative") == "inform":
                sender = msg.sender
                sender_name = str(sender).split("@")[0]
                report = msg.body
                print(f"Coordenador recebeu relatório de {sender_name}")

                report_entry = {
                    "agent": sender_name,
                    "report": report,
                }
                self.agent.state["reports"].append(report_entry)
                self.agent.expected_reports.discard(sender_name)
                self.agent.state["pending_agents"] = list(self.agent.expected_reports)

                if not self.agent.expected_reports:
                    self.agent.state["status"] = "completed"

                self.agent.log_state()

    async def setup(self):
        print("Agente Coordenador iniciado")
        self.add_behaviour(self.CoordinatorBehaviour())
