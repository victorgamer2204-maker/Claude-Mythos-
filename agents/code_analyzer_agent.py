#!/usr/bin/env python3
"""
Agente Analisador de Código - Detecta vulnerabilidades no código
Code Analyzer Agent - Detects code vulnerabilities
"""

from spade import agent
from spade.behaviour import CyclicBehaviour
from spade.message import Message
import subprocess
import os


class CodeAnalyzerAgent(agent.Agent):
    class CodeAnalysisBehaviour(CyclicBehaviour):
        async def run(self):
            msg = await self.receive(timeout=10)
            if msg and msg.get_metadata("performative") == "request":
                print("Analisador de Código: Iniciando análise")
                # Usar bandit para análise de código Python
                target_dir = "/workspaces/Claude-Mythos-"  # Diretório do projeto

                try:
                    # Executar bandit
                    result = subprocess.run(['bandit', '-r', target_dir, '-f', 'json'],
                                          capture_output=True, text=True)
                    output = result.stdout

                    # Parsear resultados (simplificado)
                    vulnerabilities = []
                    if "severity" in output.lower():
                        vulnerabilities.append({"type": "Vulnerabilidade encontrada pelo Bandit", "details": output[:500]})

                    # Enviar relatório
                    report_msg = Message(to="coordinator@localhost")
                    report_msg.set_metadata("performative", "inform")
                    report_msg.body = f"Relatório de Código: {vulnerabilities}"
                    await self.send(report_msg)

                except Exception as e:
                    print(f"Erro na análise de código: {e}")

    async def setup(self):
        print("Agente Analisador de Código iniciado")
        self.add_behaviour(self.CodeAnalysisBehaviour())