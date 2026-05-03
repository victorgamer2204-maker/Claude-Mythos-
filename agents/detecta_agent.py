#!/usr/bin/env python3
"""
Agente Detecta - Detecta falhas e vulnerabilidades em sistemas avançados
Detecta Agent - Detects flaws and vulnerabilities in advanced systems
"""

from spade import agent
from spade.behaviour import CyclicBehaviour
from spade.message import Message


class DetectaAgent(agent.Agent):
    class DetectaBehaviour(CyclicBehaviour):
        async def run(self):
            msg = await self.receive(timeout=10)
            if msg and msg.get_metadata("performative") == "request":
                print("Detecta: Iniciando análise avançada de vulnerabilidades")

                # Simulação de detecção avançada em sistemas críticos
                vulnerabilities = [
                    {
                        "type": "Configuração insegura",
                        "detail": "Serviço exposto sem autenticação adequada"
                    },
                    {
                        "type": "Protocolo desatualizado",
                        "detail": "Uso de TLS 1.0/1.1 detectado em serviço crítico"
                    },
                    {
                        "type": "Credenciais fracas",
                        "detail": "Conta administrativa utiliza senha padrão ou fraca"
                    },
                    {
                        "type": "Falha de autorização",
                        "detail": "Recurso protegido acessível sem permissão adequada"
                    }
                ]

                report_msg = Message(to="coordinator@localhost")
                report_msg.set_metadata("performative", "inform")
                report_msg.body = f"Relatório Detecta: {vulnerabilities}"
                await self.send(report_msg)

    async def setup(self):
        print("Agente Detecta iniciado")
        self.add_behaviour(self.DetectaBehaviour())
