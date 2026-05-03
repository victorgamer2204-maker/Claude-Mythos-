#!/usr/bin/env python3
"""
Sistema Multi-Agente para Detecção de Vulnerabilidades em Sistemas Avançados
Multi-Agent System for Vulnerability Detection in Advanced Systems
"""

import asyncio
import os
from agents.coordinator_agent import CoordinatorAgent
from agents.network_scanner_agent import NetworkScannerAgent
from agents.web_scanner_agent import WebScannerAgent
from agents.code_analyzer_agent import CodeAnalyzerAgent
from agents.detecta_agent import DetectaAgent
from agents.hermes_agent import HermesAgent


env_target_url = os.environ.get("TARGET_URL", "http://example.com")


async def main():
    # Configurações dos agentes
    coordinator_jid = "coordinator@localhost"
    network_jid = "network_scanner@localhost"
    web_jid = "web_scanner@localhost"
    code_jid = "code_analyzer@localhost"
    detecta_jid = "detecta@localhost"
    password = "secret"

    # Criar agentes
    coordinator = CoordinatorAgent(coordinator_jid, password, env_target_url)
    network_scanner = NetworkScannerAgent(network_jid, password)
    web_scanner = WebScannerAgent(web_jid, password)
    code_analyzer = CodeAnalyzerAgent(code_jid, password)
    detecta = DetectaAgent(detecta_jid, password)
    hermes = HermesAgent("hermes@localhost", password)

    # Iniciar agentes
    await coordinator.start()
    await network_scanner.start()
    await web_scanner.start()
    await code_analyzer.start()
    await detecta.start()
    await hermes.start()

    print("Sistema Multi-Agente iniciado. Aguardando tarefas...")

    # Manter o sistema rodando
    try:
        while True:
            await asyncio.sleep(1)
    except KeyboardInterrupt:
        print("Encerrando sistema...")
        await coordinator.stop()
        await network_scanner.stop()
        await web_scanner.stop()
        await code_analyzer.stop()
        await detecta.stop()
        await hermes.stop()


if __name__ == "__main__":
    asyncio.run(main())