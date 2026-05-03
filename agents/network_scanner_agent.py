#!/usr/bin/env python3
"""
Agente Scanner de Rede - Detecta vulnerabilidades de rede
Network Scanner Agent - Detects network vulnerabilities
"""

from spade import agent
from spade.behaviour import CyclicBehaviour
from spade.message import Message
import scapy.all as scapy
import nmap


class NetworkScannerAgent(agent.Agent):
    class NetworkScanBehaviour(CyclicBehaviour):
        async def run(self):
            msg = await self.receive(timeout=10)
            if msg and msg.get_metadata("performative") == "request":
                print("Scanner de Rede: Iniciando varredura de rede")
                # Simulação de varredura de rede
                # Em um sistema real, usaria nmap ou scapy para scan

                # Exemplo simples com scapy (ARP scan)
                try:
                    # arp_request = scapy.ARP(pdst="192.168.1.1/24")
                    # broadcast = scapy.Ether(dst="ff:ff:ff:ff:ff:ff")
                    # arp_request_broadcast = broadcast/arp_request
                    # answered_list = scapy.srp(arp_request_broadcast, timeout=1, verbose=False)[0]
                    # clients_list = []
                    # for element in answered_list:
                    #     client_dict = {"ip": element[1].psrc, "mac": element[1].hwsrc}
                    #     clients_list.append(client_dict)
                    # print(f"Dispositivos encontrados: {clients_list}")

                    # Para demonstração, simular vulnerabilidades encontradas
                    vulnerabilities = [
                        {"type": "Porta aberta", "port": 80, "service": "HTTP"},
                        {"type": "Versão desatualizada", "service": "SSH"}
                    ]

                    # Enviar relatório para coordenador
                    report_msg = Message(to="coordinator@localhost")
                    report_msg.set_metadata("performative", "inform")
                    report_msg.body = f"Relatório de Rede: {vulnerabilities}"
                    await self.send(report_msg)

                except Exception as e:
                    print(f"Erro na varredura de rede: {e}")

    async def setup(self):
        print("Agente Scanner de Rede iniciado")
        self.add_behaviour(self.NetworkScanBehaviour())