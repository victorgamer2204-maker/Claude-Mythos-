# Claude-Mythos-

Sistema Multi-Agente para Detecção de Vulnerabilidades em Sistemas Avançados

## Descrição

Este projeto implementa um sistema multi-agente baseado em SPADE (Smart Python multi-Agent Development Environment) para detectar vulnerabilidades em sistemas avançados. O sistema utiliza múltiplos agentes especializados que trabalham de forma coordenada para identificar diferentes tipos de vulnerabilidades.

## Agentes

- **Coordenador**: Coordena as atividades dos outros agentes e compila relatórios
- **Scanner de Rede**: Detecta vulnerabilidades de rede usando ferramentas como Scapy e Nmap
- **Scanner Web**: Identifica vulnerabilidades em aplicações web
- **Analisador de Código**: Realiza análise estática de código para encontrar vulnerabilidades
- **Detecta**: Executa detecção avançada de falhas e vulnerabilidades em sistemas críticos
- **Hermes**: Navega por URLs externas, analisa comportamento de páginas, detecta diretórios expostos, erros de console e possíveis vazamentos de dados

## Instalação

1. Instale as dependências:

   ```bash
   pip install -r requirements.txt
   ```

2. Instale o Playwright e o navegador Chromium:

   ```bash
   python -m playwright install chromium
   ```

3. Instale o XMPP server (prosody ou ejabberd) para comunicação entre agentes, ou use o servidor SPADE embutido.

## Uso

Execute o sistema principal:

```bash
TARGET_URL="http://example.com" python main.py
```

## Funcionalidades

- Detecção de portas abertas e serviços vulneráveis
- Análise de headers de segurança em aplicações web
- Verificação de ausência de proteções CSRF
- Varredura web de navegação profunda com recursividade forte e detecção de 401/403
- Orquestrador autônomo que dispara varredura sem comando externo
- Análise estática de código com Bandit

## Extensões Futuras

- Integração com LLMs para análise inteligente
- Suporte a mais tipos de vulnerabilidades
- Interface gráfica para visualização de resultados
- Relatórios detalhados em PDF
