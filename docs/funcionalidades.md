# Abas da Interface (18 abas)

- Regras
- Intercept
- Histórico
- Site Map
- Repetição
- Attacker (Intruder)
- Decoder
- JWT Editor
- Entropia (Sequencer)
- Comparador
- Política RBAC
- Cookie (Cookie Jar)
- Sessão & Rate-Limit
- Scanner
- DAST
- Spider
- WebSocket
- Tecnologias

# Funcionalidades

- **Regras:** Criação e gerenciamento de regras para interceptar/modificar tráfego por host/path e parâmetros.
- **Intercept:** Interceptação manual (Forward/Drop) e edição de requisições/respostas antes do envio.
- **Histórico:** Registro do tráfego, filtros e ações como enviar para Repetição, Attacker, Comparador, Scanner e JWT Editor.
- **Site Map:** Árvore hierárquica de hosts, rotas e tecnologias persistidas em projetos SQLite (`.pxh`).
- **Repetição:** Reenvio de uma requisição individual com edição de parâmetros, headers e corpo.
- **Attacker (Intruder):** Execução automatizada com marcadores de payload `§...§` e envio concorrente (threads).
- **Decoder:** Codificação/decodificação (Base64, URL, HTML, Hex) e hashes.
- **JWT Editor:** Decodificar, modificar e assinar JWT para testes (com envio para Repetição).
- **Entropia (Sequencer):** Análise estatística de entropia de Shannon e detecção de tokens previsíveis/sequenciais.
- **Comparador:** Comparação lado a lado de duas requisições/respostas, destacando diferenças.
- **Política RBAC:** Verificação comparativa de controle de acesso entre perfil autorizado, restrito e anônimo.
- **Cookie (Cookie Jar):** Captura e gerenciamento de cookies, com sessão forçada para Repetição/Attacker.
- **Sessão & Rate-Limit:** Macros de reautenticação (cookies/JWT/CSRF), limite de RPS e concorrência máxima por host.
- **Scanner:** Scan passivo no tráfego (incluindo plugins) e scan ativo sob demanda com módulos configuráveis.
- **DAST:** Execução rápida do pipeline unificado (HTTP ou Playwright/SPA, postura, workers, ignore file, exportação Markdown/SARIF).
- **Spider:** Descoberta automática de URLs/endpoints e formulários.
- **WebSocket:** Monitoramento, filtros, busca e exportação JSON de conexões e mensagens WebSocket.
- **Tecnologias:** Detecção e exibição de tecnologias usadas pelos alvos.
