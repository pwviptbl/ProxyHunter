# ProxyHunter

[![CI](https://github.com/pwviptbl/ProxyHunter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/pwviptbl/ProxyHunter/actions/workflows/ci.yml)

Intercepta requisições HTTP para um determinado domínio e altera parâmetros específicos antes de enviar a requisição.

## Descrição

Aplicação Python com interface gráfica que permite configurar regras de interceptação para modificar parâmetros de requisições HTTP. Quando o navegador envia uma requisição para uma rota configurada, o proxy intercepta, modifica apenas os parâmetros especificados e encaminha a requisição mantendo todos os outros parâmetros originais.

![alt text](imagens/image.png)

## Funcionalidades

Aplicação com interface gráfica (PySide6) organizada em abas, e uma CLI para automação.

### Proxy e interceptação

- Proxy HTTP/HTTPS (mitmproxy) com interceptação de requisições e respostas.
- Regras por host/path para alterar parâmetros em GET (query string), POST (form data) e `application/json` (request/response).
- Interceptação manual (Forward/Drop) com edição antes do envio.
- Porta configurável e persistência de configurações em JSON.
- Escopo (in-scope/out-of-scope) para limitar captura, scan e spider.

### Histórico e análise

- Histórico de requisições com filtros e visualização detalhada de Request/Response.
- Comparador (diff lado a lado de requisições e respostas).
- Repetição (reenviar e editar requisições).
- Sender (CLI): envio em massa a partir de lista/arquivo, com concorrência (threads).

### Ferramentas auxiliares

- Decoder (Base64, URL, HTML, Hex e hashes).
- JWT Editor (decodificar, editar, assinar e enviar para Repetição).
- Cookie (Cookie Jar): captura e sessão forçada para Repetição/Attacker.
- Tecnologias (detecção de tecnologias por host).

### Attacker (Intruder)

- Fuzzing/ataques automatizados com marcadores de payload `§...§` e controle de concorrência (threads).
- Tipos de ataque disponíveis na interface: Sniper, Battering Ram, Pitchfork, Cluster Bomb (o suporte efetivo pode variar por versão).

### Scanner de vulnerabilidades

- Scanner passivo no tráfego (ex.: vazamentos, headers/cookies inseguros, padrões de SQLi/XSS/path traversal, heurísticas de CVE/CSRF).
- Scanner ativo sob demanda com módulos (SQLi, XSS, SSTI, LFI, Open Redirect, Header Injection, IDOR, Command Injection e OAST para SSRF/RCE quando configurado).
- Módulos ativáveis/desativáveis por configuração.

### Spider/Crawler

- Descoberta automática de URLs/endpoints, formulários/campos e parâmetros.
- Integração com histórico e exportação (rotas/sitemap).

### Automação de cadastro

- Aba de automação para preencher um input em lote com valores de um arquivo e clicar em um botão real no browser.
- Os seletores aceitam CSS completo, incluindo `#id`, `.class` e expressões como `input[name='nome']` ou `.btn-cadastrar`.

### Projetos (.pxh), Site Map e Relatórios

- Workspaces persistentes em SQLite (`.pxh`, modo WAL) sem limite de 1.000 itens, com escopo, tecnologias e anotações.
- Site Map hierárquico em árvore (aba `Site Map` na GUI e `project sitemap` na CLI).
- Exportação de achados em **SARIF 2.1.0** (`project export-sarif`, `dast --sarif` e menu `Projeto → Exportar SARIF 2.1.0...`).
- Plugins passivos externos (`plugins/` + `plugins list`).

### DAST Unificado (GUI e CLI)

- Pipeline completo em um comando (`dast`): discovery (HTTP BFS ou Playwright/Chromium com `--browser` para SPAs) → scan passivo (+ plugins) → filtro de superfície testável → scan ativo (com rate-limit e sessão) → `.pxh`, relatório Markdown, SARIF 2.1.0 e gate de CI (`--fail-on`).
- Aba `DAST` na GUI PySide6 para disparar scans rápidos, acompanhar progresso em tempo real e exportar Markdown/SARIF.

### Sessão, Rate-Limit, RBAC, APIs e Entropia

- **Session Handler & Rate-Limit**: macros de reautenticação (cookies/JWT/CSRF), controle de RPS e concorrência máxima por host (aba `Sessão & Rate-Limit`, comandos `session` e `ratelimit`).
- **Política RBAC**: verificação declarativa de controle de acesso entre perfil autorizado e perfis restritos/anônimo com integração ao Comparador (aba `Política RBAC` e comando `policy check`).
- **Importador de APIs e GraphQL**: suporte a OpenAPI 3, Swagger 2 e Postman v2.1 (`api import` e menu `Projeto → Importar API...`), além de introspecção GraphQL (`api graphql-introspect` e menu `Projeto → Introspecção GraphQL...`).
- **Entropia de Tokens (Sequencer)**: cálculo de entropia de Shannon e detecção de tokens sequenciais/fracos (aba `Entropia` e comando `tokens analyze`).

### WebSocket

- Monitoramento e histórico de conexões e mensagens (texto e binário) com busca, filtros por direção/tipo e exportação JSON por conexão.
- Reenvio/edição ativa de mensagens WebSocket ainda não implementado (planejado).

### CLI e automação com IA

- CLI para executar headless, crawl (HTTP ou Playwright), exportar histórico/spider, rodar scans, pipeline `dast` e gerar relatório em Markdown/SARIF.
- Agente autônomo (Playwright + LLM: Gemini/OpenAI/Ollama) para navegação e preenchimento de formulários.
- Campanhas de rotas capturadas: navegação manual pelo proxy, filtro de ruído estático, deduplicação e scan em lote das requests testáveis.

Detalhes por aba: ver `docs/funcionalidades.md`.

### Campanhas para sistemas legados

Para aplicações com frames e menus antigos, como e-Cidade, o fluxo recomendado é
capturar a navegação manual e depois rodar o scanner somente no que tem
superfície de teste:

Na GUI, use a aba `Campanhas` para iniciar/finalizar captura, revisar a lista,
importar/exportar campanhas e executar scan selecionado ou em lote.

```bash
./.venv/bin/python scripts/cli.py campaign capture https://alvo.local/e-cidade \
  --scope alvo.local \
  --out logs/ecidade-campaign.json

./.venv/bin/python scripts/cli.py campaign scan \
  --file logs/ecidade-campaign.json \
  --history-out logs/ecidade-campaign-history.json \
  --report reports/ecidade-campaign.md
```

Por padrão, a campanha mantém `GET` com parâmetro e `POST`/`PUT`/`PATCH`/`DELETE`
com query ou corpo testável, ignorando recursos estáticos como JS, CSS, imagens,
fontes e PDFs. Veja `docs/CAMPANHAS.md`.

### Laboratório QA Local (Testes E2E Defensivos)

O repositório inclui um laboratório Flask isolado em `127.0.0.1:5050` (`vulnerable_app/qa_lab_server.py`) com SQLite e arquivos temporários — pronto para validar todos os módulos do ProxyHunter sem alterar `vulnerable_app/vulnerable_server.py` nem `vulnerable_app/database.db`:

```bash
# 1) Subir o laboratório (somente loopback)
./.venv/bin/python vulnerable_app/qa_lab_server.py

# 2) Pipeline DAST completo (HTTP BFS ou --browser para SPAs) + relatórios + gate de CI
PYTHONPATH=. ./.venv/bin/python scripts/cli.py dast http://127.0.0.1:5050 \
  --max-pages 20 --max-forms 10 \
  --project logs/qa_lab.pxh --report-md logs/qa_lab.md --sarif logs/qa_lab.sarif \
  --fail-on High

# Modo browser (Playwright/Chromium — requer navegador instalado via `playwright install chromium`)
PYTHONPATH=. ./.venv/bin/python scripts/cli.py dast http://127.0.0.1:5050 \
  --browser --max-pages 20 --project logs/qa_lab_spa.pxh --report-md logs/qa_lab_spa.md

# 3) Importar OpenAPI 3.0.3 e fazer introspecção GraphQL no projeto
curl -s http://127.0.0.1:5050/openapi.json -o logs/qa_openapi.json
PYTHONPATH=. ./.venv/bin/python scripts/cli.py api import logs/qa_openapi.json --project logs/qa_lab.pxh
PYTHONPATH=. ./.venv/bin/python scripts/cli.py api graphql-introspect http://127.0.0.1:5050/graphql --project logs/qa_lab.pxh

# 4) Verificação RBAC (PASS em /api/admin/audit, FAIL em /api/internal/metrics)
PYTHONPATH=. ./.venv/bin/python scripts/cli.py policy check --policy-file vulnerable_app/qa_lab_policy.json

# 5) Análise de entropia, plugins, Site Map e resumo do projeto
PYTHONPATH=. ./.venv/bin/python scripts/cli.py tokens analyze --token 100001 --token 100002 --token 100003 --token 100004
PYTHONPATH=. ./.venv/bin/python scripts/cli.py plugins list
PYTHONPATH=. ./.venv/bin/python scripts/cli.py project sitemap logs/qa_lab.pxh
PYTHONPATH=. ./.venv/bin/python scripts/cli.py project info logs/qa_lab.pxh
```

## Roadmap (Ideias de Próximas Funcionalidades)

- CORS checker: teste de misconfigurações CORS (planejado).
- Param miner: hidden params, content discovery, dirs, vhosts e arquivos de backup (planejado).
- OAST: melhorar UX/config e cobertura (SSRF/RCE/blind) (planejado).
- Subdomain enumerator: descoberta de subdomínios (planejado).
- WAF detector: identificação e tentativas de bypass de WAFs (planejado).
- Scope: UI, padrões avançados e exclusões para filtrar tráfego (planejado).
- WebSocket: replay/reenvio e edição ativa de mensagens (planejado).

## Backlog Priorizado (Melhorias Reais)

### Concluído recentemente

- Projetos SQLite (`.pxh`), Site Map hierárquico e exportação SARIF 2.1.0.
- Session Handler (macros de reautenticação) e Rate-Limit por host.
- Verificador declarativo de políticas RBAC (`policy check` + aba `Política RBAC`).
- Importador OpenAPI 3 / Swagger 2 / Postman v2.1 e introspecção GraphQL.
- Análise de entropia de tokens (Sequencer) e carregador de plugins passivos.
- Filtros, busca e exportação JSON no histórico WebSocket.
- Remoção de defaults sensíveis de OAST (configuração explícita obrigatória).
- Pipeline DAST unificado (`dast`, incluindo `--browser` / `--headful`) e aba `DAST` na GUI.
- Laboratório QA isolado (`vulnerable_app/qa_lab_server.py` + `tests/test_qa_lab_full.py`).

### Próximos passos

- WebSocket: reenvio/replay ativo de mensagens (cliente/servidor).
- Interceptação: suporte a `multipart/form-data`; regras de JSON mais robustas (paths em JSON, arrays e múltiplos matches).
- CORS checker: verificação automatizada de misconfigs.
- GraphQL: fuzzing automatizado de queries/mutations descobertas na introspecção.


## Tor (Proxy SOCKS5)

Para usar recursos que dependem do Tor, instale e inicie o serviço:

**Linux:**
```bash
sudo apt install tor
sudo systemctl start tor
```

**Windows:**
```powershell
choco install tor
Start-Process tor
```
O proxy SOCKS5 ficará disponível em 127.0.0.1:9050.

---

## Instalação

### Pré-requisitos

- Python 3.7 ou superior
- pip (gerenciador de pacotes Python)

### Passos

1. Clone o repositório:
```bash
git clone https://github.com/pwviptbl/ProxyHunter.git
cd ProxyHunter
```

2. Instale as dependências:
```bash
pip install -r config/requirements.txt
```

### Ambiente Virtual

Para isolar as dependências do projeto, é recomendado usar um ambiente virtual.

1. Criar o ambiente virtual:
```bash
python -m venv .venv
```

2. Ativar o ambiente virtual:
   - No Windows:
```bash
.venv\Scripts\activate
```
   - No Linux/Mac:
```bash
source .venv/bin/activate
```

3. Para desativar:
```bash
deactivate
```

> 💡 Lembre-se de ativar o ambiente virtual antes de instalar as dependências e executar o projeto.

## Build do Executável Standalone

Para criar um executável standalone com ícone personalizado que pode ser distribuído sem instalar Python:

1. Instale o PyInstaller:
```bash
pip install pyinstaller
```

2. Execute o comando de build (adapte conforme seu sistema operacional):

   **Windows:**
   ```bash
   .venv\Scripts\activate
   pyinstaller --onefile --windowed --icon=imagens/icone_sfundo.png --paths=. --exclude PyQt5 --add-data "imagens/icone_sfundo.png;imagens/" --add-data "imagens/Principal.png;imagens/" scripts/pyside_proxy.py
   ```

   **Linux/Mac:**
   ```bash
   source .venv/bin/activate
   pyinstaller --onefile --windowed --icon=imagens/icone_sfundo.png --paths=. --exclude PyQt5 --add-data "imagens/icone_sfundo.png:imagens/" --add-data "imagens/Principal.png:imagens/" scripts/pyside_proxy.py
   ```

3. O executável será gerado em `dist/`:
   - **Windows**: `dist/pyside_proxy.exe`
   - **Linux/Mac**: `dist/pyside_proxy` (arquivo binário sem extensão)

> 💡 **Nota**: O executável inclui uma tela de loading (splash screen) compacta com a imagem `Principal.png` que aparece por 3 segundos durante o carregamento da aplicação.
> 
> 💡 **Nota**: O executável é autocontido e pode ser movido/copiado para qualquer local ou computador compatível sem precisar do ambiente Python original.
> 
> 💡 **Nota para Linux**: O ícone na barra de tarefas depende do desktop environment (GNOME, KDE, etc.) e pode não aparecer exatamente como no Windows, mas a aplicação funcionará normalmente.

## Uso

### 1. Iniciar a Aplicação

Execute o script de instalação que criará o ambiente virtual e instalará as dependências automaticamente:

- **Windows**: Clique duas vezes em `ProxyHunter-GUI.bat` ou execute no terminal:
```cmd
ProxyHunter-GUI.bat
```

- **Linux/Mac**: Execute no terminal:
```bash
chmod +x ProxyHunter-GUI.sh
./ProxyHunter-GUI.sh
```

O script irá:
1. Criar um ambiente virtual (se não existir)
2. Instalar as dependências necessárias
3. Iniciar a interface gráfica PySide6

> 💡 **Dica**: Nas execuções subsequentes, o script detectará o ambiente virtual existente e apenas iniciará a aplicação.

### 2. Configurar Regras de Interceptação

Na interface gráfica, vá para a aba **"Regras de Interceptação"**:

1. **Host/Domínio**: Digite o domínio a ser interceptado (ex: `exemplo.com`)
2. **Caminho**: Digite o caminho da rota (ex: `/contato`)
3. **Nome do Parâmetro**: Digite o nome do parâmetro a ser modificado (ex: `Titulo`)
4. **Novo Valor**: Digite o valor que substituirá o original (ex: `teste1`)
5. Clique em **"Adicionar Regra"**

### 3. Visualizar Histórico de Requisições

Na aba **"Histórico de Requisições"**:

1. **Filtros**: Use os filtros para encontrar requisições específicas
   - Filtrar por método (GET, POST, etc.)
   - Filtrar por domínio usando regex (ex: `google.com|facebook.com`)
2. **Lista**: Veja todas as requisições capturadas com host, data, hora, método e status
3. **Detalhes**: Clique em uma requisição para ver detalhes completos
   - Aba "Request": Headers e body da requisição
   - Aba "Response": Status, headers e body da resposta

Para mais informações sobre o histórico, veja [docs/HISTORY_GUIDE.md](docs/HISTORY_GUIDE.md)

### 3.0. Configurar a Porta do Proxy

Por padrão, o proxy escuta na porta 9507, mas você pode configurar qualquer porta entre 1 e 65535.

#### Via Interface Gráfica:

1. No frame **"Controle do Proxy"** (parte superior da janela):
   - Veja o campo **"Porta"** com o valor atual
   - Digite a nova porta desejada
   - Clique em **"Salvar Porta"**
2. **Importante**: O proxy deve estar parado para alterar a porta
3. A configuração é salva automaticamente e será usada na próxima execução

#### Via Linha de Comando:

```bash
# Ver a porta configurada
python cli.py get-port

# Definir uma nova porta
python cli.py set-port 9090

# Iniciar o proxy com a porta configurada
python cli.py run

# Ou iniciar com uma porta específica (temporária)
python cli.py run --port 9090
```

> 💡 **Dica**: Ao alterar a porta, lembre-se de atualizar também as configurações do seu navegador para usar a nova porta.

### 3.X. CLI (Crawl + Historico)

Para usar a CLI com ambiente virtual e dependencias automaticas:

```bash
chmod +x ProxyHunter-CLI.sh
./ProxyHunter-CLI.sh --help
```

#### Crawl simples (HTTP)
```bash
./ProxyHunter-CLI.sh crawl --url http://example.com --depth 2 --max-pages 200 --max-forms 200
```

#### Crawl com navegador (Playwright, JS)
```bash
./ProxyHunter-CLI.sh crawl --url example.com --depth 3 --max-pages 200 --max-forms 200 --browser
```

#### Listar historico salvo
```bash
./ProxyHunter-CLI.sh history list --file logs/cli_history.json --limit 50
```

#### Scan passivo por ID
```bash
./ProxyHunter-CLI.sh scan-passive 3 --file logs/cli_history.json
```

#### Scan ativo por ID
```bash
./ProxyHunter-CLI.sh scan-active 3 --file logs/cli_history.json
```

#### Scan passivo + ativo (mesmo ID)
```bash
./ProxyHunter-CLI.sh scan-both 3 --file logs/cli_history.json
```

#### Scan passivo + ativo por dominio
```bash
./ProxyHunter-CLI.sh scan-both-domain example.com --file logs/cli_history.json
```

#### Relatorio em Markdown
```bash
./ProxyHunter-CLI.sh report-md --domain example.com --file logs/cli_history.json --out logs/report.md
```

### 3.Y. Agente Autônomo Inteligente 🤖

O agente autônomo usa **IA (LLM)** para navegar em sites como um humano faria - identificando elementos, preenchendo formulários e mapeando rotas automaticamente. Captura TODAS as requisições e salva automaticamente.

#### Navegação simples (explorar site)
```bash
./ProxyHunter-CLI.sh agent http://example.com
```

#### Com objetivo específico
```bash
./ProxyHunter-CLI.sh agent http://example.com -o "explorar páginas e preencher formulários"
```

#### Com credenciais para login
```bash
./ProxyHunter-CLI.sh agent http://example.com -o "fazer login e mapear área logada" -u admin -p secret
```

#### Ver navegador (modo visual)
```bash
./ProxyHunter-CLI.sh agent http://example.com --headful
```

**Arquivos gerados:**
- `logs/cli_history.json` - Histórico de requisições (compatível com scan-passive/active)
- `logs/cli_spider.json` - Rotas descobertas

**Configuração do LLM** (`config/ai_config.json`):
```json
{
    "provider": "gemini",
    "api_key": "YOUR_API_KEY",
    "model": "gemini-2.5-flash-lite",
    "max_steps": 50
}
```

**Providers suportados:**
- **Gemini** (padrão) - Configure `GEMINI_API_KEY` ou `config/ai_config.json`
- **OpenAI** - Configure `OPENAI_API_KEY` ou `config/ai_config.json`
- **Ollama** - Local, sem API key necessária
- **GitHub Copilot** 🆕 - Usa OAuth Device Flow (gratuito para assinantes Copilot)

#### Autenticação GitHub Copilot 🔐

O GitHub Copilot permite usar modelos como `gpt-4o`, `claude-sonnet-4`, `gemini-2.5-pro` **gratuitamente** (para assinantes) via autenticação OAuth.

**1. Fazer Login (uma única vez):**
```bash
cd /home/kali/Modelos/ProxyHunter
source .venv/bin/activate
python3 -c "from src.core.auth.github_auth import GitHubAuth; GitHubAuth().authenticate()"
```

O processo vai:
1. Abrir automaticamente o navegador em `https://github.com/login/device`
2. Mostrar um código no terminal (ex: `ABCD-1234`)
3. Cole o código no navegador e autorize
4. O token será salvo automaticamente em `.github_oauth_token.json`

**2. Configurar `config/ai_config.json`:**
```json
{
    "provider": "github-copilot",
    "model": "gpt-4o",
    "temperature": 0.3,
    "max_steps": 50
}
```

**3. Modelos disponíveis via Copilot:**

| Modelo | Custo | Descrição |
|--------|-------|-----------|
| `gpt-4o` | 0x (gratuito) | Rápido, bom para tarefas gerais |
| `gpt-5-mini` | 0x (gratuito) | Otimizado para tarefas leves |
| `claude-haiku-4.5` | 0.33x | Bom para organizar contexto |
| `claude-sonnet-4` | 1x | Raciocínio equilibrado |
| `gemini-2.5-pro` | 1x | Multimodal, análise de imagens |
| `gpt-5` | 1x | Modelo principal OpenAI |

**4. Verificar status da autenticação:**
```bash
python3 -c "from src.core.auth.github_auth import GitHubAuth; auth = GitHubAuth(); print(auth.get_status())"
```
- `CONNECTED` = Pronto para usar
- `DISCONNECTED` = Precisa fazer login

> ⚠️ **Nota**: Sem credenciais, o agente preenche formulários com dados aleatórios para mapear rotas.


> 💡 **Nota**: A pasta `logs/` e os arquivos de historico/spider sao gerados automaticamente e estao no `.gitignore`.


### 3.1. Intercept Manual (Forward/Drop)

Na aba **"Intercept Manual"**, você pode pausar requisições e modificá-las manualmente antes de enviá-las:

1. **Ativar Intercept**: 
   - Clique no botão "Intercept is OFF" para ativar
   - O botão ficará verde: "Intercept is ON"
   
2. **Interceptar Requisição**:
   - Quando uma requisição for feita, ela aparecerá na aba
   - Você verá: Método, URL, Headers e Body
   
3. **Modificar Requisição**:
   - Edite os headers no campo "Headers"
   - Edite o body no campo "Body"
   
4. **Tomar Ação**:
   - **Forward**: Envia a requisição (com suas modificações)
   - **Drop**: Cancela a requisição (não envia ao servidor)

5. **Desativar Intercept**:
   - Clique em "Intercept is ON" para desativar
   - As requisições voltarão a passar normalmente

> 💡 **Dica**: Esta funcionalidade é inspirada no Burp Suite e é ideal para testes manuais de segurança e análise de requisições.

Para mais informações sobre o Intercept Manual, veja [docs/INTERCEPT_MANUAL_FEATURE.md](docs/INTERCEPT_MANUAL_FEATURE.md)

### 3.1.5. Intruder Avançado (Ataques Automatizados) 💥

Na aba **"💥 Intruder"**, você pode realizar ataques automatizados com múltiplas requisições:

1. **Marcar Posições de Payload**:
   - Use `§...§` para marcar onde inserir payloads
   - Exemplo: `GET /login?user=§admin§&pass=§123§`
   - Selecione texto e clique "📋 Marcar Posições" para facilitar

2. **Escolher Tipo de Ataque**:
   - **Sniper**: Testa cada posição individualmente (fuzzing)
   - **Battering Ram**: Mesmo payload em todas as posições
   - **Pitchfork**: Combina sets em paralelo (credenciais)
   - **Cluster Bomb**: Todas as combinações possíveis (brute-force)

3. **Configurar Payloads**:
   - **Payload Set 1**: Arquivo .txt com payloads (obrigatório)
   - **Payload Set 2**: Arquivo .txt adicional (para Pitchfork/Cluster Bomb)

4. **Processamento** (opcional):
   - ✓ URL Encode, Base64, MD5 Hash
   - Prefix/Suffix para adicionar texto aos payloads

5. **Grep Extraction** (opcional):
   - Use regex para extrair dados das respostas
   - Exemplo: `token=([a-zA-Z0-9]+)` para capturar tokens

6. **Iniciar Ataque**:
   - Ajuste threads (padrão: 10)
   - Clique "▶ Iniciar Ataque"
   - Monitore resultados em tempo real

**Exemplo de Uso - Brute Force**:
```
POST /login HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded

username=§admin§&password=§password§
```

Com Pitchfork e dois arquivos (users.txt e passwords.txt), você testa combinações específicas.

> 💡 **Dica**: O Intruder é poderoso! Use com responsabilidade e apenas em ambientes autorizados.

Para mais informações detalhadas, veja [docs/INTRUDER_GUIDE.md](docs/INTRUDER_GUIDE.md)

### 3.2. Spider/Crawler (Descoberta Automática)

Na aba **"🕷️ Spider/Crawler"**, você pode descobrir automaticamente páginas, endpoints e formulários:

1. **Iniciar o Proxy**: 
   - Primeiro, certifique-se de que o proxy está em execução
   
2. **Configurar o Spider**:
   - **URL Inicial**: Digite a URL base do site a mapear (ex: `http://exemplo.com`)
   - **Profundidade Máxima**: Número de níveis de links a seguir (padrão: 3)
   - **Máximo de URLs**: Limite de URLs a descobrir (padrão: 1000)
   
3. **Iniciar Spider**:
   - Clique em "▶ Iniciar Spider"
   - O spider começará a descobrir automaticamente quando você navegar no site
   
4. **Navegar no Site**:
   - Use seu navegador normalmente
   - O spider analisará automaticamente as respostas HTML
   - Links, formulários e endpoints serão descobertos
   
5. **Visualizar Descobertas**:
   - **URLs Descobertas**: Lista de todas as URLs encontradas
   - **Formulários**: Tabela com formulários, métodos e campos de entrada
   - **Sitemap**: Estrutura do site organizada por host e paths
   
6. **Exportar**:
   - Use o botão "💾 Exportar" para salvar o sitemap em arquivo
   - Use "📋 Copiar Todas" para copiar as URLs para a área de transferência
   
7. **Parar Spider**:
   - Clique em "⏹ Parar Spider" quando terminar
   - Use "🗑 Limpar Dados" para resetar os resultados

> 💡 **Dica**: O Spider funciona passivamente analisando as respostas do proxy. Quanto mais você navegar pelo site, mais completo será o mapeamento!

### 3.3. Scanner Ativo (Detecção Avançada de Vulnerabilidades)

Na aba **"Scanner 🔐"**, você pode executar scans ativos em requisições específicas:

1. **Scanner Passivo (Automático)**:
   - Funciona automaticamente em todas as requisições
   - Analisa respostas HTTP em busca de padrões conhecidos
   - Detecta: SQL Injection (erros), XSS, CSRF, Path Traversal, CVEs, informações sensíveis
   
2. **Scanner Ativo (Manual)**:
   - Testa ativamente enviando payloads específicos
   - **Como usar**:
     1. Vá para a aba "Histórico de Requisições"
     2. Selecione uma requisição para testar
     3. Volte para a aba "Scanner 🔐"
     4. Clique em "🔍 Scan Ativo"
     5. Aguarde a conclusão do scan
     6. Visualize as vulnerabilidades encontradas na lista

3. **Tipos de Vulnerabilidades Detectadas pelo Scanner Ativo**:
   - **SQL Injection**:
     - Error-Based: Detecta erros SQL na resposta
     - Boolean-Based: Compara respostas TRUE vs FALSE
     - Time-Based: Detecta delays (SLEEP, WAITFOR)
   - **XSS Refletido**: Verifica se payloads são refletidos na resposta
   - **Command Injection**: Testa execução de comandos do sistema
   
4. **Visualizar Resultados**:
   - Vulnerabilidades aparecem na lista com severidade (Critical/High/Medium/Low)
   - Clique em uma vulnerabilidade para ver detalhes completos
   - Use filtros para organizar por severidade ou tipo

> ⚠️ **Aviso Importante**: O Scanner Ativo envia múltiplas requisições com payloads de teste. Use APENAS em:
> - ✅ Seus próprios sistemas ou aplicações
> - ✅ Ambientes de teste autorizados
> - ✅ Com permissão explícita
> 
> NÃO use em sistemas de terceiros sem autorização!

### 4. Iniciar o Proxy

Clique no botão **"Iniciar Proxy"**. O servidor será iniciado na porta configurada (padrão: 9507).

### 5. Configurar o Navegador

Configure seu navegador para usar o proxy:

- **Host/IP**: `localhost` ou `127.0.0.1`
- **Porta**: A porta configurada (padrão: `9507`)

> 💡 Para interceptar tráfego HTTPS é obrigatório instalar o certificado raiz do mitmproxy. Com o proxy em execução, acesse `http://mitm.it`, baixe o certificado para o seu sistema/navegador e instale-o na lista de autoridades confiáveis. Reinicie o navegador depois dessa etapa.

#### Exemplo no Firefox:
1. Configurações → Geral → Configurações de Rede
2. Configurar Proxy Manualmente
3. HTTP Proxy: `localhost`, Porta: a porta configurada (ex: `9507`)
4. Marcar "Usar este proxy para todos os protocolos"

#### Exemplo no Chrome:
Use as configurações de sistema ou extensões como "Proxy SwitchyOmega"

### 6. Navegação

Navegue normalmente. Quando acessar uma URL que corresponda às regras configuradas, os parâmetros serão automaticamente substituídos.

### Uso via Linha de Comando (CLI)

A aplicação também pode ser controlada via terminal usando `scripts/cli.py`.

#### Listar Regras
```bash
python scripts/cli.py list
```

#### Adicionar uma Regra
```bash
python scripts/cli.py add --host exemplo.com --path /login --param user --value admin
```

#### Remover uma Regra
Use o índice (o número # da lista) para remover.
```bash
python scripts/cli.py remove 1
```

#### Ativar/Desativar uma Regra
Use o índice para ativar ou desativar.
```bash
python scripts/cli.py toggle 1
```

#### Configurar a Porta
```bash
# Ver a porta atual
python scripts/cli.py get-port

# Definir uma nova porta
python scripts/cli.py set-port 9090
```

#### Iniciar o Proxy (Headless)
```bash
# Inicia com a porta configurada
python scripts/cli.py run

# Ou especifica uma porta temporária
python scripts/cli.py run --port 9090
```

#### Enviar Requisições em Massa (Sender)
Para automatizar testes de carga ou fuzzing, use o comando `send`. Crie um arquivo `lista.txt` com um valor por linha.

```bash
# Exemplo de conteúdo para lista.txt
valor1
valor2
valor3
```

```bash
python scripts/cli.py send --url http://exemplo.com/api --file lista.txt --param userID --threads 10
```
Este comando enviará requisições para `http://exemplo.com/api?userID=valor1`, `.../api?userID=valor2`, etc., usando 10 threads simultâneas.

#### Obter Informações do Sistema
Para ajudar a decidir o número de threads, use o comando `info`.
```bash
python scripts/cli.py info
```

## Exemplo de Uso

**Configuração:**
- Host: `exemplo.com`
- Caminho: `/contato`
- Parâmetro: `Titulo`
- Valor: `teste1`

**Comportamento:**

Quando você acessar `exemplo.com/contato?Titulo=original&Nome=João`, o proxy irá modificar para:
`exemplo.com/contato?Titulo=teste1&Nome=João`

O parâmetro `Titulo` é substituído por `teste1`, mas o parâmetro `Nome` permanece com seu valor original.

## Estrutura de Arquivos

```
ProxyHunter/
├── scripts/                # Scripts executáveis
│   ├── cli.py             # Ponto de entrada para a CLI
│   └── pyside_proxy.py    # Ponto de entrada para a GUI PySide6
├── ProxyHunter-GUI.sh   # Script de instalação para Linux/Mac
├── ProxyHunter-GUI.bat  # Script de instalação para Windows
├── src/                   # Código fonte
│   ├── core/              # Lógica principal do proxy
│   └── ui/                # Interface gráfica
├── config/                # Arquivos de configuração
│   ├── requirements.txt   # Dependências
│   └── intercept_config.example.json  # Configuração de exemplo
├── docs/                  # Documentação
├── examples/              # Exemplos de uso
├── test/                  # Testes
└── README.md
```

## Gerenciamento de Regras

- **Adicionar Regra**: Preencha os campos e clique em "Adicionar Regra"
- **Remover Regra**: Selecione uma regra na lista e clique em "Remover Regra Selecionada"
- **Ativar/Desativar**: Selecione uma regra e clique em "Ativar/Desativar Regra"

## Tecnologias Utilizadas

- **Python 3**: Linguagem de programação
- **PySide6**: Interface gráfica moderna
- **mitmproxy**: Servidor proxy HTTP/HTTPS com capacidade de interceptação
- **JSON**: Armazenamento de configurações

## Observações

- O proxy intercepta apenas requisições HTTP. Para HTTPS, você precisará instalar o certificado CA do mitmproxy no navegador
- As configurações (regras e porta) são salvas automaticamente no arquivo `config/intercept_config.json`
- O proxy mantém todos os parâmetros não configurados com seus valores originais
- A porta padrão é 9507, mas pode ser alterada a qualquer momento via interface ou CLI
- A atividade do proxy (regras aplicadas, erros) é registrada com rotação automática em `logs/proxy.log` para facilitar a depuração.

## Diagnóstico e Testes

Para verificar a saúde do ambiente (dependências, configurações, OAST, Tor, logs e módulos ativos):

```bash
./ProxyHunter-CLI.sh healthcheck
# ou em formato JSON:
./ProxyHunter-CLI.sh healthcheck --json
```

Para executar a suíte de testes unitários:

```bash
PYTHONPATH=. ./.venv/bin/python -m unittest discover -s tests -v
```

## Solução de Problemas

### Certificado HTTPS
Se precisar interceptar HTTPS, instale o certificado do mitmproxy:
1. Com o proxy rodando, acesse: http://mitm.it
2. Siga as instruções para instalar o certificado no seu sistema
3. Reinicie o navegador para que ele reconheça a nova autoridade

### Porta já em uso
Se a porta padrão (9507) ou a porta configurada já estiver em uso, você tem algumas opções:

**Opção 1 - Alterar a Porta via Interface Gráfica:**
1. Certifique-se de que o proxy está parado
2. No frame "Controle do Proxy", altere o valor no campo "Porta"
3. Clique em "Salvar Porta"
4. Inicie o proxy novamente

**Opção 2 - Alterar a Porta via CLI:**
```bash
python cli.py set-port 9090
python cli.py run
```

**Opção 3 - Usar Porta Temporária (CLI):**
```bash
# Usa a porta 9090 apenas para esta execução
python cli.py run --port 9090
```

## Licença

Este projeto é licenciado sob a licença Non-Commercial (custom). Veja `LICENSE`.
