# Contribuindo com o ProxyHunter

Obrigado por considerar contribuir com o **ProxyHunter**! O projeto foi desenhado para ser uma ferramenta aberta, modular e genérica para testes de segurança defensivos e pipelines DevSecOps.

## Ambiente de Desenvolvimento

```bash
git clone https://github.com/pwviptbl/ProxyHunter.git
cd ProxyHunter
python -m venv .venv
source .venv/bin/activate
pip install -r config/requirements.txt
pip install -e .
```

## Verificação Local

Antes de abrir um Pull Request, execute os checks abaixo:

```bash
bash -n ProxyHunter-CLI.sh ProxyHunter-GUI.sh
python -m py_compile scripts/cli.py src/core/*.py src/scanners/*.py vulnerable_app/qa_lab_server.py
PYTHONPATH=. python -m unittest discover -s tests -v
PYTHONPATH=. python scripts/cli.py check health
```

## Testando no Laboratório QA Local

O projeto inclui um servidor Flask isolado em `127.0.0.1:5050` (SQLite e arquivos temporários):

```bash
python vulnerable_app/qa_lab_server.py
```

Em outro terminal:

```bash
proxyhunter dast http://127.0.0.1:5050 \
  --plugins-dir examples/plugins \
  --report-md logs/qa_report.md \
  --sarif logs/qa_report.sarif
```

## Como Criar um Novo Plugin Passivo

1. Crie um arquivo `*.py` em `plugins/` (ou pasta personalizada passada via `--plugins-dir`).
2. Subclasse `PassivePlugin` de `src.core.plugin_loader`.
3. Implemente `analyze(self, request_data, response_data) -> List[Dict[str, Any]]`.

Veja o exemplo completo e funcional em [`examples/plugins/debug_header_plugin.py`](examples/plugins/debug_header_plugin.py).

## Como Criar um Novo Módulo Ativo

1. Crie um módulo em `src/scanners/` herdando de `IScanModule` (`src/scanners/IScanModule.py`).
2. Implemente `run_test(self, request_node, injection_point, oast_client)`.
3. Registre em `InterceptConfig._get_default_active_scan_modules()` e `ActiveScanner._load_scan_modules()`.
4. Adicione testes unitários ou E2E em `tests/`.

## Diretrizes de Pull Request

- Mantenha alterações focadas e genéricas (sem acoplamento a sistemas específicos).
- Evite modificar `vulnerable_app/database.db` ou adicionar segredos reais ao repositório.
- Adicione ou atualize testes cobrindo a mudança e garanta que o workflow `CI` passe.
