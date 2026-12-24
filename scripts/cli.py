import sys
import os
import copy
import json
import click
import threading
import time
import asyncio

# Adiciona o diretório raiz do projeto ao path para importações corretas
project_root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, project_root)

from src.core.config import InterceptConfig
from src.core.auto_navigator import AutoNavigator, PlaywrightAutoNavigator
from src.core.agent import AutonomousAgent, LLMConfig


@click.group()
def cli():
    """ProxyHunter CLI - Proxy interceptador, DAST e utilitários de QA."""
    pass


# Para que o comando scan funcione, precisamos de acesso ao addon e ao histórico.
# Em um cenário real, isso poderia vir de um estado compartilhado ou de um proxy em execução.
# Aqui, vamos instanciá-los para permitir a chamada.
config_instance = InterceptConfig()
from src.core.history import RequestHistory
history_instance = RequestHistory()
from src.core.spider import Spider
spider_instance = Spider()
from src.core.addon import InterceptAddon
addon_instance = InterceptAddon(config_instance, history_instance, spider=spider_instance)




@cli.command('list', hidden=True)
def list_rules():
    """Lista todas as regras de interceptação configuradas."""
    config = InterceptConfig()
    rules = config.get_rules()

    if not rules:
        click.echo("Nenhuma regra configurada.")
        return

    click.echo(click.style(f"{'#':<3} {'STATUS':<8} {'HOST':<25} {'CAMINHO':<20} {'PARÂMETRO':<20} {'VALOR'}", bold=True))
    click.echo("-" * 100)

    for i, rule in enumerate(rules):
        status = "Ativo" if rule.get('enabled', True) else "Inativo"
        status_color = "green" if status == "Ativo" else "red"

        click.echo(
            f"{i+1:<3} "
            f"{click.style(status, fg=status_color):<8} "
            f"{rule['host']:<25} "
            f"{rule['path']:<20} "
            f"{rule['param_name']:<20} "
            f"{rule['param_value']}"
        )


@cli.command('add', hidden=True)
@click.option('--host', required=True, help="Host/domínio a ser interceptado.")
@click.option('--path', required=True, help="Caminho da rota (ex: /contato).")
@click.option('--param', 'param_name', required=True, help="Nome do parâmetro a ser modificado.")
@click.option('--value', 'param_value', required=True, help="Novo valor para o parâmetro.")
def add_rule(host, path, param_name, param_value):
    """Adiciona uma nova regra de interceptação."""
    config = InterceptConfig()
    success, message = config.add_rule(host, path, param_name, param_value)

    if success:
        click.echo(click.style(f"✓ {message}", fg="green"))
    else:
        click.echo(click.style(f"✗ {message}", fg="red"))


@cli.command('remove', hidden=True)
@click.argument('index', type=int)
def remove_rule(index):
    """Remove uma regra pelo seu número de índice."""
    config = InterceptConfig()
    rule_index = index - 1  # Converte para índice baseado em zero

    if 0 <= rule_index < len(config.get_rules()):
        if config.remove_rule(rule_index):
            click.echo(click.style(f"✓ Regra #{index} removida com sucesso!", fg="green"))
        else:
            click.echo(click.style(f"✗ Erro ao remover regra #{index}.", fg="red"))
    else:
        click.echo(click.style(f"✗ Erro: Índice #{index} é inválido.", fg="red"))


from mitmproxy.tools.dump import DumpMaster
from mitmproxy import options
from src.core.logger_config import log
from src.core.scanner import VulnerabilityScanner
from src.core.active_scanner import ActiveScanner
from src.core.oast_client import OASTClient
from src.core.campaign import (
    build_campaign,
    campaign_routes,
    parse_cookie_header,
    parse_raw_http_headers,
    update_campaign_auth,
)


CAMPAIGN_SCAN_TYPES = {
    "sqli": (["SqlInjectionModule"], ["SQLI"]),
    "xss": (["XssModule"], ["XSS"]),
    "command": ([], ["COMMAND"]),
    "ssti": (["SstiModule"], []),
    "lfi": (["LfiModule"], ["LFI"]),
    "open-redirect": (["OpenRedirectModule"], []),
    "header-injection": (["HeaderInjectionModule"], []),
    "idor": (["IdorModule"], []),
}

CAMPAIGN_INSERTION_LOCATIONS = {
    "body": ["BODY"],
    "body-query": ["BODY", "QUERY"],
    "all": None,
}


@cli.command('toggle', hidden=True)
@click.argument('index', type=int)
def toggle_rule(index):
    """Ativa ou desativa uma regra pelo seu número de índice."""
    config = InterceptConfig()
    rule_index = index - 1  # Converte para índice baseado em zero

    if 0 <= rule_index < len(config.get_rules()):
        if config.toggle_rule(rule_index):
            new_status = "Ativa" if config.get_rules()[rule_index]['enabled'] else "Inativa"
            click.echo(click.style(f"✓ Status da regra #{index} alterado para: {new_status}", fg="green"))
        else:
            click.echo(click.style(f"✗ Erro ao alterar status da regra #{index}.", fg="red"))
    else:
        click.echo(click.style(f"✗ Erro: Índice #{index} é inválido.", fg="red"))


@cli.command('set-port', hidden=True)
@click.argument('port', type=int)
def set_port(port):
    """Define a porta do proxy."""
    config = InterceptConfig()
    success, message = config.set_port(port)
    
    if success:
        click.echo(click.style(f"✓ {message}", fg="green"))
    else:
        click.echo(click.style(f"✗ {message}", fg="red"))


@cli.command('get-port', hidden=True)
def get_port():
    """Mostra a porta configurada do proxy."""
    config = InterceptConfig()
    port = config.get_port()
    click.echo(click.style(f"Porta configurada: {port}", fg="cyan"))


@cli.command('run', hidden=True)
@click.option('--port', type=int, default=None, help="Porta para o proxy escutar (padrão: configuração salva ou 9507)")
def run_proxy(port):
    """Inicia o proxy em modo headless."""
    config = InterceptConfig()
    
    # Se uma porta foi especificada via CLI, usa ela; caso contrário usa a configuração salva
    if port is not None:
        config.port = port
    
    actual_port = config.get_port()
    rules = config.get_rules()

    if not rules:
        click.echo(click.style("\n⚠️ Nenhuma regra configurada. Adicione uma com 'proxy rules add' primeiro.", fg="yellow"))
        return

    click.echo(click.style("=" * 60, fg="cyan"))
    click.echo(click.style("🚀 Iniciando ProxyHunter em modo headless...", bold=True, fg="cyan"))
    click.echo(click.style("=" * 60, fg="cyan"))

    log.info(f"Proxy (CLI) iniciando na porta {actual_port}...")
    loop = asyncio.get_event_loop()
    try:
        loop.run_until_complete(start_proxy_headless(config, actual_port))
    except KeyboardInterrupt:
        click.echo("\n✓ Proxy encerrado pelo usuário.")
        log.info("Proxy (CLI) encerrado pelo usuário.")
    except Exception as e:
        click.echo(click.style(f"\n❌ Erro ao executar proxy: {e}", fg="red"))
        log.error(f"Erro ao executar proxy (CLI): {e}", exc_info=True)


async def start_proxy_headless(config, port):
    """Função assíncrona para iniciar o mitmdump."""
    proxy_options = options.Options(listen_host='127.0.0.1', listen_port=port)
    master = DumpMaster(proxy_options, with_termlog=True, with_dumper=False)
    master.addons.add(InterceptAddon(config))

    click.echo(click.style(f"\nProxy escutando em http://127.0.0.1:{port}", fg="green"))
    click.echo("Pressione Ctrl+C para parar.")

    await master.run()


def _start_proxy_background(config, port, history=None, spider=None):
    proxy_options = options.Options(listen_host='127.0.0.1', listen_port=port)
    state = {"master": None}
    ready = threading.Event()

    def _run():
        loop = asyncio.new_event_loop()
        asyncio.set_event_loop(loop)
        try:
            async def _main():
                master = DumpMaster(proxy_options, with_termlog=False, with_dumper=False)
                master.addons.add(InterceptAddon(config, history=history, spider=spider))
                state["master"] = master
                ready.set()
                await master.run()

            loop.run_until_complete(_main())
        finally:
            try:
                loop.close()
            except Exception:
                pass

    thread = threading.Thread(target=_run, daemon=True)
    thread.start()
    ready.wait(timeout=3)
    return state["master"], thread


def _serialize_history(history: RequestHistory):
    entries = history.get_history()
    for entry in entries:
        ts = entry.get("timestamp")
        try:
            entry["timestamp"] = ts.isoformat()
        except Exception:
            entry["timestamp"] = str(ts)
    return entries


def _save_json(path: str, data):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        json.dump(data, f, indent=2, ensure_ascii=False)


def _load_json(path: str):
    with open(path, "r", encoding="utf-8") as f:
        return json.load(f)

def _find_entry(entries, request_id: int):
    for item in entries:
        if item.get("id") == request_id:
            return item
    return None

def _merge_vulns(entry, new_vulns):
    if not new_vulns:
        return 0
    existing = entry.get("vulnerabilities") or []
    existing_set = {str(v) for v in existing}
    added = 0
    for v in new_vulns:
        if str(v) not in existing_set:
            existing.append(v)
            existing_set.add(str(v))
            added += 1
    entry["vulnerabilities"] = existing
    return added

def _extract_vulns(entries, domain: str | None = None):
    items = []
    for entry in entries:
        url = str(entry.get("url", ""))
        if domain and domain.lower() not in url.lower():
            continue
        for vuln in entry.get("vulnerabilities") or []:
            items.append(vuln)
    return items

def _group_vulns(vulns):
    severity_order = ["Critical", "High", "Medium", "Low", "Info"]
    groups = {k: [] for k in severity_order}
    for v in vulns:
        sev = v.get("severity") or "Info"
        if sev not in groups:
            groups[sev] = []
        groups[sev].append(v)
    return groups, severity_order

def _write_text(path: str, content: str):
    directory = os.path.dirname(path)
    if directory:
        os.makedirs(directory, exist_ok=True)
    with open(path, "w", encoding="utf-8") as f:
        f.write(content)


def _load_ai_config() -> dict:
    """Carrega configuração de IA do arquivo unificado config/ai_config.json"""
    config_path = os.path.join(project_root, "config", "ai_config.json")
    if os.path.exists(config_path):
        try:
            with open(config_path, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {}


def _entry_to_base_request(entry: dict) -> dict:
    return {
        'method': entry.get('method', ''),
        'url': entry.get('url', ''),
        'headers': entry.get('request_headers', {}) or entry.get('headers', {}) or {},
        'body': entry.get('request_body', '') or entry.get('body', '') or '',
    }


def _scan_label(index: int, total: int, entry: dict, prefix: str = "Scan") -> str:
    metadata = entry.get("campaign_metadata") or {}
    source_id = metadata.get("source_history_id") or entry.get("id", "")
    return f"[{prefix} {index}/{total} ID {source_id} {entry.get('method', '')} {entry.get('url', '')}]"


def _campaign_scan_controls(scan_types: str, insertion_locations: str):
    enabled_modules = []
    enabled_builtin_checks = []
    for item in [part.strip().lower() for part in (scan_types or "").split(",") if part.strip()]:
        modules, builtin = CAMPAIGN_SCAN_TYPES.get(item, ([], []))
        enabled_modules.extend(modules)
        enabled_builtin_checks.extend(builtin)
    locations = CAMPAIGN_INSERTION_LOCATIONS.get((insertion_locations or "body").lower(), ["BODY"])
    return enabled_modules, enabled_builtin_checks, locations


def _scan_campaign_entries(
    entries,
    run_passive: bool,
    run_active: bool,
    limit: int | None = None,
    enabled_modules=None,
    enabled_builtin_checks=None,
    insertion_locations=None,
):
    matches = list(entries or [])
    if limit is not None:
        matches = matches[:max(1, limit)]

    scanner = VulnerabilityScanner() if run_passive else None
    config = InterceptConfig()
    active = None
    if run_active:
        active = ActiveScanner(
            oast_client=OASTClient(config),
            enabled_modules=config.get_active_scan_modules()
        )

    total_added = 0
    for index, entry in enumerate(matches, start=1):
        label = _scan_label(index, len(matches), entry, prefix="Campanha")
        click.echo(label)
        if scanner:
            passive = scanner.scan_entry(entry)
            total_added += _merge_vulns(entry, passive)
        if active:
            base_request = _entry_to_base_request(entry)
            base_request["_scan_label"] = label
            base_request["_enabled_modules"] = enabled_modules
            base_request["_enabled_builtin_checks"] = enabled_builtin_checks
            base_request["_injection_locations"] = insertion_locations
            active_vulns = active.scan_request(base_request)
            total_added += _merge_vulns(entry, active_vulns)

    return len(matches), total_added


@cli.group('campaign')
def campaign_group():
    """Campanhas reutilizaveis de rotas capturadas para scan focado."""
    pass


@campaign_group.command('capture')
@click.argument('target_url')
@click.option('--name', default=None, help="Nome da campanha.")
@click.option('--scope', multiple=True, help="Termo de escopo. Pode ser repetido.")
@click.option('--port', default=None, type=int, help="Porta do proxy (padrao: configuracao salva).")
@click.option('--out', 'out_file', default="logs/campaign.json", show_default=True, help="Arquivo de saida da campanha.")
@click.option('--include-static', is_flag=True, default=False, help="Inclui recursos estaticos, se tambem tiverem superficie testavel.")
def campaign_capture(target_url, name, scope, port, out_file, include_static):
    """
    Captura navegacao manual pelo proxy e salva uma campanha focada.

    Use o navegador apontando para o proxy informado, navegue pelo sistema e
    pressione Ctrl+C para finalizar e exportar as rotas testaveis.
    """
    config = InterceptConfig()
    if port is not None:
        config.port = port
    actual_port = config.get_port()

    history = RequestHistory()
    spider = Spider()
    selected_scope = list(scope) or [target_url]
    spider.start(target_urls=selected_scope, max_depth=0, max_urls=100000)

    click.echo(f"Proxy de captura em http://127.0.0.1:{actual_port}")
    click.echo("Configure o navegador para usar esse proxy, navegue no sistema e pressione Ctrl+C para salvar.")

    master, thread = _start_proxy_background(config, actual_port, history=history, spider=spider)
    try:
        while True:
            time.sleep(1)
            total = len(history.get_history())
            click.echo(f"\rRequisicoes capturadas: {total}", nl=False)
    except KeyboardInterrupt:
        click.echo("\nFinalizando captura...")
    finally:
        try:
            if master is not None:
                master.shutdown()
        except Exception:
            pass
        thread.join(timeout=3)
        spider.stop()

    entries = _serialize_history(history)
    campaign = build_campaign(
        entries,
        name=name or target_url,
        scope=selected_scope,
        include_static=include_static,
    )
    _save_json(out_file, campaign)

    stats = campaign.get("stats", {})
    click.echo(click.style(f"Campanha salva em: {out_file}", fg="green"))
    click.echo(f"- Entradas capturadas: {stats.get('input', 0)}")
    click.echo(f"- Rotas testaveis: {stats.get('routes', 0)}")
    click.echo(f"- Ignoradas por estatico: {stats.get('ignored_static', 0)}")
    click.echo(f"- Ignoradas sem superficie: {stats.get('ignored_no_surface', 0)}")
    click.echo(f"- Duplicadas ignoradas: {stats.get('ignored_duplicate', 0)}")


@campaign_group.command('build')
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Historico JSON de entrada.")
@click.option('--name', default="campanha", show_default=True, help="Nome da campanha.")
@click.option('--scope', multiple=True, help="Termo de escopo. Pode ser repetido.")
@click.option('--out', 'out_file', default="logs/campaign.json", show_default=True, help="Arquivo de saida da campanha.")
@click.option('--include-static', is_flag=True, default=False, help="Inclui recursos estaticos, se tambem tiverem superficie testavel.")
def campaign_build(history_file, name, scope, out_file, include_static):
    """Cria campanha focada a partir de um historico ja salvo."""
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    campaign = build_campaign(
        entries,
        name=name,
        scope=list(scope),
        include_static=include_static,
    )
    _save_json(out_file, campaign)
    stats = campaign.get("stats", {})
    click.echo(click.style(f"Campanha salva em: {out_file}", fg="green"))
    click.echo(f"- Entrada: {stats.get('input', 0)}")
    click.echo(f"- Em escopo: {stats.get('in_scope', 0)}")
    click.echo(f"- Rotas testaveis: {stats.get('routes', 0)}")
    click.echo(f"- Ignoradas por estatico: {stats.get('ignored_static', 0)}")
    click.echo(f"- Ignoradas sem superficie: {stats.get('ignored_no_surface', 0)}")
    click.echo(f"- Duplicadas ignoradas: {stats.get('ignored_duplicate', 0)}")


@campaign_group.command('list')
@click.option('--file', 'campaign_file', default="logs/campaign.json", show_default=True, help="Arquivo da campanha.")
@click.option('--limit', default=50, show_default=True, type=int, help="Limite de rotas.")
def campaign_list(campaign_file, limit):
    """Lista as rotas testaveis de uma campanha."""
    try:
        campaign = _load_json(campaign_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {campaign_file}")
        return

    routes = campaign_routes(campaign)
    if not routes:
        click.echo("Campanha sem rotas testaveis.")
        return

    stats = campaign.get("stats", {})
    click.echo(f"Campanha: {campaign.get('name', '')}")
    click.echo(f"Rotas: {len(routes)} | Entrada original: {stats.get('input', 0)}")
    click.echo(click.style(f"{'#':<4} {'METODO':<8} {'STATUS':<6} {'URL'}", bold=True))
    for entry in routes[:max(1, limit)]:
        click.echo(
            f"{entry.get('id', ''):<4} "
            f"{entry.get('method', ''):<8} "
            f"{entry.get('status', ''):<6} "
            f"{entry.get('url', '')}"
        )


@campaign_group.command('import')
@click.argument('source_file')
@click.option('--out', 'out_file', default="logs/campaign.json", show_default=True, help="Destino local da campanha.")
def campaign_import(source_file, out_file):
    """Importa uma campanha salva para o destino padrao/local."""
    try:
        campaign = _load_json(source_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {source_file}")
        return

    if not isinstance(campaign, dict) or campaign.get("schema") != "proxyhunter.campaign":
        click.echo("Arquivo informado nao parece ser uma campanha do ProxyHunter.")
        return

    _save_json(out_file, campaign)
    routes = campaign_routes(campaign)
    click.echo(click.style(f"Campanha importada para: {out_file}", fg="green"))
    click.echo(f"- Nome: {campaign.get('name', '')}")
    click.echo(f"- Rotas testaveis: {len(routes)}")


@campaign_group.command('update-auth')
@click.option('--file', 'campaign_file', default="logs/campaign.json", show_default=True, help="Arquivo da campanha.")
@click.option('--cookie', 'cookies', multiple=True, help="Cookie para injetar/atualizar. Ex: --cookie 'PHPSESSID=novo123'")
@click.option('--cookie-header', default=None, help="Header Cookie completo para substituir. Ex: 'PHPSESSID=novo; ECIDADEWINDOWMAIN=abc'")
@click.option('--raw-request-file', default=None, help="Arquivo com request HTTP bruto; extrai Cookie/Authorization.")
@click.option('--header', 'headers', multiple=True, help="Header para injetar/atualizar. Ex: --header 'Authorization: Bearer novo123'")
@click.option('--replace-cookie-header/--merge-cookies', default=False, show_default=True, help="Substitui o header Cookie inteiro quando usado com --cookie.")
@click.option('--adapt-ecidade-window/--no-adapt-ecidade-window', default=True, show_default=True, help="Renomeia ECIDADEWINDOWN conforme a URL /e-cidade/w/N.")
def campaign_update_auth(campaign_file, cookies, cookie_header, raw_request_file, headers, replace_cookie_header, adapt_ecidade_window):
    """Atualiza/injeta cookies e headers em todas as rotas da campanha."""
    try:
        campaign = _load_json(campaign_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {campaign_file}")
        return

    update_headers = {}
    exact_cookie_header = cookie_header.strip() if cookie_header else None

    if raw_request_file:
        try:
            with open(raw_request_file, "r", encoding="utf-8", errors="replace") as f:
                raw_headers = parse_raw_http_headers(f.read())
        except FileNotFoundError:
            click.echo(f"Arquivo nao encontrado: {raw_request_file}")
            return
        for k, v in raw_headers.items():
            if k.lower() == "cookie":
                exact_cookie_header = v
            elif k.lower() == "authorization":
                update_headers["Authorization"] = v

    for h in headers:
        if ':' in h:
            k, v = h.split(':', 1)
            update_headers[k.strip()] = v.strip()
            
    update_cookies = parse_cookie_header(exact_cookie_header or "")
    for c in cookies:
        if '=' in c:
            k, v = c.split('=', 1)
            update_cookies[k.strip()] = v.strip()

    if exact_cookie_header is not None and cookies:
        exact_cookie_header = "; ".join(f"{k}={v}" for k, v in update_cookies.items())
    elif replace_cookie_header and update_cookies and exact_cookie_header is None:
        exact_cookie_header = "; ".join(f"{k}={v}" for k, v in update_cookies.items())

    if not update_headers and not update_cookies and exact_cookie_header is None:
        click.echo("Nenhum cookie ou header fornecido para atualizacao. Use --cookie ou --header.")
        return

    updated = update_campaign_auth(
        campaign,
        update_headers,
        update_cookies,
        cookie_header=exact_cookie_header,
        adapt_ecidade_window=adapt_ecidade_window,
    )
    if updated > 0:
        _save_json(campaign_file, campaign)
        click.echo(click.style(f"Campanha atualizada! Sessoes/Tokens injetados em {updated} rotas.", fg="green"))
    else:
        click.echo("Nenhuma rota foi atualizada (verifique se a campanha esta vazia).")



@campaign_group.command('scan')
@click.option('--file', 'campaign_file', default="logs/campaign.json", show_default=True, help="Arquivo da campanha.")
@click.option('--active/--no-active', default=True, show_default=True, help="Executa scanner ativo.")
@click.option('--passive/--no-passive', default=True, show_default=True, help="Executa scanner passivo.")
@click.option('--types', 'scan_types', default="sqli,xss", show_default=True, help="Tipos ativos: sqli,xss,command,ssti,lfi,open-redirect,header-injection,idor.")
@click.option('--params', 'insertion_locations', default="body", show_default=True, type=click.Choice(["body", "body-query", "all"]), help="Pontos de teste do scan ativo.")
@click.option('--limit', default=None, type=int, help="Limite de rotas a escanear.")
@click.option('--history-out', default="logs/campaign_history.json", show_default=True, help="Historico de saida com achados.")
@click.option('--report', 'report_file', default=None, help="Relatorio Markdown opcional.")
def campaign_scan(campaign_file, active, passive, scan_types, insertion_locations, limit, history_out, report_file):
    """Executa scan em lote nas rotas testaveis salvas na campanha."""
    if not active and not passive:
        click.echo("Nada para executar: habilite --active ou --passive.")
        return

    try:
        campaign = _load_json(campaign_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {campaign_file}")
        return

    routes = campaign_routes(campaign)
    if not routes:
        click.echo("Campanha sem rotas testaveis.")
        return

    enabled_modules, enabled_builtin_checks, locations = _campaign_scan_controls(scan_types, insertion_locations)
    if active and not enabled_modules and not enabled_builtin_checks:
        click.echo("Nenhum tipo ativo selecionado. Use --types sqli,xss ou desabilite --active.")
        return

    tested, total_added = _scan_campaign_entries(
        routes,
        run_passive=passive,
        run_active=active,
        limit=limit,
        enabled_modules=enabled_modules,
        enabled_builtin_checks=enabled_builtin_checks,
        insertion_locations=locations,
    )
    _save_json(history_out, routes)
    _save_json(campaign_file, campaign)

    click.echo(click.style(f"Scan concluido. Rotas testadas: {tested}. Novas vulnerabilidades: {total_added}.", fg="green"))
    click.echo(f"Historico salvo em: {history_out}")

    if report_file:
        vulns = _extract_vulns(routes)
        if vulns:
            groups, order = _group_vulns(vulns)
            total = sum(len(v) for v in groups.values())
            lines = ["# Relatorio de Campanha", f"- Campanha: {campaign.get('name', '')}", f"- Total: {total}", ""]
            for sev in order:
                items = groups.get(sev, [])
                if not items:
                    continue
                lines.append(f"## {sev}")
                for v in items:
                    lines.append(f"- **{v.get('type', 'N/A')}**")
                    lines.append(f"  - URL: {v.get('url', 'N/A')}")
                    lines.append(f"  - Metodo: {v.get('method', 'N/A')}")
                    if v.get("evidence"):
                        lines.append(f"  - Evidencia: `{str(v.get('evidence'))[:200]}`")
                lines.append("")
            _write_text(report_file, "\n".join(lines).strip() + "\n")
            click.echo(f"Relatorio salvo em: {report_file}")
        else:
            click.echo("Nenhuma vulnerabilidade encontrada para relatorio.")


@cli.command('crawl', hidden=True)
@click.option('--url', 'start_urls', multiple=True, required=True, help="URL(s) iniciais para navegacao.")
@click.option('--depth', default=2, show_default=True, type=int, help="Profundidade maxima do crawl.")
@click.option('--max-pages', default=200, show_default=True, type=int, help="Maximo de paginas GET a visitar.")
@click.option('--max-forms', default=200, show_default=True, type=int, help="Maximo de formularios a submeter.")
@click.option('--delay', default=0.2, show_default=True, type=float, help="Delay entre requisicoes.")
@click.option('--timeout', default=10, show_default=True, type=int, help="Timeout por requisicao (s).")
@click.option('--port', default=None, type=int, help="Porta do proxy (padrao: configuracao salva).")
@click.option('--no-submit-forms', is_flag=True, default=False, help="Nao submeter formularios.")
@click.option('--browser', is_flag=True, default=False, help="Usar Playwright (renderiza JS).")
@click.option('--headful', is_flag=True, default=False, help="Abrir navegador visivel (Playwright).")
@click.option('--probe-common-paths', is_flag=True, default=False, help="Tentar caminhos comuns (ex: /login, /register).")
@click.option('--common-paths', default="login,register,signup,signin,admin,dashboard,auth,users,user,api,health,status", show_default=True, help="Lista separada por virgula de caminhos para testar.")
@click.option('--history-out', default="logs/cli_history.json", show_default=True, help="Arquivo de saida do historico.")
@click.option('--spider-out', default="logs/cli_spider.json", show_default=True, help="Arquivo de saida do spider.")
def crawl(start_urls, depth, max_pages, max_forms, delay, timeout, port, no_submit_forms, browser, headful, probe_common_paths, common_paths, history_out, spider_out):
    """Navega automaticamente e registra historico/spider para consulta."""
    config = InterceptConfig()
    if port is not None:
        config.port = port
    actual_port = config.get_port()

    history = RequestHistory()
    spider = Spider()
    spider.start(target_urls=list(start_urls), max_depth=depth, max_urls=max_pages)

    seed_paths = []
    if probe_common_paths:
        seed_paths = [p.strip() for p in (common_paths or "").split(",") if p.strip()]

    click.echo(f"Iniciando proxy em 127.0.0.1:{actual_port}...")
    master, thread = _start_proxy_background(config, actual_port, history=history, spider=spider)
    time.sleep(0.8)

    if browser:
        navigator = PlaywrightAutoNavigator(
            start_urls=list(start_urls),
            spider=spider,
            proxy_port=actual_port,
            max_depth=depth,
            max_pages=max_pages,
            max_forms=max_forms,
            delay=delay,
            timeout=timeout,
            submit_forms=not no_submit_forms,
            headless=not headful,
            seed_paths=seed_paths,
        )
    else:
        navigator = AutoNavigator(
            start_urls=list(start_urls),
            spider=spider,
            proxy_port=actual_port,
            max_depth=depth,
            max_pages=max_pages,
            max_forms=max_forms,
            delay=delay,
            timeout=timeout,
            submit_forms=not no_submit_forms,
            seed_paths=seed_paths,
        )

    try:
        if browser:
            stats = asyncio.run(navigator.crawl())
        else:
            stats = navigator.crawl()
    except KeyboardInterrupt:
        click.echo("\nCrawl interrompido pelo usuário.")
        stats = {
            "pages_fetched": 0,
            "total_requests": 0,
            "forms_submitted": 0,
            "visited": 0,
            "elapsed_sec": 0,
        }
    finally:
        try:
            if master is not None:
                master.shutdown()
        except Exception:
            pass
        thread.join(timeout=3)
        spider.stop()

    history_payload = _serialize_history(history)
    spider_payload = {
        "stats": spider.get_stats(),
        "urls": spider.get_discovered_urls(),
        "forms": spider.get_forms(),
    }
    _save_json(history_out, history_payload)
    _save_json(spider_out, spider_payload)

    click.echo("\nResumo do crawl:")
    click.echo(f"- Paginas visitadas: {stats.get('pages_fetched', 0)}")
    click.echo(f"- Requisicoes totais: {stats.get('total_requests', 0)}")
    click.echo(f"- Formularios submetidos: {stats.get('forms_submitted', 0)}")
    click.echo(f"- Historico salvo em: {history_out}")
    click.echo(f"- Spider salvo em: {spider_out}")


@cli.group('history', hidden=True)
def history_group():
    """Comandos de consulta ao historico salvo."""
    pass


@history_group.command('list')
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Arquivo de historico.")
@click.option('--limit', default=20, show_default=True, type=int, help="Limite de entradas.")
def history_list(history_file, limit):
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    if not entries:
        click.echo("Historico vazio.")
        return

    click.echo(click.style(f"{'#':<4} {'METODO':<8} {'STATUS':<6} {'URL'}", bold=True))
    for entry in entries[:max(1, limit)]:
        click.echo(
            f"{entry.get('id', ''):<4} "
            f"{entry.get('method', ''):<8} "
            f"{entry.get('status', ''):<6} "
            f"{entry.get('url', '')}"
        )


@cli.command('scan-passive', hidden=True)
@click.argument('request_id', type=int)
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Arquivo de historico.")
def scan_passive(request_id, history_file):
    """Executa o scanner passivo em uma entrada do historico salvo."""
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    entry = _find_entry(entries, request_id)

    if not entry:
        click.echo(f"ID {request_id} nao encontrado no historico.")
        return

    scanner = VulnerabilityScanner()
    vulns = scanner.scan_entry(entry)
    if vulns:
        _merge_vulns(entry, vulns)
        _save_json(history_file, entries)
        click.echo(click.style(f"✓ {len(vulns)} vulnerabilidades detectadas:", fg="green"))
        for v in vulns:
            click.echo(f"  - [{v.get('severity')}] {v.get('type')} em {v.get('url')}")
    else:
        click.echo(click.style("✓ Nenhuma vulnerabilidade detectada.", fg="green"))


@cli.command('scan-active', hidden=True)
@click.argument('request_id', type=int)
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Arquivo de historico.")
def scan_active(request_id, history_file):
    """Executa o scanner ativo em uma entrada do historico salvo."""
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    entry = _find_entry(entries, request_id)
    if not entry:
        click.echo(f"ID {request_id} nao encontrado no historico.")
        return

    config = InterceptConfig()
    active = ActiveScanner(
        oast_client=OASTClient(config),
        enabled_modules=config.get_active_scan_modules()
    )
    base_request = {
        'method': entry.get('method', ''),
        'url': entry.get('url', ''),
        'headers': entry.get('request_headers', {}) or {},
        'body': entry.get('request_body', '') or '',
        '_scan_label': f"[Histórico ID {entry.get('id')} {entry.get('method')} {entry.get('url')}]",
    }
    vulns = active.scan_request(base_request)
    if vulns:
        _merge_vulns(entry, vulns)
        _save_json(history_file, entries)
        click.echo(click.style(f"✓ {len(vulns)} vulnerabilidades detectadas:", fg="green"))
        for v in vulns:
            click.echo(f"  - [{v.get('severity')}] {v.get('type')} em {v.get('url')}")
    else:
        click.echo(click.style("✓ Nenhuma vulnerabilidade detectada.", fg="green"))


@cli.command('scan-both', hidden=True)
@click.argument('request_id', type=int)
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Arquivo de historico.")
def scan_both(request_id, history_file):
    """Executa scanner passivo e ativo na mesma entrada."""
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    entry = _find_entry(entries, request_id)
    if not entry:
        click.echo(f"ID {request_id} nao encontrado no historico.")
        return

    total = 0
    scanner = VulnerabilityScanner()
    passive = scanner.scan_entry(entry)
    if passive:
        total += _merge_vulns(entry, passive)

    config = InterceptConfig()
    active = ActiveScanner(
        oast_client=OASTClient(config),
        enabled_modules=config.get_active_scan_modules()
    )
    base_request = {
        'method': entry.get('method', ''),
        'url': entry.get('url', ''),
        'headers': entry.get('request_headers', {}) or {},
        'body': entry.get('request_body', '') or '',
        '_scan_label': f"[Histórico ID {entry.get('id')} {entry.get('method')} {entry.get('url')}]",
    }
    active_vulns = active.scan_request(base_request)
    if active_vulns:
        total += _merge_vulns(entry, active_vulns)

    if total:
        _save_json(history_file, entries)
        click.echo(click.style(f"✓ {total} vulnerabilidades detectadas:", fg="green"))
        for v in (passive or []) + (active_vulns or []):
            click.echo(f"  - [{v.get('severity')}] {v.get('type')} em {v.get('url')}")
    else:
        click.echo(click.style("✓ Nenhuma vulnerabilidade detectada.", fg="green"))


@cli.command('scan-both-domain', hidden=True)
@click.argument('domain', type=str)
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Arquivo de historico.")
@click.option('--limit', default=None, type=int, help="Limite de entradas a escanear.")
def scan_both_domain(domain, history_file, limit):
    """Executa scanner passivo e ativo em todas as entradas de um dominio."""
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    domain = domain.strip().lower()
    if not domain:
        click.echo("Dominio invalido.")
        return

    matches = []
    for item in entries:
        url = str(item.get("url", ""))
        if domain in url.lower():
            matches.append(item)

    if not matches:
        click.echo(f"Nenhuma entrada encontrada para o dominio: {domain}")
        return

    if limit is not None:
        matches = matches[:max(1, limit)]

    scanner = VulnerabilityScanner()
    config = InterceptConfig()
    active = ActiveScanner(
        oast_client=OASTClient(config),
        enabled_modules=config.get_active_scan_modules()
    )

    total_added = 0
    for index, entry in enumerate(matches, start=1):
        passive = scanner.scan_entry(entry)
        total_added += _merge_vulns(entry, passive)

        base_request = {
            'method': entry.get('method', ''),
            'url': entry.get('url', ''),
            'headers': entry.get('request_headers', {}) or {},
            'body': entry.get('request_body', '') or '',
            '_scan_label': _scan_label(index, len(matches), entry, prefix="Domínio"),
        }
        active_vulns = active.scan_request(base_request)
        total_added += _merge_vulns(entry, active_vulns)

    _save_json(history_file, entries)
    click.echo(click.style(f"✓ Scan concluido para {len(matches)} entradas. Novas vulnerabilidades: {total_added}.", fg="green"))


@cli.command('report-md', hidden=True)
@click.option('--domain', default=None, help="Filtra vulnerabilidades por dominio/host.")
@click.option('--file', 'history_file', default="logs/cli_history.json", show_default=True, help="Arquivo de historico.")
@click.option('--out', 'out_file', default="logs/report.md", show_default=True, help="Arquivo de saida do relatorio.")
def report_md(domain, history_file, out_file):
    """Gera relatorio em Markdown a partir do historico."""
    try:
        entries = _load_json(history_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {history_file}")
        return

    vulns = _extract_vulns(entries, domain=domain)
    if not vulns:
        click.echo("Nenhuma vulnerabilidade encontrada para relatorio.")
        return

    groups, order = _group_vulns(vulns)
    total = sum(len(v) for v in groups.values())

    lines = []
    lines.append("# Relatorio de Vulnerabilidades (CLI)")
    if domain:
        lines.append(f"- Dominio: {domain}")
    lines.append(f"- Total: {total}")
    lines.append("")
    lines.append("## Resumo por Severidade")
    for sev in order:
        lines.append(f"- {sev}: {len(groups.get(sev, []))}")
    lines.append("")

    lines.append("## Detalhes")
    for sev in order:
        items = groups.get(sev, [])
        if not items:
            continue
        lines.append(f"### {sev}")
        for v in items:
            vtype = v.get("type", "N/A")
            url = v.get("url", "N/A")
            method = v.get("method", "")
            desc = v.get("description", "")
            evidence = v.get("evidence", "")
            lines.append(f"- **{vtype}**")
            lines.append(f"  - URL: {url}")
            if method:
                lines.append(f"  - Metodo: {method}")
            if desc:
                lines.append(f"  - Descricao: {desc}")
            if evidence:
                lines.append(f"  - Evidencia: `{str(evidence)[:200]}`")
        lines.append("")

    _write_text(out_file, "\n".join(lines).strip() + "\n")
    click.echo(click.style(f"✓ Relatorio gerado em: {out_file}", fg="green"))


@cli.group('spider', hidden=True)
def spider_group():
    """Comandos de consulta ao spider salvo."""
    pass


@spider_group.command('list')
@click.option('--file', 'spider_file', default="logs/cli_spider.json", show_default=True, help="Arquivo do spider.")
@click.option('--limit', default=50, show_default=True, type=int, help="Limite de URLs.")
def spider_list(spider_file, limit):
    try:
        payload = _load_json(spider_file)
    except FileNotFoundError:
        click.echo(f"Arquivo nao encontrado: {spider_file}")
        return

    urls = payload.get("urls", []) if isinstance(payload, dict) else []
    if not urls:
        click.echo("Spider sem URLs.")
        return

    for url in urls[:max(1, limit)]:
        click.echo(url)


@cli.command('info', hidden=True)
def system_info():
    """Exibe informações do sistema, como o número de núcleos de CPU."""
    cpu_cores = os.cpu_count() or 1
    max_recommended_threads = cpu_cores * 5
    click.echo(click.style("======= Informações do Sistema =======", bold=True))
    click.echo(f"- Número de núcleos de CPU lógicos: {cpu_cores}")
    click.echo(f"- Máximo de threads recomendadas: ~{max_recommended_threads}")
    click.echo("\nUse o número de núcleos como uma base para definir a quantidade de threads.")
    click.echo("Um valor comum e seguro é (núcleo * 5).")


@cli.command('agent')
@click.argument('url')
@click.option('--objective', '-o', default="explorar site e mapear rotas", help="Objetivo da navegação.")
@click.option('--username', '-u', default=None, help="Usuário para login (opcional).")
@click.option('--password', '-p', default=None, help="Senha para login (opcional).")
@click.option('--headful', is_flag=True, default=False, help="Abrir navegador visível.")
def agent_navigate(url, objective, username, password, headful):
    """
    Navegação autônoma inteligente com LLM.
    
    O agente explora o site automaticamente, preenche formulários,
    e registra TODAS as requisições e rotas descobertas.
    
    Configuração do LLM: config/ai_config.json
    
    Exemplos:
    
        proxyhunter agent https://example.com
        
        proxyhunter agent https://app.com -o "fazer login" -u admin -p secret
        
        proxyhunter agent https://site.com --headful
    """
    # Carrega configuração do arquivo unificado
    ai_config = _load_ai_config()
    
    # Resolve provider do config
    provider = ai_config.get("provider", "gemini")
    
    # Resolve API key (env > config)
    if provider == "gemini":
        api_key = os.environ.get("GEMINI_API_KEY") or ai_config.get("api_key")
    elif provider == "openai":
        api_key = os.environ.get("OPENAI_API_KEY") or ai_config.get("api_key")
    else:
        api_key = ai_config.get("api_key", "")
    
    # Valida API key para providers que precisam
    if provider in ("gemini", "openai") and not api_key:
        click.echo(click.style("❌ API key não encontrada!", fg="red"))
        click.echo("Configure em config/ai_config.json")
        return
    
    # Resolve modelo do config
    model = ai_config.get("model")
    if not model:
        defaults = {"gemini": "gemini-2.5-flash-lite", "openai": "gpt-4", "ollama": "llama3"}
        model = defaults.get(provider, "gemini-2.5-flash-lite")
    
    # Resolve configurações do agente
    max_steps = ai_config.get("max_steps", 50)
    
    # Configura LLM
    llm_config = LLMConfig(
        provider=provider,
        api_key=api_key or "",
        model=model,
        temperature=ai_config.get("temperature", 0.3),
    )
    
    # Credenciais
    credentials = None
    if username and password:
        credentials = (username, password)
    
    # Caminhos de saída
    history_out = "logs/cli_history.json"
    spider_out = "logs/cli_spider.json"
    
    click.echo(click.style("=" * 60, fg="cyan"))
    click.echo(click.style("🤖 Iniciando Agente Autônomo Inteligente", bold=True, fg="cyan"))
    click.echo(click.style("=" * 60, fg="cyan"))
    click.echo(f"  Alvo: {url}")
    click.echo(f"  Objetivo: {objective}")
    click.echo(f"  LLM: {provider}/{model}")
    if credentials:
        click.echo(f"  Credenciais: {username}/****")
    click.echo()
    
    # Cria agente (captura requisições via Playwright hooks)
    agent = AutonomousAgent(
        target_url=url,
        objective=objective,
        llm_config=llm_config,
        credentials=credentials,
        proxy_port=None,
        max_steps=max_steps,
        max_depth=3,
        headless=not headful,
    )
    
    # Executa
    result = {}
    try:
        result = asyncio.run(agent.run())
    except KeyboardInterrupt:
        click.echo("\n⚠️ Agente interrompido pelo usuário.")
        result = {"status": "interrupted", "actions_count": 0, "captured_requests": [], "routes": []}
    except Exception as e:
        click.echo(click.style(f"\n❌ Erro: {e}", fg="red"))
        result = {"status": "error", "error": str(e), "captured_requests": [], "routes": []}
    
    # Extrai dados capturados
    captured_requests = result.get("captured_requests", [])
    routes = result.get("routes", [])
    
    # Salva histórico (formato compatível com scan-passive/active)
    _save_json(history_out, captured_requests)
    
    # Salva spider com rotas descobertas
    spider_data = {
        "target_url": url,
        "urls": [r.get("url") for r in routes if r.get("url")],
        "routes_count": len(routes),
        "requests_count": len(captured_requests),
    }
    _save_json(spider_out, spider_data)
    
    # Exibe resultado
    click.echo()
    click.echo(click.style("=" * 60, fg="cyan"))
    click.echo(click.style("📊 Resultado da Navegação", bold=True, fg="cyan"))
    click.echo(click.style("=" * 60, fg="cyan"))
    click.echo(f"  Status: {result.get('status', 'N/A')}")
    click.echo(f"  Ações executadas: {result.get('actions_count', 0)}")
    click.echo(f"  Páginas visitadas: {result.get('pages_visited', 0)}")
    click.echo(f"  Rotas descobertas: {len(routes)}")
    click.echo(f"  Requisições capturadas: {len(captured_requests)}")
    click.echo(f"  Duração: {result.get('duration_seconds', 0)}s")
    click.echo()
    click.echo(f"  Histórico: {history_out}")
    click.echo(f"  Spider: {spider_out}")
    
    # Lista rotas
    if routes:
        click.echo()
        click.echo(click.style("Rotas descobertas:", bold=True))
        for route in routes[:10]:
            click.echo(f"  - {route.get('url', 'N/A')}")
        if len(routes) > 10:
            click.echo(f"  ... e mais {len(routes) - 10} rotas")
    
    click.echo()
    click.echo("Para scans use:")
    click.echo(f"  proxyhunter scan-passive <ID> --file {history_out}")
    click.echo(f"  proxyhunter scan-active <ID> --file {history_out}")


@cli.command('healthcheck', hidden=True)
@click.option('--json', 'as_json', is_flag=True, help="Exibe o diagnóstico em formato JSON.")
def healthcheck(as_json):
    """Verifica a saúde do ambiente, dependências, configurações e logs."""
    from src.core.runtime_health import collect_runtime_health, format_runtime_health_text

    health = collect_runtime_health()
    if as_json:
        click.echo(json.dumps(health, indent=2, ensure_ascii=False))
    else:
        click.echo(format_runtime_health_text(health))

    if health.get("status") != "ok":
        sys.exit(1)


@cli.group('project')
def project_group():
    """Gerencia workspaces persistentes (.pxh) e Site Map."""
    pass


@project_group.command('init')
@click.argument('project_path')
@click.option('--name', required=True, help="Nome do projeto.")
@click.option('--scope', multiple=True, help="Domínio/padrão de escopo (pode repetir).")
def project_init(project_path, name, scope):
    """Cria e inicializa um arquivo de projeto SQLite (.pxh)."""
    from src.core.project_store import ProjectStore

    with ProjectStore(project_path, name=name) as store:
        if scope:
            store.save_scope(scope)
        summary = store.get_summary()
    click.echo(click.style(f"✓ Projeto '{summary['name']}' criado em {summary['db_path']}", fg="green"))


@project_group.command('info')
@click.argument('project_path')
@click.option('--json', 'as_json', is_flag=True, help="Exibe o resumo em JSON.")
def project_info(project_path, as_json):
    """Exibe metadados e contadores de um projeto (.pxh)."""
    from src.core.project_store import ProjectStore

    if not os.path.exists(project_path):
        click.echo(click.style(f"✗ Projeto não encontrado: {project_path}", fg="red"), err=True)
        sys.exit(1)

    with ProjectStore(project_path) as store:
        summary = store.get_summary()

    if as_json:
        click.echo(json.dumps(summary, indent=2, ensure_ascii=False))
        return

    click.echo(f"Projeto: {summary['name']}")
    click.echo(f"Arquivo: {summary['db_path']}")
    click.echo(f"Schema: v{summary['schema_version']}")
    click.echo(f"Criado em: {summary['created_at']}")
    click.echo(f"Atualizado em: {summary['updated_at']}")
    click.echo(f"Requisições: {summary['history_count']}")
    click.echo(f"Hosts únicos: {summary['hosts_count']}")
    click.echo(f"Vulnerabilidades: {summary['vulnerabilities_count']}")
    click.echo(f"Tecnologias: {summary['technologies_count']}")
    click.echo(f"Anotações: {summary['notes_count']}")
    click.echo(f"Escopo: {', '.join(summary['scope']) if summary['scope'] else '(vazio)'}")


@project_group.command('import-history')
@click.argument('project_path')
@click.option('--file', 'input_file', required=True, type=click.Path(exists=True), help="Arquivo JSON de histórico ou campanha.")
def project_import_history(project_path, input_file):
    """Importa requisições de um JSON (histórico ou campanha) para o projeto."""
    from src.core.project_store import ProjectStore

    with open(input_file, 'r', encoding='utf-8') as f:
        payload = json.load(f)

    if isinstance(payload, list):
        entries = payload
    elif isinstance(payload, dict) and isinstance(payload.get("routes"), list):
        entries = payload["routes"]
    elif isinstance(payload, dict) and isinstance(payload.get("history"), list):
        entries = payload["history"]
    else:
        click.echo(click.style("✗ Formato JSON inválido (esperada lista, 'routes' ou 'history').", fg="red"), err=True)
        sys.exit(1)

    with ProjectStore(project_path) as store:
        imported = store.save_history_bulk(entries)
    click.echo(click.style(f"✓ {imported} requisição(ões) importada(s) em {project_path}.", fg="green"))


@project_group.command('sitemap')
@click.argument('project_path')
@click.option('--json', 'as_json', is_flag=True, help="Exibe o Site Map em JSON.")
def project_sitemap(project_path, as_json):
    """Exibe a árvore hierárquica de Site Map de um projeto (.pxh)."""
    from src.core.project_store import ProjectStore
    from src.core.sitemap import build_sitemap, format_sitemap_tree, sitemap_to_dict

    if not os.path.exists(project_path):
        click.echo(click.style(f"✗ Projeto não encontrado: {project_path}", fg="red"), err=True)
        sys.exit(1)

    with ProjectStore(project_path) as store:
        entries = store.list_history()
        technologies = store.load_technologies()

    sitemap = build_sitemap(entries, technologies=technologies)
    if as_json:
        click.echo(json.dumps(sitemap_to_dict(sitemap), indent=2, ensure_ascii=False))
    else:
        click.echo(format_sitemap_tree(sitemap))


@project_group.command('note')
@click.argument('project_path')
@click.option('--target-type', type=click.Choice(['project', 'host', 'endpoint', 'request']), default='project')
@click.option('--target-key', default='default', help="Chave do alvo (ex.: host ou URL/path).")
@click.option('--text', default=None, help="Texto da anotação a gravar.")
@click.option('--list', 'list_all', is_flag=True, help="Lista todas as anotações do projeto.")
def project_note(project_path, target_type, target_key, text, list_all):
    """Adiciona, atualiza ou lista anotações de um projeto (.pxh)."""
    from src.core.project_store import ProjectStore

    if not os.path.exists(project_path):
        click.echo(click.style(f"✗ Projeto não encontrado: {project_path}", fg="red"), err=True)
        sys.exit(1)

    with ProjectStore(project_path) as store:
        if list_all:
            notes = store.list_notes()
            if not notes:
                click.echo("Nenhuma anotação registrada.")
                return
            for note in notes:
                click.echo(f"[{note['target_type']}:{note['target_key']}] ({note['updated_at']}) {note['content']}")
            return

        if text is None:
            current = store.get_note(target_type, target_key)
            click.echo(current)
            return

        store.set_note(target_type, target_key, text)
        click.echo(click.style(f"✓ Anotação salva para {target_type}:{target_key}.", fg="green"))


@cli.group('session', hidden=True)
def session_group():
    """Configura e testa o Session Handler (macro de reautenticação)."""
    pass


@session_group.command('status')
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json.")
@click.option('--json', 'as_json', is_flag=True, help="Exibe a configuração em JSON.")
def session_status(config_file, as_json):
    """Exibe o status e configuração atual do Session Handler."""
    cfg = InterceptConfig(config_file)
    data = cfg.get_session_handler_config()
    if as_json:
        click.echo(json.dumps(data, indent=2, ensure_ascii=False))
        return
    click.echo(f"Session Handler: {'ativo' if data.get('enabled') else 'desativado'}")
    click.echo(f"Macro: {data.get('macro_method', 'POST')} {data.get('macro_url') or '(não configurada)'}")
    click.echo(f"Escopo: {', '.join(data.get('scope_hosts') or []) or '(todos)'}")
    click.echo(f"Status de expiração: {data.get('expire_status_codes', [401])}")
    click.echo(f"Injeção de header: {data.get('inject_header_name', 'Authorization')} (prefixo: {repr(data.get('inject_header_prefix', 'Bearer '))})")


@session_group.command('configure')
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json.")
@click.option('--enable/--disable', default=None, help="Ativa ou desativa o Session Handler.")
@click.option('--macro-url', default=None, help="URL da macro de login/renovação.")
@click.option('--macro-method', default=None, help="Método HTTP da macro (ex.: POST, GET).")
@click.option('--macro-body', default=None, help="Corpo da macro.")
@click.option('--macro-header', multiple=True, help="Cabeçalho no formato 'Chave: Valor' (pode repetir).")
@click.option('--expire-status', multiple=True, type=int, help="Status HTTP que indica sessão expirada (pode repetir).")
@click.option('--expire-redirect-regex', default=None, help="Regex no Location de redirect 3xx.")
@click.option('--expire-body-regex', default=None, help="Regex no body indicando sessão expirada.")
@click.option('--json-token-path', default=None, help="Caminho JSON do token (ex.: data.access_token).")
@click.option('--header-token-name', default=None, help="Nome do header com o token na resposta.")
@click.option('--body-token-regex', default=None, help="Regex para extrair token/CSRF do body.")
@click.option('--inject-header', default=None, help="Header de destino para o token.")
@click.option('--inject-prefix', default=None, help="Prefixo do header de destino (ex.: 'Bearer ').")
@click.option('--scope', multiple=True, help="Host/glob de escopo da sessão (pode repetir).")
def session_configure(
    config_file,
    enable,
    macro_url,
    macro_method,
    macro_body,
    macro_header,
    expire_status,
    expire_redirect_regex,
    expire_body_regex,
    json_token_path,
    header_token_name,
    body_token_regex,
    inject_header,
    inject_prefix,
    scope,
):
    """Atualiza a configuração do Session Handler."""
    cfg = InterceptConfig(config_file)
    data = cfg.get_session_handler_config()
    if enable is not None:
        data['enabled'] = enable
    if macro_url is not None:
        data['macro_url'] = macro_url
    if macro_method is not None:
        data['macro_method'] = macro_method.upper()
    if macro_body is not None:
        data['macro_body'] = macro_body
    if macro_header:
        parsed_headers = dict(data.get('macro_headers') or {})
        for raw_h in macro_header:
            if ':' in raw_h:
                hk, hv = raw_h.split(':', 1)
                parsed_headers[hk.strip()] = hv.strip()
        data['macro_headers'] = parsed_headers
    if expire_status:
        data['expire_status_codes'] = list(expire_status)
    if expire_redirect_regex is not None:
        data['expire_redirect_regex'] = expire_redirect_regex
    if expire_body_regex is not None:
        data['expire_body_regex'] = expire_body_regex
    if json_token_path is not None:
        data['json_token_path'] = json_token_path
    if header_token_name is not None:
        data['header_token_name'] = header_token_name
    if body_token_regex is not None:
        data['body_token_regex'] = body_token_regex
    if inject_header is not None:
        data['inject_header_name'] = inject_header
    if inject_prefix is not None:
        data['inject_header_prefix'] = inject_prefix
    if scope:
        data['scope_hosts'] = list(scope)

    ok, msg = cfg.set_session_handler_config(data)
    if ok:
        click.echo(click.style(f"✓ {msg}", fg="green"))
    else:
        click.echo(click.style(f"✗ {msg}", fg="red"), err=True)
        sys.exit(1)


@session_group.command('test')
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json.")
def session_test(config_file):
    """Executa a macro de sessão configurada e exibe o resultado."""
    from src.core.session_handler import SessionHandler

    cfg = InterceptConfig(config_file)
    handler = SessionHandler.from_dict(cfg.get_session_handler_config())
    result = handler.refresh_session()
    click.echo(json.dumps(result, indent=2, ensure_ascii=False))
    if not result.get('ok'):
        sys.exit(1)


@cli.group('ratelimit', hidden=True)
def ratelimit_group():
    """Configura rate-limit (RPS) e concorrência máxima por host."""
    pass


@ratelimit_group.command('show')
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json.")
@click.option('--json', 'as_json', is_flag=True, help="Exibe a configuração em JSON.")
def ratelimit_show(config_file, as_json):
    """Exibe os limites globais e overrides por host."""
    cfg = InterceptConfig(config_file)
    data = cfg.get_rate_limit_config()
    if as_json:
        click.echo(json.dumps(data, indent=2, ensure_ascii=False))
        return
    click.echo(f"RPS global: {data.get('requests_per_second', 0.0)} (0 = ilimitado)")
    click.echo(f"Concorrência máxima global: {data.get('max_concurrency', 0)} (0 = ilimitada)")
    overrides = data.get('host_overrides') or {}
    if not overrides:
        click.echo("Overrides por host: nenhum")
    else:
        click.echo("Overrides por host:")
        for host, limits in overrides.items():
            click.echo(f"  - {host}: rps={limits.get('requests_per_second', '-')}, concurrency={limits.get('max_concurrency', '-')}")


@ratelimit_group.command('set')
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json.")
@click.option('--rps', type=float, default=None, help="Requisições por segundo (0 = ilimitado).")
@click.option('--concurrency', type=int, default=None, help="Concorrência máxima (0 = ilimitada).")
@click.option('--host', default=None, help="Host/glob para override específico.")
def ratelimit_set(config_file, rps, concurrency, host):
    """Define limites globais ou override por host."""
    cfg = InterceptConfig(config_file)
    data = cfg.get_rate_limit_config()
    if host:
        overrides = dict(data.get('host_overrides') or {})
        entry = dict(overrides.get(host.lower(), {}))
        if rps is not None:
            entry['requests_per_second'] = max(0.0, rps)
        if concurrency is not None:
            entry['max_concurrency'] = max(0, concurrency)
        overrides[host.lower()] = entry
        data['host_overrides'] = overrides
    else:
        if rps is not None:
            data['requests_per_second'] = max(0.0, rps)
        if concurrency is not None:
            data['max_concurrency'] = max(0, concurrency)

    ok, msg = cfg.set_rate_limit_config(data)
    if ok:
        click.echo(click.style(f"✓ {msg}", fg="green"))
    else:
        click.echo(click.style(f"✗ {msg}", fg="red"), err=True)
        sys.exit(1)


@cli.group('policy', hidden=True)
def policy_group():
    """Verificação declarativa de políticas de controle de acesso (RBAC Compliance)."""
    pass


@policy_group.command('check')
@click.option('--policy-file', required=True, type=click.Path(exists=True), help="JSON com perfis (baseline_profile, restricted_profiles) e rotas opcionais.")
@click.option('--project', 'project_path', default=None, type=click.Path(exists=True), help="Carrega rotas de um projeto SQLite (.pxh).")
@click.option('--routes-file', default=None, type=click.Path(exists=True), help="Carrega rotas de um JSON de histórico ou campanha.")
@click.option('--report-md', default=None, help="Salva o relatório Markdown no caminho informado.")
@click.option('--json', 'as_json', is_flag=True, help="Exibe o resultado em JSON.")
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json para carregar rate-limit.")
def policy_check(policy_file, project_path, routes_file, report_md, as_json, config_file):
    """Valida restrições RBAC entre perfil autorizado e perfis restritos (exit 1 se houver FAIL)."""
    from src.core.project_store import ProjectStore
    from src.core.rate_limiter import HostRateLimiter
    from src.core.rbac_policy import (
        AccessProfile,
        RbacPolicyVerifier,
        format_rbac_report_markdown,
        load_policy_file,
    )

    policy = load_policy_file(policy_file)
    baseline_raw = policy.get("baseline_profile")
    restricted_raw = policy.get("restricted_profiles") or []
    if not isinstance(baseline_raw, dict) or not restricted_raw:
        click.echo(click.style("✗ Política deve definir 'baseline_profile' e 'restricted_profiles'.", fg="red"), err=True)
        sys.exit(1)

    baseline = AccessProfile.from_dict(baseline_raw)
    restricted = [AccessProfile.from_dict(p) for p in restricted_raw]

    routes = list(policy.get("routes") or [])
    if project_path:
        with ProjectStore(project_path) as store:
            routes.extend(store.list_history())
    if routes_file:
        with open(routes_file, "r", encoding="utf-8") as f:
            payload = json.load(f)
        if isinstance(payload, list):
            routes.extend(payload)
        elif isinstance(payload, dict) and isinstance(payload.get("routes"), list):
            routes.extend(payload["routes"])
        elif isinstance(payload, dict) and isinstance(payload.get("history"), list):
            routes.extend(payload["history"])

    if not routes:
        click.echo(click.style("✗ Nenhuma rota informada para verificação.", fg="red"), err=True)
        sys.exit(1)

    rate_limiter = None
    if config_file:
        cfg = InterceptConfig(config_file)
        rate_limiter = HostRateLimiter.from_dict(cfg.get_rate_limit_config())

    threshold = float(policy.get("similarity_threshold", 0.85))
    verifier = RbacPolicyVerifier(similarity_threshold=threshold, rate_limiter=rate_limiter)
    report = verifier.verify_routes(routes, baseline, restricted)

    if report_md:
        parent = os.path.dirname(report_md)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(report_md, "w", encoding="utf-8") as f:
            f.write(format_rbac_report_markdown(report))

    if as_json:
        lightweight = {
            "summary": report["summary"],
            "results": [
                {k: v for k, v in item.items() if k not in ("baseline_entry", "tested_entry")}
                for item in report["results"]
            ],
        }
        click.echo(json.dumps(lightweight, indent=2, ensure_ascii=False))
    else:
        click.echo(format_rbac_report_markdown(report))

    if report["summary"].get("fail", 0) > 0:
        sys.exit(1)


@cli.group('api', hidden=True)
def api_group():
    """Importa especificações OpenAPI/Swagger/Postman e inspeciona endpoints GraphQL."""
    pass


@api_group.command('import')
@click.argument('spec_file', type=click.Path(exists=True))
@click.option('--base-url', default=None, help="Sobrescreve a URL base dos endpoints importados.")
@click.option('--project', 'project_path', default=None, help="Salva os endpoints diretamente em um projeto SQLite (.pxh).")
@click.option('--out', 'out_file', default=None, help="Salva as entradas importadas em um arquivo JSON.")
@click.option('--json', 'as_json', is_flag=True, help="Exibe o resultado em JSON.")
def api_import(spec_file, base_url, project_path, out_file, as_json):
    """Importa OpenAPI 3, Swagger 2 ou Postman v2.1 para projeto .pxh ou JSON."""
    from src.core.api_importer import load_api_spec_file
    from src.core.project_store import ProjectStore

    start_id = 1
    if project_path and os.path.exists(project_path):
        with ProjectStore(project_path) as store:
            start_id = store.get_max_history_id() + 1

    result = load_api_spec_file(spec_file, base_url=base_url, start_id=start_id)
    entries = result["entries"]

    if project_path:
        with ProjectStore(project_path) as store:
            store.save_history_bulk(entries)

    if out_file:
        parent = os.path.dirname(out_file)
        if parent:
            os.makedirs(parent, exist_ok=True)
        serializable = [
            {**e, "timestamp": e["timestamp"].isoformat(timespec="seconds") if hasattr(e.get("timestamp"), "isoformat") else e.get("timestamp")}
            for e in entries
        ]
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump(serializable, f, indent=2, ensure_ascii=False)

    if as_json:
        click.echo(
            json.dumps(
                {
                    "format": result["format"],
                    "count": result["count"],
                    "project": project_path,
                    "out": out_file,
                    "endpoints": [f"{e['method']} {e['url']}" for e in entries],
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        click.echo(click.style(f"✓ {result['count']} endpoint(s) importado(s) ({result['format']}).", fg="green"))
        if project_path:
            click.echo(f"  Projeto: {project_path}")
        if out_file:
            click.echo(f"  JSON: {out_file}")


@api_group.command('graphql-introspect')
@click.argument('endpoint_url')
@click.option('--header', multiple=True, help="Header no formato 'Chave: Valor' (pode repetir).")
@click.option('--project', 'project_path', default=None, help="Salva as operações GraphQL em um projeto SQLite (.pxh).")
@click.option('--out', 'out_file', default=None, help="Salva o schema e operações em JSON.")
@click.option('--json', 'as_json', is_flag=True, help="Exibe o resultado em JSON.")
def api_graphql_introspect(endpoint_url, header, project_path, out_file, as_json):
    """Executa introspecção em um endpoint GraphQL e gera operações para o Site Map."""
    from src.core.graphql_helper import build_graphql_entries, introspect_endpoint
    from src.core.project_store import ProjectStore

    headers = {}
    for raw_h in header:
        if ":" in raw_h:
            hk, hv = raw_h.split(":", 1)
            headers[hk.strip()] = hv.strip()

    result = introspect_endpoint(endpoint_url, headers=headers)
    if not result.get("ok"):
        click.echo(click.style(f"✗ Falha na introspecção: {result.get('error')}", fg="red"), err=True)
        sys.exit(1)

    schema = result["schema"]
    start_id = 1
    if project_path and os.path.exists(project_path):
        with ProjectStore(project_path) as store:
            start_id = store.get_max_history_id() + 1

    entries = build_graphql_entries(endpoint_url, schema, headers=headers, start_id=start_id)

    if project_path:
        with ProjectStore(project_path) as store:
            store.save_history_bulk(entries)

    if out_file:
        parent = os.path.dirname(out_file)
        if parent:
            os.makedirs(parent, exist_ok=True)
        with open(out_file, "w", encoding="utf-8") as f:
            json.dump({"schema": schema, "operations_count": len(entries)}, f, indent=2, ensure_ascii=False)

    if as_json:
        click.echo(
            json.dumps(
                {
                    "ok": True,
                    "queries": len(schema.get("queries") or []),
                    "mutations": len(schema.get("mutations") or []),
                    "entries_generated": len(entries),
                    "schema": schema,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        click.echo(
            click.style(
                f"✓ Introspecção concluída: {len(schema.get('queries') or [])} query(ies), "
                f"{len(schema.get('mutations') or [])} mutation(s).",
                fg="green",
            )
        )


@project_group.command('export-sarif')
@click.argument('project_path', type=click.Path(exists=True))
@click.option('--out', 'out_file', required=True, help="Caminho do arquivo SARIF 2.1.0 de saída.")
def project_export_sarif(project_path, out_file):
    """Exporta os achados de um projeto (.pxh) no formato SARIF 2.1.0."""
    from src.core.project_store import ProjectStore
    from src.core.sarif_exporter import export_sarif_file

    with ProjectStore(project_path) as store:
        entries = store.list_history()
    path = export_sarif_file(entries, out_file)
    click.echo(click.style(f"✓ SARIF exportado para {path}.", fg="green"))


@cli.group('tokens', hidden=True)
def tokens_group():
    """Analisa entropia e aleatoriedade de tokens/IDs de sessão."""
    pass


@tokens_group.command('analyze')
@click.option('--file', 'input_file', default=None, type=click.Path(exists=True), help="Arquivo texto com um token por linha.")
@click.option('--token', 'inline_tokens', multiple=True, help="Token individual (pode repetir).")
@click.option('--json', 'as_json', is_flag=True, help="Exibe o relatório em JSON.")
def tokens_analyze(input_file, inline_tokens, as_json):
    """Calcula entropia de Shannon e classifica a qualidade de uma amostra de tokens."""
    from src.core.token_analyzer import analyze_tokens, format_token_analysis_text

    samples = list(inline_tokens)
    if input_file:
        with open(input_file, "r", encoding="utf-8") as f:
            samples.extend(line.strip() for line in f if line.strip())

    report = analyze_tokens(samples)
    if as_json:
        click.echo(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        click.echo(format_token_analysis_text(report))


@cli.group('plugins', hidden=True)
def plugins_group():
    """Lista e verifica plugins externos da comunidade (PassivePlugin)."""
    pass


@plugins_group.command('list')
@click.option('--dir', 'plugins_dir', default=None, help="Diretório alternativo de plugins.")
@click.option('--json', 'as_json', is_flag=True, help="Exibe o diagnóstico em JSON.")
def plugins_list(plugins_dir, as_json):
    """Lista os plugins passivos carregados e eventuais erros."""
    from src.core.plugin_loader import PluginManager

    manager = PluginManager(plugins_dir=plugins_dir)
    health = manager.load_plugins()
    if as_json:
        click.echo(json.dumps(health, indent=2, ensure_ascii=False))
        return

    click.echo(f"Diretório: {health['plugins_dir']}")
    click.echo(f"Plugins carregados: {health['loaded_count']}")
    for plugin in health["plugins"]:
        click.echo(f"  - {plugin['name']} (v{plugin['version']}): {plugin['description']}")
    if health["errors"]:
        click.echo("Erros:")
        for fname, err in health["errors"].items():
            click.echo(f"  - {fname}: {err}")


@cli.command('dast')
@click.argument('target_url')
@click.option('--depth', default=2, show_default=True, type=int, help="Profundidade máxima do crawl.")
@click.option('--max-pages', default=50, show_default=True, type=int, help="Máximo de páginas GET a visitar.")
@click.option('--max-forms', default=50, show_default=True, type=int, help="Máximo de formulários a submeter.")
@click.option('--timeout', default=10.0, show_default=True, type=float, help="Timeout por requisição (s).")
@click.option('--no-active', is_flag=True, default=False, help="Executa apenas descoberta + scan passivo (baseline).")
@click.option('--no-passive', is_flag=True, default=False, help="Pula o scan passivo.")
@click.option('--no-submit-forms', is_flag=True, default=False, help="Não submete formulários durante o crawl.")
@click.option('--browser', is_flag=True, default=False, help="Usa Playwright/Chromium para renderizar SPAs e capturar XHR/fetch.")
@click.option('--headful', is_flag=True, default=False, help="Abre navegador visível quando --browser estiver ativo.")
@click.option('--api-spec', default=None, type=click.Path(exists=True), help="Importa OpenAPI/Swagger/Postman antes de escanear.")
@click.option('--project', 'project_path', default=None, help="Salva histórico, escopo e achados em projeto SQLite (.pxh).")
@click.option('--report-md', default=None, help="Salva relatório Markdown.")
@click.option('--sarif', 'sarif_out', default=None, help="Exporta achados em SARIF 2.1.0.")
@click.option('--junit', 'junit_out', default=None, help="Exporta resultado em JUnit XML (GitLab/Jenkins/Azure DevOps).")
@click.option('--webhook-url', default=None, help="Envia resumo JSON para Slack, Discord ou webhook genérico.")
@click.option('--graphql-url', default=None, help="Endpoint GraphQL explícito para checagem de postura (introspecção/batching).")
@click.option('--csrf-url', default=None, help="URL GET para renovar token anti-CSRF antes de requisições mutantes.")
@click.option('--csrf-field', default="_csrf_token", show_default=True, help="Nome do campo anti-CSRF no form/JSON.")
@click.option('--csrf-header', default="", help="Header opcional para enviar o token anti-CSRF (ex.: X-CSRF-Token).")
@click.option('--plugins-dir', default=None, help="Pasta opcional de plugins passivos externos.")
@click.option('--header', multiple=True, help="Header extra no formato 'Chave: Valor' (pode repetir).")
@click.option('--cookie', 'cookies', multiple=True, help="Cookie extra no formato 'nome=valor' (pode repetir).")
@click.option('--workers', default=1, show_default=True, type=int, help="Número de workers paralelos no scan ativo.")
@click.option('--ignore-file', default=None, type=click.Path(exists=True), help="Arquivo JSON de supressão/baseline (.proxyhunter-ignore.json).")
@click.option('--no-posture', is_flag=True, default=False, help="Desativa verificações de postura (CORS, TRACE, GraphQL e artefatos expostos).")
@click.option('--auth-url', default=None, help="URL de login/token para autenticar antes do discovery.")
@click.option('--auth-body', default=None, help="Corpo JSON ou form enviado para --auth-url.")
@click.option('--auth-token-path', default="access_token", show_default=True, help="Caminho JSON do token retornado por --auth-url.")
@click.option(
    '--fail-on',
    type=click.Choice(["Critical", "High", "Medium", "Low", "Info", "None"], case_sensitive=False),
    default="None",
    show_default=True,
    help="Retorna exit code 1 se houver achados com severidade >= ao limite.",
)
@click.option('--config', 'config_file', default=None, help="Caminho opcional de intercept_config.json (Rate-Limit / Session Handler / OAST).")
@click.option('--json', 'as_json', is_flag=True, help="Exibe o resultado em JSON.")
def dast_command(
    target_url,
    depth,
    max_pages,
    max_forms,
    timeout,
    no_active,
    no_passive,
    no_submit_forms,
    browser,
    headful,
    api_spec,
    project_path,
    report_md,
    sarif_out,
    junit_out,
    webhook_url,
    graphql_url,
    csrf_url,
    csrf_field,
    csrf_header,
    plugins_dir,
    header,
    cookies,
    workers,
    ignore_file,
    no_posture,
    auth_url,
    auth_body,
    auth_token_path,
    fail_on,
    config_file,
    as_json,
):
    """Executa pipeline DAST completo (discovery → passivo → postura → ativo → .pxh / MD / SARIF / JUnit)."""
    from src.core.csrf_handler import CsrfTokenHandler
    from src.core.dast_runner import DastRunner, format_dast_markdown_report
    from src.core.rate_limiter import HostRateLimiter
    from src.core.session_handler import SessionHandler

    headers = {}
    for raw_h in header:
        if ":" in raw_h:
            hk, hv = raw_h.split(":", 1)
            headers[hk.strip()] = hv.strip()

    if cookies:
        cookie_pairs = [str(c).strip() for c in cookies if str(c).strip()]
        if cookie_pairs:
            existing_key = next((k for k in headers if k.lower() == "cookie"), "Cookie")
            merged = "; ".join(
                p for p in [headers.get(existing_key, "").strip(), "; ".join(cookie_pairs)] if p
            )
            headers[existing_key] = merged

    rate_limiter = None
    session_handler = None
    oast_client = None
    if config_file:
        cfg = InterceptConfig(config_file)
        rate_limiter = HostRateLimiter.from_dict(cfg.get_rate_limit_config())
        session_handler = SessionHandler.from_dict(cfg.get_session_handler_config())
        oast_client = OASTClient(cfg)

    if auth_url:
        body_str = str(auth_body or "")
        macro_headers = {}
        if body_str.lstrip().startswith("{"):
            macro_headers["Content-Type"] = "application/json"
        elif body_str:
            macro_headers["Content-Type"] = "application/x-www-form-urlencoded"
        session_handler = SessionHandler(
            enabled=True,
            macro_method="POST",
            macro_url=auth_url,
            macro_headers=macro_headers,
            macro_body=body_str,
            json_token_path=auth_token_path,
            capture_cookies=True,
            inject_header_name="Authorization",
            inject_header_prefix="Bearer ",
        )

    csrf_handler = None
    if csrf_url:
        csrf_handler = CsrfTokenHandler(
            enabled=True,
            token_url=csrf_url,
            field_name=csrf_field,
            header_name=csrf_header,
            timeout=timeout,
        )

    runner = DastRunner(
        target_url=target_url,
        max_depth=depth,
        max_pages=max_pages,
        max_forms=max_forms,
        timeout=timeout,
        run_passive=not no_passive,
        run_active=not no_active,
        submit_forms=not no_submit_forms,
        api_spec_path=api_spec,
        project_path=project_path,
        plugins_dir=plugins_dir,
        rate_limiter=rate_limiter,
        session_handler=session_handler,
        headers=headers,
        use_browser=browser,
        headless=not headful,
        workers=workers,
        oast_client=oast_client,
        ignore_file=ignore_file,
        run_posture_checks=not no_posture,
        graphql_url=graphql_url,
        csrf_handler=csrf_handler,
    )
    try:
        result = runner.run(
            fail_on=fail_on,
            report_md=report_md,
            sarif_out=sarif_out,
            junit_out=junit_out,
            webhook_url=webhook_url,
        )
    except RuntimeError as exc:
        click.echo(click.style(f"✗ {exc}", fg="red"), err=True)
        sys.exit(1)

    if as_json:
        output = {k: v for k, v in result.items() if k != "sitemap_tree"}
        click.echo(json.dumps(output, indent=2, ensure_ascii=False))
    else:
        click.echo(format_dast_markdown_report(result))

    if result.get("failed_gate"):
        sys.exit(1)


def _clone_command(cmd, name=None, hidden=False):
    cloned = copy.copy(cmd)
    cloned.name = name or cmd.name
    cloned.hidden = hidden
    return cloned


@cli.command('scan')
@click.option('--id', 'request_id', default=None, type=int, help="ID de uma entrada específica no histórico JSON.")
@click.option('--domain', default=None, type=str, help="Executa o scan em todas as entradas de um domínio.")
@click.option(
    '--mode',
    type=click.Choice(['passive', 'active', 'both'], case_sensitive=False),
    default='both',
    show_default=True,
    help="Modo do scanner.",
)
@click.option('--file', 'history_file', default='logs/cli_history.json', show_default=True, help="Arquivo de histórico JSON.")
@click.option('--limit', default=None, type=int, help="Limite de entradas quando usar --domain.")
@click.option('--report-md', 'report_md_path', default=None, help="Gera relatório Markdown após concluir.")
@click.pass_context
def scan_unified(ctx, request_id, domain, mode, history_file, limit, report_md_path):
    """Executa scan passivo/ativo em entradas do histórico JSON."""
    if request_id is None and not domain:
        click.echo(click.style("✗ Informe --id <ID> ou --domain <DOMÍNIO>.", fg="red"), err=True)
        sys.exit(1)
    if request_id is not None and domain:
        click.echo(click.style("✗ Use apenas --id OU --domain por execução.", fg="red"), err=True)
        sys.exit(1)

    normalized_mode = mode.lower()
    if request_id is not None:
        if normalized_mode == 'passive':
            ctx.invoke(scan_passive, request_id=request_id, history_file=history_file)
        elif normalized_mode == 'active':
            ctx.invoke(scan_active, request_id=request_id, history_file=history_file)
        else:
            ctx.invoke(scan_both, request_id=request_id, history_file=history_file)
    else:
        if normalized_mode == 'both':
            ctx.invoke(scan_both_domain, domain=domain, history_file=history_file, limit=limit)
        else:
            try:
                entries = _load_json(history_file)
            except FileNotFoundError:
                click.echo(f"Arquivo nao encontrado: {history_file}")
                return
            target_domain = domain.strip().lower()
            matches = [item for item in entries if target_domain in str(item.get("url", "")).lower()]
            if not matches:
                click.echo(f"Nenhuma entrada encontrada para o dominio: {target_domain}")
                return
            if limit is not None:
                matches = matches[:max(1, limit)]

            total_added = 0
            if normalized_mode == 'passive':
                scanner = VulnerabilityScanner()
                for entry in matches:
                    total_added += _merge_vulns(entry, scanner.scan_entry(entry))
            else:
                config = InterceptConfig()
                active = ActiveScanner(
                    oast_client=OASTClient(config),
                    enabled_modules=config.get_active_scan_modules(),
                )
                for index, entry in enumerate(matches, start=1):
                    base_request = {
                        'method': entry.get('method', ''),
                        'url': entry.get('url', ''),
                        'headers': entry.get('request_headers', {}) or {},
                        'body': entry.get('request_body', '') or '',
                        '_scan_label': _scan_label(index, len(matches), entry, prefix="Domínio"),
                    }
                    total_added += _merge_vulns(entry, active.scan_request(base_request))
            _save_json(history_file, entries)
            click.echo(click.style(f"✓ Scan ({normalized_mode}) concluído para {len(matches)} entrada(s). Novas vulnerabilidades: {total_added}.", fg="green"))

    if report_md_path:
        ctx.invoke(report_md, domain=domain, history_file=history_file, out_file=report_md_path)


@cli.group('proxy')
def proxy_group():
    """Proxy headless, porta e regras de interceptação."""
    pass


proxy_group.add_command(_clone_command(run_proxy, name='run', hidden=False))


@proxy_group.command('port')
@click.argument('new_port', required=False, type=int)
def proxy_port(new_port):
    """Exibe ou define a porta do proxy."""
    config = InterceptConfig()
    if new_port is None:
        click.echo(click.style(f"Porta configurada: {config.get_port()}", fg="cyan"))
        return
    success, message = config.set_port(new_port)
    if success:
        click.echo(click.style(f"✓ {message}", fg="green"))
    else:
        click.echo(click.style(f"✗ {message}", fg="red"), err=True)
        sys.exit(1)


@proxy_group.group('rules')
def proxy_rules_group():
    """Gerencia regras de interceptação do proxy."""
    pass


proxy_rules_group.add_command(_clone_command(list_rules, name='list', hidden=False))
proxy_rules_group.add_command(_clone_command(add_rule, name='add', hidden=False))
proxy_rules_group.add_command(_clone_command(remove_rule, name='remove', hidden=False))
proxy_rules_group.add_command(_clone_command(toggle_rule, name='toggle', hidden=False))


# Reúne APIs, GraphQL e relatório Markdown dentro de 'project'
project_group.add_command(_clone_command(api_import, name='import-api', hidden=False))
project_group.add_command(_clone_command(api_graphql_introspect, name='graphql', hidden=False))
project_group.add_command(_clone_command(report_md, name='report-md', hidden=False))


@cli.group('config')
def config_group():
    """Configurações de sessão e rate-limit por host."""
    pass


config_group.add_command(_clone_command(session_group, name='session', hidden=False))
config_group.add_command(_clone_command(ratelimit_group, name='ratelimit', hidden=False))


@cli.group('check')
def check_group():
    """Diagnóstico e verificações (health, rbac, tokens, plugins, info)."""
    pass


check_group.add_command(_clone_command(healthcheck, name='health', hidden=False))
check_group.add_command(_clone_command(policy_check, name='rbac', hidden=False))
check_group.add_command(_clone_command(tokens_analyze, name='tokens', hidden=False))
check_group.add_command(_clone_command(plugins_list, name='plugins', hidden=False))
check_group.add_command(_clone_command(system_info, name='info', hidden=False))


if __name__ == "__main__":
    cli()
