"""
Módulo de Scanner de Vulnerabilidades
Detecta vulnerabilidades comuns em requisições e respostas HTTP
"""
import re
import threading
from typing import Dict, List, Any
from .logger_config import log


from .technology_detector import TechnologyDetector
from .technology_manager import TechnologyManager
from mitmproxy import http
from .secret_patterns import SECRET_PATTERNS
from .passive_signatures import (
    CSRF_INDICATORS,
    CVE_PATTERNS,
    PATH_TRAVERSAL_PATTERNS,
    SENSITIVE_INFO_PATTERNS,
    SQL_INJECTION_PATTERNS,
    XSS_REFLECTION_PATTERNS,
)


class VulnerabilityScanner:
    """Scanner de vulnerabilidades para detecção automática de problemas de segurança"""
    
    def __init__(
        self,
        technology_detector: TechnologyDetector = None,
        technology_manager: TechnologyManager = None,
        plugin_manager=None,
    ):
        self.technology_detector = technology_detector
        self.technology_manager = technology_manager
        self.plugin_manager = plugin_manager
        self._lock = threading.Lock()
        self.sql_injection_patterns = list(SQL_INJECTION_PATTERNS)
        self.xss_reflection_patterns = list(XSS_REFLECTION_PATTERNS)
        self.path_traversal_patterns = list(PATH_TRAVERSAL_PATTERNS)
        self.sensitive_info_patterns = list(SENSITIVE_INFO_PATTERNS)
        self.cve_patterns = list(CVE_PATTERNS)
        self.csrf_indicators = list(CSRF_INDICATORS)

    def _detect_technologies(self, flow: http.HTTPFlow):
        if not self.technology_detector or not self.technology_manager:
            return
        try:
            detected_techs = self.technology_detector.detect(flow)
            if detected_techs:
                hostname = flow.request.host
                for tech in detected_techs:
                    self.technology_manager.add_technology(hostname, tech)
                log.info(f"Tecnologias detectadas para {hostname}: {', '.join(detected_techs)}")
        except Exception as e:
            log.error(f"Erro ao detectar tecnologias para {flow.request.pretty_url}: {e}")

    def scan_response(self, flow: http.HTTPFlow) -> List[Dict[str, Any]]:
        request_data = {
            'method': flow.request.method,
            'url': flow.request.pretty_url,
            'headers': dict(flow.request.headers),
            'body': flow.request.get_text(strict=False) or "",
        }
        response_data = {
            'status': flow.response.status_code,
            'headers': dict(flow.response.headers),
            'body': flow.response.get_text(strict=False) or "",
        }
        return self._scan_from_data(request_data, response_data)

    def scan_entry(self, entry: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Executa o scanner passivo a partir de uma entrada do historico."""
        request_data = {
            'method': entry.get('method', ''),
            'url': entry.get('url', ''),
            'headers': entry.get('request_headers', {}) or {},
            'body': entry.get('request_body', '') or "",
        }
        response_data = {
            'status': entry.get('status', 0),
            'headers': entry.get('response_headers', {}) or {},
            'body': entry.get('response_body', '') or "",
        }
        return self._scan_from_data(request_data, response_data)

    def _scan_from_data(self, request_data: Dict[str, Any], response_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        with self._lock:
            vulnerabilities = []
            vulnerabilities.extend(self._scan_for_secrets(request_data, response_data))
            vulnerabilities.extend(self._detect_sql_injection(request_data, response_data))
            vulnerabilities.extend(self._detect_xss(request_data, response_data))
            vulnerabilities.extend(self._detect_path_traversal(request_data, response_data))
            vulnerabilities.extend(self._detect_sensitive_info(request_data, response_data))
            vulnerabilities.extend(self._detect_cve(request_data, response_data))
            vulnerabilities.extend(self._detect_csrf(request_data, response_data))
            vulnerabilities.extend(self._detect_missing_security_headers(request_data, response_data))
            vulnerabilities.extend(self._detect_insecure_cookies(request_data, response_data))
            vulnerabilities.extend(self._detect_information_leakage(request_data, response_data))
            vulnerabilities.extend(self._scan_javascript_content(request_data, response_data))
            if self.plugin_manager is not None:
                vulnerabilities.extend(self.plugin_manager.run_passive_plugins(request_data, response_data))
            return vulnerabilities

    def _scan_for_secrets(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        """Analisa o corpo e os cabeçalhos da resposta em busca de segredos hardcoded."""
        vulnerabilities = []
        # Combina headers e body em um único texto para a busca
        content_to_scan = str(response_data.get('headers', {})) + response_data.get('body', '')

        for secret in SECRET_PATTERNS:
            pattern = secret['Pattern']
            name = secret['Name']
            
            matches = pattern.finditer(content_to_scan)
            for match in matches:
                evidence = match.group(0)
                # Limita o tamanho da evidência para não poluir a UI
                if len(evidence) > 150:
                    evidence = evidence[:147] + '...'

                vulnerabilities.append({
                    'type': 'Exposição de Dados Sensíveis',
                    'severity': 'High',
                    'source': 'Passive',
                    'description': f'Detectado um possível segredo do tipo: {name}',
                    'evidence': evidence,
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.critical(f"Segredo '{name}' detectado em {request_data.get('url', '')}")
        return vulnerabilities
    
    def _scan_javascript_content(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        content_type = response_data.get('headers', {}).get('Content-Type', '')
        url = request_data.get('url', '')
        if 'javascript' not in content_type and not url.endswith('.js'):
            return vulnerabilities
        response_body = response_data.get('body', '')
        if not response_body:
            return vulnerabilities
        log.info(f"Analisando conteúdo JavaScript de: {url}")
        js_patterns = [
            (r'(?i)("|")((?:[a-zA-Z0-9-_.]*(?:api_key|secret|token))|(?:AKIA[A-Z0-9]{16})|(?:bearer\s+[a-zA-Z0-9-_\.]{20,}))("|")\s*[:=]\s*("|")([a-zA-Z0-9-_\.]{16,})("|")', 'Possível Chave de API ou Segredo Hard-coded'),
            (r'("|")((https?://|/)[a-zA-Z0-9-_./]*(?:api|v[1-9]|private|admin|prod|dev)[a-zA-Z0-9-_./]*)("|")', 'Endpoint de API ou URL Interno Encontrado'),
            (r'//.*(password|secret|key|token|debug|admin|todo)', 'Comentário Sensível Encontrado'),
        ]
        for pattern, description in js_patterns:
            matches = re.finditer(pattern, response_body, re.IGNORECASE)
            for match in matches:
                evidence = match.group(0).strip()
                if len(evidence) > 250: continue
                vulnerabilities.append({
                    'type': 'Análise de JavaScript',
                    'severity': 'Low',
                    'source': 'Passive',
                    'description': description,
                    'evidence': evidence,
                    'url': url,
                    'method': request_data.get('method', ''),
                })
                log.warning(f"Descoberta em JavaScript ({description}) em {url}: {evidence}")
        return vulnerabilities

    def _detect_sql_injection(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        response_body = response_data.get('body', '')
        for pattern in self.sql_injection_patterns:
            if re.search(pattern, response_body, re.IGNORECASE):
                vulnerabilities.append({
                    'type': 'SQL Injection',
                    'severity': 'High',
                    'source': 'Passive',
                    'description': 'Possível SQL Injection detectado - Mensagem de erro de banco de dados na resposta',
                    'evidence': re.search(pattern, response_body, re.IGNORECASE).group(0),
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.warning(f"SQL Injection detectado em {request_data.get('url', '')}")
                break
        return vulnerabilities
    
    def _detect_xss(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        response_body = response_data.get('body', '')
        request_params = request_data.get('body', '') + request_data.get('url', '')
        for pattern in self.xss_reflection_patterns:
            matches_in_request = re.findall(pattern, request_params, re.IGNORECASE)
            for match in matches_in_request:
                if match in response_body:
                    vulnerabilities.append({
                        'type': 'XSS (Cross-Site Scripting)',
                        'severity': 'High',
                        'source': 'Passive',
                        'description': 'Possível XSS refletido - Payload encontrado na resposta',
                        'evidence': match[:100],
                        'url': request_data.get('url', ''),
                        'method': request_data.get('method', ''),
                    })
                    log.warning(f"XSS refletido detectado em {request_data.get('url', '')}")
                    return vulnerabilities
        return vulnerabilities
    
    def _detect_path_traversal(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        request_url = request_data.get('url', '')
        request_body = request_data.get('body', '')
        response_body = response_data.get('body', '')
        for pattern in self.path_traversal_patterns:
            if re.search(pattern, request_url) or re.search(pattern, request_body):
                if re.search(r'root:.*:0:0:|daemon:|bin:|sys:', response_body):
                    vulnerabilities.append({
                        'type': 'Path Traversal',
                        'severity': 'Critical',
                        'source': 'Passive',
                        'description': 'Path Traversal confirmado - Arquivo do sistema detectado na resposta',
                        'evidence': 'Conteúdo de arquivo do sistema encontrado',
                        'url': request_data.get('url', ''),
                        'method': request_data.get('method', ''),
                    })
                    log.critical(f"Path Traversal crítico detectado em {request_data.get('url', '')}")
                    break
                elif response_data.get('status', 0) == 200:
                    vulnerabilities.append({
                        'type': 'Path Traversal',
                        'severity': 'Medium',
                        'source': 'Passive',
                        'description': 'Possível Path Traversal - Tentativa detectada com resposta 200',
                        'evidence': re.search(pattern, request_url or request_body).group(0),
                        'url': request_data.get('url', ''),
                        'method': request_data.get('method', ''),
                    })
                    log.warning(f"Possível Path Traversal detectado em {request_data.get('url', '')}")
                    break
        return vulnerabilities
    
    def _detect_sensitive_info(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        response_body = response_data.get('body', '')
        response_headers = response_data.get('headers', {})
        for pattern, description in self.sensitive_info_patterns:
            matches = re.finditer(pattern, response_body, re.IGNORECASE)
            for match in matches:
                vulnerabilities.append({
                    'type': 'Informação Sensível Exposta',
                    'severity': 'Medium',
                    'source': 'Passive',
                    'description': description,
                    'evidence': match.group(0)[:100],
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.warning(f"Informação sensível detectada: {description}")
                break
        sensitive_headers = ['X-Api-Key', 'X-Auth-Token', 'Authorization']
        for header in sensitive_headers:
            if header.lower() in [h.lower() for h in response_headers.keys()]:
                vulnerabilities.append({
                    'type': 'Informação Sensível Exposta',
                    'severity': 'Low',
                    'source': 'Passive',
                    'description': f'Header sensível exposto: {header}',
                    'evidence': header,
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
        return vulnerabilities
    
    def _detect_cve(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        response_headers = response_data.get('headers', {})
        response_body = response_data.get('body', '')
        server_header = response_headers.get('Server', '') or response_headers.get('server', '')
        for pattern, description in self.cve_patterns:
            if re.search(pattern, server_header, re.IGNORECASE):
                vulnerabilities.append({
                    'type': 'CVE / Vulnerabilidade Conhecida',
                    'severity': 'High',
                    'source': 'Passive',
                    'description': description,
                    'evidence': server_header,
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.warning(f"CVE detectada: {description}")
            if re.search(pattern, response_body, re.IGNORECASE):
                match = re.search(pattern, response_body, re.IGNORECASE)
                vulnerabilities.append({
                    'type': 'CVE / Vulnerabilidade Conhecida',
                    'severity': 'Medium',
                    'source': 'Passive',
                    'description': description,
                    'evidence': match.group(0),
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.warning(f"CVE detectada no body: {description}")
                break
        return vulnerabilities
    
    def _detect_csrf(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        method = request_data.get('method', '').upper()
        if method not in ['POST', 'PUT', 'DELETE', 'PATCH']:
            return vulnerabilities
        request_body = request_data.get('body', '')
        request_headers = request_data.get('headers', {})
        has_csrf_token = False
        for indicator in self.csrf_indicators:
            if indicator in request_body.lower():
                has_csrf_token = True
                break
            for header_name in request_headers.keys():
                if indicator in header_name.lower():
                    has_csrf_token = True
                    break
        if not has_csrf_token:
            vulnerabilities.append({
                'type': 'CSRF (Cross-Site Request Forgery)',
                'severity': 'Medium',
                'source': 'Passive',
                'description': 'Possível falta de proteção CSRF - Token não detectado em requisição que modifica estado',
                'evidence': f'Método {method} sem token CSRF aparente',
                'url': request_data.get('url', ''),
                'method': method,
            })
            log.info(f"Possível falta de proteção CSRF em {request_data.get('url', '')}")
        return vulnerabilities
    
    def format_vulnerabilities_report(self, vulnerabilities: List[Dict]) -> str:
        if not vulnerabilities:
            return "Nenhuma vulnerabilidade detectada."
        report = f"\n={'='*80}\n"
        report += f"RELATÓRIO DE VULNERABILIDADES ({len(vulnerabilities)} encontrada(s))\n"
        report += f"{ '='*80}\n\n"
        for i, vuln in enumerate(vulnerabilities, 1):
            report += f"{i}. {vuln['type']}\n"
            report += f"   Severidade: {vuln['severity']}\n"
            report += f"   URL: {vuln.get('url', 'N/A')}\n"
            report += f"   Método: {vuln.get('method', 'N/A')}\n"
            report += f"   Descrição: {vuln['description']}\n"
            report += f"   Evidência: {vuln.get('evidence', 'N/A')}\n"
            report += f"   {'-'*78}\n"
        return report

    def _detect_missing_security_headers(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        headers = {k.lower(): v for k, v in response_data.get('headers', {}).items()}
        security_headers = {
            'strict-transport-security': {
                'severity': 'Medium',
                'description': 'Ausência do cabeçalho Strict-Transport-Security (HSTS)',
            },
            'x-frame-options': {
                'severity': 'Medium',
                'description': 'Ausência do cabeçalho X-Frame-Options (proteção contra Clickjacking)',
            },
            'x-content-type-options': {
                'severity': 'Low',
                'description': 'Ausência do cabeçalho X-Content-Type-Options (proteção contra MIME sniffing)',
            },
            'content-security-policy': {
                'severity': 'High',
                'description': 'Ausência do cabeçalho Content-Security-Policy (CSP)',
            }
        }
        for header, details in security_headers.items():
            if header not in headers:
                vulnerabilities.append({
                    'type': 'Missing Security Header',
                    'severity': details['severity'],
                    'source': 'Passive',
                    'description': details['description'],
                    'evidence': f"O cabeçalho '{header}' não foi encontrado na resposta.",
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.info(f"Cabeçalho de segurança ausente detectado em {request_data.get('url', '')}: {header}")

        csp_value = str(headers.get('content-security-policy') or '')
        if csp_value:
            csp_lower = csp_value.lower()
            weak_reasons = []
            if "'unsafe-inline'" in csp_lower:
                weak_reasons.append("'unsafe-inline'")
            if "'unsafe-eval'" in csp_lower:
                weak_reasons.append("'unsafe-eval'")
            if "script-src *" in csp_lower or "default-src *" in csp_lower:
                weak_reasons.append("wildcard '*'")
            if weak_reasons:
                vulnerabilities.append({
                    'type': 'Weak Content-Security-Policy',
                    'severity': 'Medium',
                    'source': 'Passive',
                    'description': (
                        "Content-Security-Policy contém diretivas permissivas: "
                        + ", ".join(weak_reasons)
                    ),
                    'evidence': f"CSP: {csp_value[:180]}",
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
        return vulnerabilities

    def _detect_insecure_cookies(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        headers = response_data.get('headers', {})
        set_cookie_headers = [v for k, v in headers.items() if k.lower() == 'set-cookie']
        for cookie_str in set_cookie_headers:
            cookie_name = cookie_str.split(';')[0].split('=')[0]
            if 'secure' not in cookie_str.lower():
                vulnerabilities.append({
                    'type': 'Insecure Cookie',
                    'severity': 'Medium',
                    'source': 'Passive',
                    'description': f"O cookie '{cookie_name}' não possui o atributo 'Secure'.",
                    'evidence': cookie_str,
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
            if 'httponly' not in cookie_str.lower():
                vulnerabilities.append({
                    'type': 'Insecure Cookie',
                    'severity': 'Medium',
                    'source': 'Passive',
                    'description': f"O cookie '{cookie_name}' não possui o atributo 'HttpOnly'.",
                    'evidence': cookie_str,
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
            if 'samesite' not in cookie_str.lower():
                vulnerabilities.append({
                    'type': 'Insecure Cookie',
                    'severity': 'Low',
                    'source': 'Passive',
                    'description': f"O cookie '{cookie_name}' não possui o atributo 'SameSite', o que pode permitir ataques CSRF.",
                    'evidence': cookie_str,
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
        return vulnerabilities

    def _detect_information_leakage(self, request_data: Dict, response_data: Dict) -> List[Dict]:
        vulnerabilities = []
        headers = {k.lower(): v for k, v in response_data.get('headers', {}).items()}
        leaking_headers = ['server', 'x-powered-by', 'x-aspnet-version']
        for header in leaking_headers:
            if header in headers:
                vulnerabilities.append({
                    'type': 'Information Leakage',
                    'severity': 'Low',
                    'source': 'Passive',
                    'description': f"O cabeçalho '{header}' pode vazar informações sobre a tecnologia do servidor.",
                    'evidence': f"{header}: {headers[header]}",
                    'url': request_data.get('url', ''),
                    'method': request_data.get('method', ''),
                })
                log.info(f"Vazamento de informação detectado em {request_data.get('url', '')}: {header}")
        return vulnerabilities
