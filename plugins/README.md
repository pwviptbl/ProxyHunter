# Plugins Externos do ProxyHunter

Coloque arquivos `.py` nesta pasta (arquivos iniciando com `_` são ignorados) implementando uma subclasse de `PassivePlugin` para adicionar verificações passivas sem alterar o núcleo do ProxyHunter.

## Exemplo

```python
from src.core.plugin_loader import PassivePlugin


class DebugHeaderPlugin(PassivePlugin):
    name = "debug-header"
    description = "Detecta cabeçalho X-Debug-Token exposto em respostas HTTP."
    version = "1.0.0"

    def analyze(self, request_data, response_data):
        headers = {k.lower(): v for k, v in (response_data.get("headers") or {}).items()}
        if "x-debug-token" in headers:
            return [
                {
                    "type": "Debug Header Exposed",
                    "severity": "Low",
                    "description": "Resposta contém o cabeçalho X-Debug-Token.",
                    "evidence": f"X-Debug-Token: {headers['x-debug-token']}",
                    "url": request_data.get("url", ""),
                    "method": request_data.get("method", ""),
                }
            ]
        return []
```

## Listar plugins carregados pela CLI

```bash
./ProxyHunter-CLI.sh plugins list
```
