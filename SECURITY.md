# Política de Segurança

## Uso Autorizado e Responsável

O **ProxyHunter** deve ser utilizado **exclusivamente** em sistemas próprios, ambientes de laboratório ou alvos para os quais você possua autorização explícita e por escrito. O uso não autorizado contra sistemas de terceiros é proibido.

## Reportando Vulnerabilidades no ProxyHunter

Se você encontrar uma vulnerabilidade de segurança no próprio ProxyHunter (ex.: injeção de comando, vazamento de credenciais, falha no sandbox de plugins, etc.):

1. **Não** abra uma Issue pública com detalhes exploráveis.
2. Envie um relato privado usando **GitHub Security Advisories** (`Security` → `Report a vulnerability`) no repositório oficial.
3. Inclua versão/commit, passos para reproduzir e impacto estimado.

## Boas Práticas para Contribuidores

- Nunca inclua chaves de API, tokens, cookies reais ou bancos de dados de produção em PRs, testes ou exemplos.
- Ao testar contra aplicações locais, mantenha servidores de laboratório presos a `127.0.0.1`.
