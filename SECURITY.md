# Política de Segurança

- **Zero telemetria**.
- **Anti-SSRF por padrão**: endereços privados, loopback e link-local (`169.254.169.254`) são bloqueados a menos que o usuário habilite explicitamente para testes locais.
- **Cofre local criptografado**: coleções salvas em `.pulse.enc` utilizam `AES-256-GCM` autenticado com chave derivada via `PBKDF2-HMAC-SHA256` (480.000 iterações) e permissão `0600` em sistemas POSIX.
- **Proteção contra DoS**: timeout rígido (máx. 60s) e leitura limitada a 5 MiB.
- **Prevenção de injeção CRLF**: cabeçalhos e URLs com `\r`, `\n` ou `\x00` são rejeitados.
- Para reportar vulnerabilidades, abra um *Security Advisory* privado no repositório.

# Teste PR
