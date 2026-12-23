## Checklist de Qualidade e Segurança (Guardrails)

- [ ] Testes automatizados (positivos e negativos) adicionados/atualizados
- [ ] Nenhum segredo, token ou credencial hardcoded
- [ ] Validação de entrada e proteção contra CRLF / SSRF preservadas
- [ ] Criptografia do cofre (AES-256-GCM + PBKDF2-HMAC-SHA256) mantida íntegra
- [ ] Timeout e limite máximo de resposta respeitados
- [ ] Pipeline SAST (Bandit) e SCA (pip-audit) passaram sem achados críticos
