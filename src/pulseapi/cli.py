"""Interface de linha de comando (CLI) do PulseAPI."""

from __future__ import annotations

import argparse
import getpass
import json
import sys

from .client import send_request
from .security import DEFAULT_TIMEOUT_SEC, SecurityValidationError
from .vault import SavedRequest, VaultError, load_collection, save_collection


def parse_header_list(items: list[str] | None) -> dict[str, str]:
    headers: dict[str, str] = {}
    if not items:
        return headers
    for item in items:
        if ":" not in item:
            raise SecurityValidationError(f"Cabeçalho inválido (use 'Chave: Valor'): {item}")
        k, v = item.split(":", 1)
        headers[k.strip()] = v.strip()
    return headers


def _handle_vault(args: argparse.Namespace) -> int:
    passphrase = args.passphrase or getpass.getpass("Senha do cofre: ")
    try:
        if args.vault_action == "save":
            headers = parse_header_list(args.header)
            existing = []
            if args.append:
                try:
                    existing = load_collection(args.file, passphrase)
                except VaultError:
                    existing = []
            existing.append(
                SavedRequest(
                    name=args.name,
                    method=args.method,
                    url=args.url,
                    headers=headers,
                    body=args.data or "",
                    allow_private_networks=args.allow_private,
                )
            )
            save_collection(args.file, existing, passphrase)
            print(f"[OK] Requisição '{args.name}' salva no cofre {args.file} ({len(existing)} itens).")
            return 0
        if args.vault_action == "list":
            items = load_collection(args.file, passphrase)
            for idx, item in enumerate(items, start=1):
                print(f"{idx}. [{item.method}] {item.name} -> {item.url}")
            return 0
    except (VaultError, SecurityValidationError) as exc:
        print(f"[ERRO DE COFRE] {exc}", file=sys.stderr)
        return 2
    return 1


def main(argv: list[str] | None = None) -> int:
    if argv is None:
        argv = sys.argv[1:]

    if argv and argv[0] == "vault":
        vparser = argparse.ArgumentParser(prog="pulse-cli vault", description="Gerencia coleções criptografadas.")
        sub = vparser.add_subparsers(dest="vault_action", required=True)

        p_save = sub.add_parser("save", help="Salva uma requisição no cofre AES-256-GCM")
        p_save.add_argument("file", help="Caminho do arquivo .pulse.enc")
        p_save.add_argument("name", help="Nome amigável da requisição")
        p_save.add_argument("method", help="Método HTTP")
        p_save.add_argument("url", help="URL alvo")
        p_save.add_argument("-H", "--header", action="append")
        p_save.add_argument("-d", "--data")
        p_save.add_argument("--allow-private", action="store_true")
        p_save.add_argument("--append", action="store_true", help="Adiciona ao cofre existente")
        p_save.add_argument("--passphrase", help="Evite em produção; prefira prompt interativo")

        p_list = sub.add_parser("list", help="Lista requisições do cofre")
        p_list.add_argument("file", help="Caminho do arquivo .pulse.enc")
        p_list.add_argument("--passphrase", help="Evite em produção; prefira prompt interativo")

        vargs = vparser.parse_args(argv[1:])
        return _handle_vault(vargs)

    parser = argparse.ArgumentParser(
        prog="pulse-cli",
        description="PulseAPI — Testes de API seguros e multiplataforma.",
    )
    parser.add_argument("method", help="Método HTTP (GET, POST, PUT, PATCH, DELETE, HEAD, OPTIONS)")
    parser.add_argument("url", help="URL alvo (http:// ou https://)")
    parser.add_argument("-H", "--header", action="append", help="Cabeçalho no formato 'Chave: Valor'")
    parser.add_argument("-d", "--data", help="Corpo da requisição (string/JSON)")
    parser.add_argument("-t", "--timeout", type=float, default=DEFAULT_TIMEOUT_SEC, help="Timeout em segundos (máx 60)")
    parser.add_argument("--allow-private", action="store_true", help="Permite IPs privados/loopback (anti-SSRF relaxado)")
    parser.add_argument("--json", action="store_true", help="Saída em formato JSON")
    args = parser.parse_args(argv)

    try:
        headers = parse_header_list(args.header)
        res = send_request(
            args.method,
            args.url,
            headers=headers,
            body=args.data,
            timeout=args.timeout,
            allow_private_networks=args.allow_private,
        )
    except SecurityValidationError as exc:
        print(f"[ERRO DE SEGURANÇA] {exc}", file=sys.stderr)
        return 2

    if args.json:
        print(
            json.dumps(
                {
                    "status_code": res.status_code,
                    "reason": res.reason,
                    "elapsed_ms": res.elapsed_ms,
                    "body_bytes": res.body_bytes,
                    "truncated": res.truncated,
                    "security_headers_overview": res.security_headers_overview,
                    "headers": res.headers,
                    "body": res.body_preview,
                    "error": res.error,
                },
                indent=2,
                ensure_ascii=False,
            )
        )
    else:
        print(f"{res.status_code} {res.reason} ({res.elapsed_ms} ms | {res.body_bytes} bytes)")
        if res.error:
            print(f"Erro: {res.error}", file=sys.stderr)
            return 1
        print("\n--- Overview de Cabeçalhos de Segurança ---")
        for k, v in res.security_headers_overview.items():
            print(f"  {k}: {v}")
        print("\n--- Corpo da Resposta ---")
        print(res.body_preview)
        if res.truncated:
            print("\n[AVISO] Corpo truncado pelo limite de segurança.")

    return 0


if __name__ == "__main__":
    raise SystemExit(main())
