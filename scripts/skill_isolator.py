#!/usr/bin/env python3
"""
Security Sentinel — Skill Isolator
Download seguro de skills externas para auditoria em sandbox.

Baixa uma skill de um repositório GitHub para uma pasta temporária
(sandbox) sem instalar, executar ou modificar o ambiente do usuário.
Após o download, executa o risk_scanner automaticamente.

Uso:
    python skill_isolator.py <github-url>
    python skill_isolator.py <github-url> --scan
    python skill_isolator.py <github-url> --scan --json
    python skill_isolator.py <github-url> --output <pasta-destino>
"""

import os
import sys
import io
import json
import shutil
import tempfile
import argparse
import subprocess
from pathlib import Path
from datetime import datetime

# Forçar encoding UTF-8 no stdout/stderr para suporte a emojis no Windows
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
if sys.stderr.encoding != 'utf-8':
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')


def validate_github_url(url: str) -> dict:
    """Valida e extrai informações de uma URL do GitHub."""
    import re
    patterns = [
        # https://github.com/owner/repo
        r'https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?(?:/.*)?$',
        # git@github.com:owner/repo.git
        r'git@github\.com:([^/]+)/([^/]+?)(?:\.git)?$',
    ]
    for pattern in patterns:
        match = re.match(pattern, url.strip())
        if match:
            return {
                'owner': match.group(1),
                'repo': match.group(2),
                'url': f'https://github.com/{match.group(1)}/{match.group(2)}',
                'clone_url': f'https://github.com/{match.group(1)}/{match.group(2)}.git',
            }
    return None


def check_git_available() -> bool:
    """Verifica se o git está disponível no PATH."""
    try:
        subprocess.run(['git', '--version'], capture_output=True, check=True)
        return True
    except (subprocess.SubprocessError, FileNotFoundError):
        return False


def download_skill(url: str, output_dir: str = None, skill_subdir: str = None) -> str:
    """
    Baixa uma skill do GitHub para uma pasta segura.
    
    Args:
        url: URL do repositório GitHub
        output_dir: Pasta de destino (padrão: pasta temporária)
        skill_subdir: Subdiretório dentro do repo (se a skill não está na raiz)
    
    Returns:
        Caminho para a pasta da skill baixada
    """
    info = validate_github_url(url)
    if not info:
        print(f"[ERRO] URL invalida: {url}")
        print("       Formato esperado: https://github.com/owner/repo")
        sys.exit(1)

    if not check_git_available():
        print("[ERRO] Git nao encontrado. Instale o git para usar o isolador.")
        sys.exit(1)

    # Definir pasta de destino
    if output_dir:
        sandbox_dir = os.path.abspath(output_dir)
    else:
        sandbox_dir = os.path.join(
            tempfile.gettempdir(),
            'security-sentinel-sandbox',
            f'{info["owner"]}_{info["repo"]}_{datetime.now().strftime("%Y%m%d_%H%M%S")}'
        )

    os.makedirs(sandbox_dir, exist_ok=True)

    print(f"\n[DOWNLOAD] Baixando skill para auditoria...")
    print(f"    Repo:    {info['owner']}/{info['repo']}")
    print(f"    URL:     {info['url']}")
    print(f"    Sandbox: {sandbox_dir}")
    print("")

    # Clone com profundidade 1 (apenas último commit, mais rápido)
    try:
        result = subprocess.run(
            ['git', 'clone', '--depth', '1', info['clone_url'], sandbox_dir],
            capture_output=True,
            text=True,
            timeout=120,
        )
        if result.returncode != 0:
            print(f"[ERRO] Falha no git clone:")
            print(f"       {result.stderr.strip()}")
            sys.exit(1)
    except subprocess.TimeoutExpired:
        print("[ERRO] Timeout ao baixar repositorio (120s). Tente novamente.")
        sys.exit(1)

    # Se especificou um subdiretório
    skill_path = sandbox_dir
    if skill_subdir:
        skill_path = os.path.join(sandbox_dir, skill_subdir.strip('/'))
        if not os.path.isdir(skill_path):
            print(f"[ERRO] Subdiretorio nao encontrado: {skill_subdir}")
            print(f"       Conteudo do repo:")
            for item in os.listdir(sandbox_dir):
                if not item.startswith('.'):
                    print(f"         {item}")
            sys.exit(1)

    # Listar conteúdo baixado
    print("[OK] Download concluido. Conteudo:")
    file_count = 0
    for root, dirs, files in os.walk(skill_path):
        dirs[:] = [d for d in dirs if not d.startswith('.')]
        level = root.replace(skill_path, '').count(os.sep)
        indent = '    ' + '  ' * level
        print(f"{indent}{os.path.basename(root)}/")
        sub_indent = '    ' + '  ' * (level + 1)
        for f in sorted(files):
            size = os.path.getsize(os.path.join(root, f))
            print(f"{sub_indent}{f} ({size:,} bytes)")
            file_count += 1

    print(f"\n    Total: {file_count} arquivos")
    print("")

    return skill_path


def run_scanner(skill_path: str, json_output: bool = False, verbose: bool = False):
    """Executa o risk_scanner.py na skill baixada."""
    scanner_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'risk_scanner.py')

    if not os.path.isfile(scanner_path):
        print(f"[ERRO] Scanner nao encontrado em: {scanner_path}")
        sys.exit(1)

    print("[SCAN] Executando Security Sentinel Risk Scanner...")
    print("-" * 64)
    print("")

    cmd = [sys.executable, scanner_path, skill_path]
    if json_output:
        cmd.append('--json')
    if verbose:
        cmd.append('--verbose')

    result = subprocess.run(cmd, capture_output=False)
    return result.returncode


def cleanup_sandbox(sandbox_dir: str):
    """Remove a pasta sandbox após a análise."""
    try:
        shutil.rmtree(sandbox_dir)
        print(f"\n[CLEAN] Sandbox removida: {sandbox_dir}")
    except (OSError, IOError) as e:
        print(f"\n[AVISO] Nao foi possivel remover sandbox: {e}")
        print(f"        Remova manualmente: {sandbox_dir}")


def main():
    parser = argparse.ArgumentParser(
        description="Security Sentinel — Skill Isolator (Download Seguro)",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
O Skill Isolator baixa skills de repositorios GitHub para uma pasta
temporaria (sandbox) SEM instalar, executar ou modificar seu ambiente.
Opcionalmente, executa o scanner de seguranca automaticamente.

Exemplos:
  python skill_isolator.py https://github.com/user/skill-name
  python skill_isolator.py https://github.com/user/skill-name --scan
  python skill_isolator.py https://github.com/user/skill-name --scan --verbose
  python skill_isolator.py https://github.com/user/repo --subdir skills/my-skill
  python skill_isolator.py https://github.com/user/skill --output ./sandbox
  python skill_isolator.py https://github.com/user/skill --scan --cleanup
        """,
    )
    parser.add_argument("url", help="URL do repositorio GitHub")
    parser.add_argument("--scan", action="store_true", help="Executar risk_scanner automaticamente apos download")
    parser.add_argument("--json", action="store_true", help="Output do scanner em JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="Mostrar detalhes durante o scan")
    parser.add_argument("--output", "-o", metavar="DIR", help="Pasta de destino (padrao: temp)")
    parser.add_argument("--subdir", metavar="PATH", help="Subdiretorio dentro do repo onde esta a skill")
    parser.add_argument("--cleanup", action="store_true", help="Remover sandbox apos analise")

    args = parser.parse_args()

    print("=" * 64)
    print("  SECURITY SENTINEL — SKILL ISOLATOR")
    print("  Download seguro para auditoria em sandbox")
    print("=" * 64)

    # Download
    skill_path = download_skill(args.url, output_dir=args.output, skill_subdir=args.subdir)

    # Scan
    exit_code = 0
    if args.scan:
        exit_code = run_scanner(skill_path, json_output=args.json, verbose=args.verbose)

    # Cleanup
    if args.cleanup:
        cleanup_sandbox(skill_path)
    else:
        print(f"\n[INFO] Skill disponivel para revisao manual em:")
        print(f"       {skill_path}")
        print(f"       Use --cleanup para remover apos analise.")

    sys.exit(exit_code)


if __name__ == "__main__":
    main()
