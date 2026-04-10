#!/usr/bin/env python3
"""
Security Sentinel — Reputation Checker
Verificação de reputação de autores e repositórios no GitHub.

Consulta a API pública do GitHub para coletar informações sobre
o repositório e o autor de uma skill, gerando um perfil de confiança.

Uso:
    python reputation_checker.py <github-url>
    python reputation_checker.py <github-url> --json
"""

import os
import sys
import io
import json
import argparse
from datetime import datetime, timezone
from urllib.request import urlopen, Request
from urllib.error import HTTPError, URLError
import re

# Forçar encoding UTF-8 no stdout/stderr para suporte a emojis no Windows
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
if sys.stderr.encoding != 'utf-8':
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')


def parse_github_url(url: str) -> dict:
    """Extrai owner e repo de uma URL do GitHub."""
    patterns = [
        r'https?://github\.com/([^/]+)/([^/]+?)(?:\.git)?(?:/.*)?$',
        r'git@github\.com:([^/]+)/([^/]+?)(?:\.git)?$',
    ]
    for pattern in patterns:
        match = re.match(pattern, url.strip())
        if match:
            return {'owner': match.group(1), 'repo': match.group(2)}
    return None


def github_api(endpoint: str, token: str = None) -> dict:
    """Faz uma requisição à API pública do GitHub."""
    url = f"https://api.github.com{endpoint}"
    headers = {
        'Accept': 'application/vnd.github.v3+json',
        'User-Agent': 'SecuritySentinel/2.0',
    }
    if token:
        headers['Authorization'] = f'token {token}'

    try:
        req = Request(url, headers=headers)
        with urlopen(req, timeout=15) as response:
            return json.loads(response.read().decode('utf-8'))
    except HTTPError as e:
        if e.code == 404:
            return None
        elif e.code == 403:
            print("[AVISO] Rate limit da API do GitHub atingido.")
            print("        Defina GITHUB_TOKEN no ambiente para mais requisicoes.")
            return None
        else:
            print(f"[ERRO] GitHub API retornou {e.code}: {e.reason}")
            return None
    except URLError as e:
        print(f"[ERRO] Falha de conexao: {e.reason}")
        return None


def days_since(date_str: str) -> int:
    """Calcula dias desde uma data ISO."""
    try:
        dt = datetime.fromisoformat(date_str.replace('Z', '+00:00'))
        return (datetime.now(timezone.utc) - dt).days
    except (ValueError, TypeError):
        return -1


def analyze_reputation(url: str, token: str = None) -> dict:
    """
    Analisa a reputação de um repositório e seu autor.
    
    Retorna um dicionário com:
    - repo_info: informações do repositório
    - author_info: informações do autor
    - trust_score: pontuação de confiança (0-100)
    - red_flags: sinais de alerta
    - green_flags: sinais positivos
    """
    parsed = parse_github_url(url)
    if not parsed:
        return {'error': f'URL invalida: {url}'}

    owner = parsed['owner']
    repo_name = parsed['repo']

    report = {
        'url': url,
        'owner': owner,
        'repo': repo_name,
        'repo_info': {},
        'author_info': {},
        'trust_score': 50,  # Score base: neutro
        'red_flags': [],
        'green_flags': [],
        'risk_level': 'MEDIO',
    }

    # ── Informações do Repositório ──
    repo_data = github_api(f'/repos/{owner}/{repo_name}', token)
    if not repo_data:
        report['red_flags'].append('Repositorio nao encontrado ou inacessivel')
        report['trust_score'] = 10
        report['risk_level'] = 'CRITICO'
        return report

    report['repo_info'] = {
        'name': repo_data.get('name', ''),
        'description': repo_data.get('description', 'Sem descricao'),
        'stars': repo_data.get('stargazers_count', 0),
        'forks': repo_data.get('forks_count', 0),
        'watchers': repo_data.get('watchers_count', 0),
        'open_issues': repo_data.get('open_issues_count', 0),
        'created_at': repo_data.get('created_at', ''),
        'updated_at': repo_data.get('updated_at', ''),
        'pushed_at': repo_data.get('pushed_at', ''),
        'language': repo_data.get('language', 'Desconhecida'),
        'license': repo_data.get('license', {}).get('spdx_id', 'Sem licenca') if repo_data.get('license') else 'Sem licenca',
        'is_fork': repo_data.get('fork', False),
        'is_archived': repo_data.get('archived', False),
        'default_branch': repo_data.get('default_branch', 'main'),
        'size_kb': repo_data.get('size', 0),
        'topics': repo_data.get('topics', []),
    }

    ri = report['repo_info']
    repo_age_days = days_since(ri['created_at'])
    last_push_days = days_since(ri['pushed_at'])

    # ── Scoring do Repositório ──

    # Stars
    stars = ri['stars']
    if stars >= 100:
        report['green_flags'].append(f'Repositorio popular ({stars} stars)')
        report['trust_score'] += 15
    elif stars >= 10:
        report['green_flags'].append(f'Repositorio com alguma trafego ({stars} stars)')
        report['trust_score'] += 5
    elif stars == 0:
        report['red_flags'].append('Repositorio sem nenhuma star')
        report['trust_score'] -= 10

    # Idade
    if repo_age_days < 7:
        report['red_flags'].append(f'Repositorio muito novo ({repo_age_days} dias)')
        report['trust_score'] -= 15
    elif repo_age_days < 30:
        report['red_flags'].append(f'Repositorio recente ({repo_age_days} dias)')
        report['trust_score'] -= 5
    elif repo_age_days > 365:
        report['green_flags'].append(f'Repositorio estabelecido ({repo_age_days} dias)')
        report['trust_score'] += 5

    # Última atividade
    if last_push_days > 365:
        report['red_flags'].append(f'Sem atualizacao ha {last_push_days} dias (abandonado?)')
        report['trust_score'] -= 5

    # Licença
    if ri['license'] == 'Sem licenca':
        report['red_flags'].append('Sem licenca definida')
        report['trust_score'] -= 5
    else:
        report['green_flags'].append(f'Licenca: {ri["license"]}')
        report['trust_score'] += 3

    # Fork
    if ri['is_fork']:
        report['red_flags'].append('E um fork (pode ter modificacoes nao revisadas)')
        report['trust_score'] -= 5

    # Arquivado
    if ri['is_archived']:
        report['red_flags'].append('Repositorio arquivado (abandonado)')
        report['trust_score'] -= 10

    # Sem descrição
    if not ri['description'] or ri['description'] == 'Sem descricao':
        report['red_flags'].append('Sem descricao no repositorio')
        report['trust_score'] -= 5

    # ── Informações do Autor ──
    user_data = github_api(f'/users/{owner}', token)
    if user_data:
        report['author_info'] = {
            'login': user_data.get('login', ''),
            'name': user_data.get('name', 'Nao informado'),
            'bio': user_data.get('bio', 'Sem bio'),
            'company': user_data.get('company', 'Nao informado'),
            'location': user_data.get('location', 'Nao informado'),
            'public_repos': user_data.get('public_repos', 0),
            'followers': user_data.get('followers', 0),
            'following': user_data.get('following', 0),
            'created_at': user_data.get('created_at', ''),
            'type': user_data.get('type', 'User'),  # User ou Organization
        }

        ai = report['author_info']
        author_age_days = days_since(ai['created_at'])

        # Followers
        followers = ai['followers']
        if followers >= 50:
            report['green_flags'].append(f'Autor com boa reputacao ({followers} followers)')
            report['trust_score'] += 10
        elif followers >= 10:
            report['trust_score'] += 3

        # Conta nova
        if author_age_days < 30:
            report['red_flags'].append(f'Conta do GitHub muito nova ({author_age_days} dias)')
            report['trust_score'] -= 15
        elif author_age_days < 90:
            report['red_flags'].append(f'Conta do GitHub recente ({author_age_days} dias)')
            report['trust_score'] -= 5
        elif author_age_days > 730:
            report['green_flags'].append(f'Conta estabelecida ({author_age_days} dias)')
            report['trust_score'] += 5

        # Poucos repos
        if ai['public_repos'] < 3:
            report['red_flags'].append(f'Autor com poucos repositorios ({ai["public_repos"]})')
            report['trust_score'] -= 5

        # Organização
        if ai['type'] == 'Organization':
            report['green_flags'].append('Autor e uma organizacao')
            report['trust_score'] += 5

    # ── Verificar contribuidores (atividade) ──
    contributors = github_api(f'/repos/{owner}/{repo_name}/contributors', token)
    if contributors and isinstance(contributors, list):
        num_contributors = len(contributors)
        if num_contributors >= 5:
            report['green_flags'].append(f'{num_contributors} contribuidores')
            report['trust_score'] += 5
        elif num_contributors == 1:
            report['red_flags'].append('Apenas 1 contribuidor')

    # ── Normalizar score ──
    report['trust_score'] = max(0, min(100, report['trust_score']))

    # ── Determinar nível de risco ──
    if report['trust_score'] >= 70:
        report['risk_level'] = 'BAIXO'
    elif report['trust_score'] >= 40:
        report['risk_level'] = 'MEDIO'
    elif report['trust_score'] >= 20:
        report['risk_level'] = 'ALTO'
    else:
        report['risk_level'] = 'CRITICO'

    return report


def format_reputation_report(report: dict) -> str:
    """Formata o relatório de reputação em texto legível."""
    lines = []
    lines.append("=" * 64)
    lines.append("  SECURITY SENTINEL — RELATORIO DE REPUTACAO")
    lines.append("=" * 64)
    lines.append("")

    if 'error' in report:
        lines.append(f"  [ERRO] {report['error']}")
        return "\n".join(lines)

    risk_icons = {'CRITICO': '[!!!]', 'ALTO': '[!!]', 'MEDIO': '[!]', 'BAIXO': '[OK]'}

    lines.append(f"  URL:    {report['url']}")
    lines.append(f"  Autor:  {report['owner']}")
    lines.append(f"  Repo:   {report['repo']}")
    lines.append("")
    lines.append(f"  TRUST SCORE: {report['trust_score']}/100")
    lines.append(f"  RISCO:       {risk_icons.get(report['risk_level'], '?')} {report['risk_level']}")
    lines.append("")

    # Repo info
    ri = report.get('repo_info', {})
    if ri:
        lines.append("-" * 64)
        lines.append("  REPOSITORIO")
        lines.append("")
        lines.append(f"   Descricao:  {ri.get('description', 'N/A')}")
        lines.append(f"   Stars:      {ri.get('stars', 0)}")
        lines.append(f"   Forks:      {ri.get('forks', 0)}")
        lines.append(f"   Linguagem:  {ri.get('language', 'N/A')}")
        lines.append(f"   Licenca:    {ri.get('license', 'N/A')}")
        lines.append(f"   Criado em:  {ri.get('created_at', 'N/A')[:10]}")
        lines.append(f"   Atualizado: {ri.get('pushed_at', 'N/A')[:10]}")
        lines.append(f"   Tamanho:    {ri.get('size_kb', 0):,} KB")
        if ri.get('topics'):
            lines.append(f"   Topics:     {', '.join(ri['topics'])}")
        lines.append("")

    # Author info
    ai = report.get('author_info', {})
    if ai:
        lines.append("-" * 64)
        lines.append("  AUTOR")
        lines.append("")
        lines.append(f"   Login:      {ai.get('login', 'N/A')}")
        lines.append(f"   Nome:       {ai.get('name', 'N/A')}")
        lines.append(f"   Bio:        {ai.get('bio', 'N/A')}")
        lines.append(f"   Empresa:    {ai.get('company', 'N/A')}")
        lines.append(f"   Repos:      {ai.get('public_repos', 0)}")
        lines.append(f"   Followers:  {ai.get('followers', 0)}")
        lines.append(f"   Conta desde: {ai.get('created_at', 'N/A')[:10]}")
        lines.append(f"   Tipo:       {ai.get('type', 'N/A')}")
        lines.append("")

    # Flags
    if report.get('green_flags'):
        lines.append("-" * 64)
        lines.append("  SINAIS POSITIVOS")
        lines.append("")
        for flag in report['green_flags']:
            lines.append(f"   [+] {flag}")
        lines.append("")

    if report.get('red_flags'):
        lines.append("-" * 64)
        lines.append("  SINAIS DE ALERTA")
        lines.append("")
        for flag in report['red_flags']:
            lines.append(f"   [-] {flag}")
        lines.append("")

    # Recomendação
    lines.append("=" * 64)
    score = report['trust_score']
    if score >= 70:
        lines.append("  [OK] Reputacao boa. Proceed com a analise de codigo.")
    elif score >= 40:
        lines.append("  [!] Reputacao neutra. Analise de codigo e essencial.")
    elif score >= 20:
        lines.append("  [!!] Reputacao baixa. Analise rigorosa recomendada.")
    else:
        lines.append("  [!!!] Reputacao muito baixa. Considere nao instalar.")
    lines.append("=" * 64)

    return "\n".join(lines)


def main():
    parser = argparse.ArgumentParser(
        description="Security Sentinel — Reputation Checker",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Verifica a reputacao de um repositorio GitHub e seu autor.
Gera um Trust Score (0-100) baseado em:
  - Idade e popularidade do repositorio
  - Reputacao do autor
  - Licenca, contribuidores e atividade

Exemplos:
  python reputation_checker.py https://github.com/user/skill
  python reputation_checker.py https://github.com/user/skill --json

Para mais requisicoes, defina GITHUB_TOKEN no ambiente:
  set GITHUB_TOKEN=ghp_xxxx  (Windows)
  export GITHUB_TOKEN=ghp_xxxx  (Linux/Mac)
        """,
    )
    parser.add_argument("url", help="URL do repositorio GitHub")
    parser.add_argument("--json", action="store_true", help="Output em formato JSON")

    args = parser.parse_args()

    token = os.environ.get('GITHUB_TOKEN')
    report = analyze_reputation(args.url, token=token)

    if args.json:
        print(json.dumps(report, indent=2, ensure_ascii=False))
    else:
        print(format_reputation_report(report))


if __name__ == "__main__":
    main()
