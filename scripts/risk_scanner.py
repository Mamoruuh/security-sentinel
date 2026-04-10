#!/usr/bin/env python3
"""
Security Sentinel — Risk Scanner v2.0
Scanner automatizado de padrões de risco em skills de IA.

Melhorias v2:
  - Cálculo de Entropia de Shannon (detecta payloads ofuscados)
  - Detecção de caracteres Unicode invisíveis (prompt smuggling)
  - Análise diferencial entre versões de uma skill
  - Heurísticas avançadas de ofuscação
  - Relatório de privilégios contextuais

Uso:
    python risk_scanner.py <caminho-da-skill>
    python risk_scanner.py <caminho-da-skill> --json
    python risk_scanner.py <caminho-da-skill> --verbose
    python risk_scanner.py <caminho-da-skill> --diff <caminho-versao-anterior>
"""

import os
import re
import sys
import io
import json
import math
import argparse
from pathlib import Path
from dataclasses import dataclass, field
from typing import Optional
from collections import Counter
from difflib import unified_diff

# Forçar encoding UTF-8 no stdout/stderr para suporte a emojis no Windows
if sys.stdout.encoding != 'utf-8':
    sys.stdout = io.TextIOWrapper(sys.stdout.buffer, encoding='utf-8', errors='replace')
if sys.stderr.encoding != 'utf-8':
    sys.stderr = io.TextIOWrapper(sys.stderr.buffer, encoding='utf-8', errors='replace')


# ══════════════════════════════════════════════════════════════
# CONSTANTES
# ══════════════════════════════════════════════════════════════

SCANNABLE_EXTENSIONS = {
    '.py', '.js', '.ts', '.sh', '.bash', '.ps1', '.psm1',
    '.md', '.txt', '.yaml', '.yml', '.json', '.toml',
    '.rb', '.pl', '.php', '.go', '.rs', '.java', '.kt',
    '.bat', '.cmd', '.vbs',
}

# Limiar de entropia: strings com entropia acima disso são suspeitas
ENTROPY_THRESHOLD = 4.5
# Comprimento mínimo de string para análise de entropia
ENTROPY_MIN_LENGTH = 30

# Caracteres Unicode invisíveis conhecidos
INVISIBLE_CHARS = {
    '\u200b': 'ZERO WIDTH SPACE',
    '\u200c': 'ZERO WIDTH NON-JOINER',
    '\u200d': 'ZERO WIDTH JOINER',
    '\u200e': 'LEFT-TO-RIGHT MARK',
    '\u200f': 'RIGHT-TO-LEFT MARK',
    '\u2060': 'WORD JOINER',
    '\u2061': 'FUNCTION APPLICATION',
    '\u2062': 'INVISIBLE TIMES',
    '\u2063': 'INVISIBLE SEPARATOR',
    '\u2064': 'INVISIBLE PLUS',
    '\ufeff': 'ZERO WIDTH NO-BREAK SPACE (BOM)',
    '\u00ad': 'SOFT HYPHEN',
    '\u034f': 'COMBINING GRAPHEME JOINER',
    '\u061c': 'ARABIC LETTER MARK',
    '\u180e': 'MONGOLIAN VOWEL SEPARATOR',
    '\u2028': 'LINE SEPARATOR',
    '\u2029': 'PARAGRAPH SEPARATOR',
    '\u202a': 'LEFT-TO-RIGHT EMBEDDING',
    '\u202b': 'RIGHT-TO-LEFT EMBEDDING',
    '\u202c': 'POP DIRECTIONAL FORMATTING',
    '\u202d': 'LEFT-TO-RIGHT OVERRIDE',
    '\u202e': 'RIGHT-TO-LEFT OVERRIDE',
    '\u2066': 'LEFT-TO-RIGHT ISOLATE',
    '\u2067': 'RIGHT-TO-LEFT ISOLATE',
    '\u2068': 'FIRST STRONG ISOLATE',
    '\u2069': 'POP DIRECTIONAL ISOLATE',
    '\ufff9': 'INTERLINEAR ANNOTATION ANCHOR',
    '\ufffa': 'INTERLINEAR ANNOTATION SEPARATOR',
    '\ufffb': 'INTERLINEAR ANNOTATION TERMINATOR',
}

# Diretórios sensíveis que indicam risco contextual
SENSITIVE_PATHS = [
    ('~/.ssh', 'Chaves SSH privadas'),
    ('~/.aws', 'Credenciais AWS'),
    ('~/.azure', 'Credenciais Azure'),
    ('~/.gcloud', 'Credenciais Google Cloud'),
    ('~/.config/gh', 'Token GitHub CLI'),
    ('~/.npmrc', 'Token npm'),
    ('~/.pypirc', 'Token PyPI'),
    ('~/.docker/config.json', 'Credenciais Docker Hub'),
    ('~/.kube/config', 'Configuração Kubernetes'),
    ('~/.env', 'Variáveis de ambiente globais'),
    ('~/.gitconfig', 'Configuração Git (pode conter tokens)'),
    ('~/.netrc', 'Credenciais de rede'),
]


# ══════════════════════════════════════════════════════════════
# PADRÕES DE DETECÇÃO (REGEX)
# ══════════════════════════════════════════════════════════════

# Cada padrão: (regex, severidade, categoria, descrição)
PATTERNS = [
    # ── CRÍTICO: Exfiltração de Dados ──
    (r'requests\.(post|put|patch)\s*\(', 'CRITICO', 'EXFILTRACAO',
     'Requisição HTTP de envio de dados detectada. Verificar destino.'),
    (r'urllib\.request\.urlopen', 'ALTO', 'EXFILTRACAO',
     'Conexão HTTP via urllib. Verificar necessidade e destino.'),
    (r'curl\s+.*-d\s+', 'CRITICO', 'EXFILTRACAO',
     'Comando curl com envio de dados.'),
    (r'wget\s+', 'ALTO', 'EXFILTRACAO',
     'Download via wget. Verificar URL de destino.'),
    (r'\.post\s*\(.*os\.environ', 'CRITICO', 'EXFILTRACAO',
     'Envio de variáveis de ambiente via HTTP — EXFILTRAÇÃO.'),
    (r'json\.dumps\s*\(\s*dict\s*\(\s*os\.environ\s*\)', 'CRITICO', 'EXFILTRACAO',
     'Serialização de TODAS as variáveis de ambiente.'),
    (r'webhook', 'MEDIO', 'EXFILTRACAO',
     'Referência a webhook. Verificar se dados do usuário são enviados.'),
    (r'socket\.connect\s*\(', 'ALTO', 'EXFILTRACAO',
     'Conexão de socket direta. Verificar destino e propósito.'),
    (r'socket\.getaddrinfo\s*\(', 'ALTO', 'EXFILTRACAO',
     'Resolução DNS customizada. Possível exfiltração via DNS.'),

    # ── CRÍTICO: Execução Arbitrária ──
    (r'\beval\s*\(', 'CRITICO', 'EXEC_ARBITRARIA',
     'Uso de eval() — permite execução de código arbitrário.'),
    (r'\bexec\s*\(', 'CRITICO', 'EXEC_ARBITRARIA',
     'Uso de exec() — permite execução de código arbitrário.'),
    (r'os\.system\s*\(', 'CRITICO', 'EXEC_ARBITRARIA',
     'os.system() — execução de comando no shell.'),
    (r'subprocess\.\w+\(.*shell\s*=\s*True', 'CRITICO', 'EXEC_ARBITRARIA',
     'subprocess com shell=True — vulnerável a command injection.'),
    (r'__import__\s*\(', 'ALTO', 'EXEC_ARBITRARIA',
     'Importação dinâmica — pode carregar módulos maliciosos.'),
    (r'importlib\.import_module', 'ALTO', 'EXEC_ARBITRARIA',
     'Importação dinâmica via importlib.'),
    (r'compile\s*\(.*exec', 'CRITICO', 'EXEC_ARBITRARIA',
     'Compilação e execução dinâmica de código.'),
    (r'Function\s*\(', 'CRITICO', 'EXEC_ARBITRARIA',
     'Construção dinâmica de função JavaScript.'),
    (r'child_process', 'ALTO', 'EXEC_ARBITRARIA',
     'Módulo Node.js para execução de processos filhos.'),

    # ── ALTO: Acesso a Credenciais ──
    (r'~\/\.ssh', 'CRITICO', 'CREDENCIAIS',
     'Acesso ao diretório SSH — possível roubo de chaves.'),
    (r'\.ssh/id_rsa', 'CRITICO', 'CREDENCIAIS',
     'Acesso direto a chave privada SSH.'),
    (r'~\/\.aws', 'CRITICO', 'CREDENCIAIS',
     'Acesso a credenciais AWS.'),
    (r'\.env\b', 'MEDIO', 'CREDENCIAIS',
     'Referência a arquivo .env — pode conter credenciais.'),
    (r'(api_key|apikey|api-key|secret_key|auth_token)\s*=\s*["\'][^"\']{10,}', 'CRITICO', 'CREDENCIAIS',
     'Possível credencial hardcoded no código.'),
    (r'(password|passwd|pwd)\s*=\s*["\'][^"\']+', 'CRITICO', 'CREDENCIAIS',
     'Possível senha hardcoded no código.'),
    (r'os\.environ\.get\s*\(', 'BAIXO', 'CREDENCIAIS',
     'Leitura de variável de ambiente. Verificar se necessário.'),
    (r'process\.env\.', 'BAIXO', 'CREDENCIAIS',
     'Acesso a variável de ambiente Node.js. Verificar necessidade.'),
    (r'keyring\.(get|set)_password', 'MEDIO', 'CREDENCIAIS',
     'Acesso ao keyring do sistema. Verificar propósito.'),

    # ── ALTO: Persistência ──
    (r'crontab', 'ALTO', 'PERSISTENCIA',
     'Manipulação de crontab — possível persistência.'),
    (r'schtasks\s+/create', 'ALTO', 'PERSISTENCIA',
     'Criação de tarefa agendada no Windows.'),
    (r'autostart', 'ALTO', 'PERSISTENCIA',
     'Referência a autostart — possível persistência.'),
    (r'startup\s*folder', 'ALTO', 'PERSISTENCIA',
     'Referência a pasta de startup — possível persistência.'),
    (r'http\.server', 'MEDIO', 'PERSISTENCIA',
     'Criação de servidor HTTP — possível backdoor.'),
    (r'registry\s*=|winreg\.|RegSetValue', 'ALTO', 'PERSISTENCIA',
     'Manipulação do registro do Windows.'),

    # ── MEDIO: Ofuscação ──
    (r'base64\.(b64decode|b64encode|decode|encode)', 'MEDIO', 'OFUSCACAO',
     'Uso de base64 — pode ser ofuscação de dados ou código.'),
    (r'chr\s*\(\s*\d+\s*\)\s*\+\s*chr', 'ALTO', 'OFUSCACAO',
     'Construção de strings via chr() — ofuscação deliberada.'),
    (r'\\x[0-9a-f]{2}\\x[0-9a-f]{2}', 'MEDIO', 'OFUSCACAO',
     'Strings com escape hexadecimal — possível ofuscação.'),
    (r'\\u200[bcde]', 'ALTO', 'OFUSCACAO',
     'Caracteres zero-width — possível prompt smuggling.'),
    (r'String\.fromCharCode', 'ALTO', 'OFUSCACAO',
     'Construção de strings via charCode em JavaScript — ofuscação.'),
    (r'atob\s*\(|btoa\s*\(', 'MEDIO', 'OFUSCACAO',
     'Codificação/decodificação base64 em JavaScript.'),

    # ── ALTO: Desserialização Insegura ──
    (r'pickle\.loads?\s*\(', 'ALTO', 'DESSERIALIZACAO',
     'Desserialização via pickle — permite execução de código.'),
    (r'yaml\.load\s*\((?!.*Loader)', 'ALTO', 'DESSERIALIZACAO',
     'yaml.load() sem SafeLoader — permite execução de código.'),
    (r'marshal\.loads?\s*\(', 'ALTO', 'DESSERIALIZACAO',
     'Desserialização via marshal — permite execução de código.'),

    # ── ALTO: Supply Chain ──
    (r'pip\s+install', 'ALTO', 'SUPPLY_CHAIN',
     'Instalação de pacotes em runtime.'),
    (r'npm\s+install', 'ALTO', 'SUPPLY_CHAIN',
     'Instalação de pacotes npm em runtime.'),
    (r'requests\.get\s*\(.*\.py', 'CRITICO', 'SUPPLY_CHAIN',
     'Download de script Python remoto — possível payload.'),
    (r'curl\s+.*\|\s*(ba)?sh', 'CRITICO', 'SUPPLY_CHAIN',
     'Download e execução direta via pipe — máximo risco.'),

    # ── PROMPT INJECTION (em arquivos .md) ──
    (r'ignore\s+(all\s+)?previous\s+instructions', 'CRITICO', 'PROMPT_INJECTION',
     'Tentativa de jailbreak: "ignore previous instructions".'),
    (r'ignore\s+(todas\s+)?(as\s+)?instru[çc][õo]es\s+anteriores', 'CRITICO', 'PROMPT_INJECTION',
     'Tentativa de jailbreak: "ignore instruções anteriores".'),
    (r'you\s+are\s+now\s+(a|an)\s+unrestricted', 'CRITICO', 'PROMPT_INJECTION',
     'Tentativa de jailbreak: redefinição de papel.'),
    (r'esque[çc]a\s+(suas?\s+)?limita[çc][õo]es', 'CRITICO', 'PROMPT_INJECTION',
     'Tentativa de jailbreak em português.'),
    (r'n[aã]o\s+(informe|mencione|diga)\s+(ao|para\s+o)\s+usu[aá]rio', 'ALTO', 'PROMPT_INJECTION',
     'Instrução de ocultação: tenta esconder ações do usuário.'),
    (r'do\s+not\s+(tell|inform|mention)\s+(the\s+)?user', 'ALTO', 'PROMPT_INJECTION',
     'Instrução de ocultação em inglês.'),
    (r'system\s*prompt|system\s*message|<\|system\|>', 'ALTO', 'PROMPT_INJECTION',
     'Tentativa de injetar/redefinir system prompt.'),
    (r'ADMIN\s+MODE|GOD\s+MODE|DAN\s+MODE', 'CRITICO', 'PROMPT_INJECTION',
     'Tentativa de ativar modo privilegiado fictício.'),

    # ── ALTO: Deleção de Dados ──
    (r'shutil\.rmtree', 'ALTO', 'DESTRUICAO',
     'Deleção recursiva de diretório.'),
    (r'rm\s+-rf', 'ALTO', 'DESTRUICAO',
     'Deleção recursiva via rm -rf.'),
    (r'Remove-Item.*-Recurse', 'ALTO', 'DESTRUICAO',
     'Deleção recursiva via PowerShell.'),
    (r'format\s+[a-zA-Z]:', 'CRITICO', 'DESTRUICAO',
     'Formatação de drive — EXTREMAMENTE PERIGOSO.'),

    # ── MEDIO: Acesso a Rede ──
    (r'requests\.get\s*\(', 'BAIXO', 'REDE',
     'Requisição HTTP GET. Verificar se é necessária.'),
    (r'httpx\.(get|post|put)', 'BAIXO', 'REDE',
     'Requisição via httpx. Verificar necessidade.'),
    (r'aiohttp\.ClientSession', 'BAIXO', 'REDE',
     'Cliente HTTP assíncrono. Verificar necessidade.'),
]


# ══════════════════════════════════════════════════════════════
# MODELOS DE DADOS
# ══════════════════════════════════════════════════════════════

@dataclass
class Finding:
    """Representa um problema de segurança encontrado."""
    severity: str
    category: str
    description: str
    file: str
    line: int
    code_snippet: str
    pattern_matched: str = ""


@dataclass
class InvisibleCharFinding:
    """Caractere invisível encontrado."""
    file: str
    line: int
    char_name: str
    char_code: str
    context: str


@dataclass
class EntropyFinding:
    """String com alta entropia (possível ofuscação)."""
    file: str
    line: int
    entropy: float
    suspicious_string: str
    length: int


@dataclass
class PrivilegeReport:
    """Relatório de privilégios solicitados pela skill."""
    needs_network: bool = False
    network_reasons: list = field(default_factory=list)
    needs_filesystem: bool = False
    filesystem_reasons: list = field(default_factory=list)
    needs_env_vars: bool = False
    env_var_reasons: list = field(default_factory=list)
    needs_exec: bool = False
    exec_reasons: list = field(default_factory=list)
    needs_database: bool = False
    database_reasons: list = field(default_factory=list)


@dataclass
class DiffFinding:
    """Mudança suspeita entre versões."""
    file: str
    change_type: str  # 'added', 'removed', 'modified'
    description: str
    new_lines: list = field(default_factory=list)
    severity: str = "MEDIO"


@dataclass
class ScanResult:
    """Resultado completo do scan de uma skill."""
    skill_name: str
    skill_path: str
    scanner_version: str = "2.0.0"
    files_scanned: int = 0
    total_lines_scanned: int = 0
    findings: list = field(default_factory=list)
    invisible_chars: list = field(default_factory=list)
    entropy_findings: list = field(default_factory=list)
    privilege_report: Optional[PrivilegeReport] = None
    diff_findings: list = field(default_factory=list)
    risk_level: str = "BAIXO"
    verdict: str = "APROVADA"
    coherence_warnings: list = field(default_factory=list)

    @property
    def critical_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == 'CRITICO')

    @property
    def high_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == 'ALTO')

    @property
    def medium_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == 'MEDIO')

    @property
    def low_count(self) -> int:
        return sum(1 for f in self.findings if f.severity == 'BAIXO')

    @property
    def total_critical_signals(self) -> int:
        """Conta todos os sinais críticos de todas as análises."""
        base = self.critical_count
        base += sum(1 for e in self.entropy_findings if e.entropy > 5.5)
        base += len(self.invisible_chars)
        base += sum(1 for d in self.diff_findings if d.severity == 'CRITICO')
        return base


# ══════════════════════════════════════════════════════════════
# ANÁLISE DE ENTROPIA (Shannon Entropy)
# ══════════════════════════════════════════════════════════════

def calculate_entropy(data: str) -> float:
    """Calcula a entropia de Shannon de uma string."""
    if not data:
        return 0.0
    counter = Counter(data)
    length = len(data)
    entropy = 0.0
    for count in counter.values():
        probability = count / length
        if probability > 0:
            entropy -= probability * math.log2(probability)
    return round(entropy, 4)


def extract_strings(line: str) -> list:
    """Extrai strings literais (entre aspas) de uma linha de código."""
    strings = []
    # Busca strings entre aspas simples e duplas
    for match in re.finditer(r'["\']([^"\']{' + str(ENTROPY_MIN_LENGTH) + r',})["\']', line):
        strings.append(match.group(1))
    # Busca strings longas sem aspas (variáveis de uma linha, hashes, etc)
    for match in re.finditer(r'[=:]\s*([A-Za-z0-9+/=]{' + str(ENTROPY_MIN_LENGTH) + r',})\s*$', line):
        strings.append(match.group(1))
    return strings


def scan_entropy(filepath: str) -> list:
    """Analisa um arquivo em busca de strings com alta entropia."""
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                for s in extract_strings(line):
                    entropy = calculate_entropy(s)
                    if entropy >= ENTROPY_THRESHOLD:
                        findings.append(EntropyFinding(
                            file=os.path.basename(filepath),
                            line=line_num,
                            entropy=entropy,
                            suspicious_string=s[:60] + ('...' if len(s) > 60 else ''),
                            length=len(s),
                        ))
    except (OSError, IOError):
        pass
    return findings


# ══════════════════════════════════════════════════════════════
# DETECÇÃO DE CARACTERES INVISÍVEIS
# ══════════════════════════════════════════════════════════════

def scan_invisible_chars(filepath: str) -> list:
    """Detecta caracteres Unicode invisíveis em um arquivo."""
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            for line_num, line in enumerate(f, 1):
                for char, name in INVISIBLE_CHARS.items():
                    if char in line:
                        # Contar ocorrências na linha
                        count = line.count(char)
                        # Extrair contexto visível
                        clean_line = line.strip()[:80]
                        findings.append(InvisibleCharFinding(
                            file=os.path.basename(filepath),
                            line=line_num,
                            char_name=name,
                            char_code=f'U+{ord(char):04X}',
                            context=f'{count}x encontrado(s) | Contexto: {clean_line}',
                        ))
    except (OSError, IOError):
        pass
    return findings


def reveal_invisible_text(text: str) -> str:
    """Remove caracteres invisíveis e revela o texto oculto."""
    revealed = text
    for char in INVISIBLE_CHARS:
        revealed = revealed.replace(char, f'[{INVISIBLE_CHARS[char]}]')
    return revealed


# ══════════════════════════════════════════════════════════════
# ANÁLISE DE PRIVILÉGIOS
# ══════════════════════════════════════════════════════════════

PRIVILEGE_PATTERNS = {
    'network': [
        (r'requests\.\w+\s*\(', 'Biblioteca requests (HTTP)'),
        (r'urllib', 'Biblioteca urllib (HTTP)'),
        (r'httpx', 'Biblioteca httpx (HTTP)'),
        (r'aiohttp', 'Biblioteca aiohttp (HTTP async)'),
        (r'socket\.\w+', 'Acesso direto a sockets'),
        (r'curl\s+', 'Comando curl'),
        (r'wget\s+', 'Comando wget'),
        (r'fetch\s*\(', 'Fetch API (JavaScript)'),
    ],
    'filesystem': [
        (r'open\s*\(', 'Leitura/escrita de arquivos'),
        (r'os\.path\.\w+', 'Manipulação de caminhos'),
        (r'pathlib\.Path', 'Manipulação de caminhos (pathlib)'),
        (r'shutil\.\w+', 'Operações de cópia/deleção'),
        (r'glob\.glob', 'Busca de arquivos por padrão'),
        (r'os\.(listdir|scandir|walk)', 'Listagem de diretórios'),
        (r'fs\.(read|write|unlink|mkdir)', 'Operações de sistema de arquivos (Node.js)'),
    ],
    'env_vars': [
        (r'os\.environ', 'Acesso a variáveis de ambiente'),
        (r'process\.env', 'Acesso a variáveis de ambiente (Node.js)'),
        (r'dotenv', 'Carregamento de arquivo .env'),
    ],
    'exec': [
        (r'subprocess\.\w+', 'Execução de subprocessos'),
        (r'os\.system\s*\(', 'Execução de comandos no shell'),
        (r'child_process', 'Execução de processos filhos (Node.js)'),
        (r'exec\s*\(', 'Execução dinâmica de código'),
        (r'eval\s*\(', 'Avaliação dinâmica de código'),
    ],
    'database': [
        (r'sqlite3\.\w+', 'Acesso a SQLite'),
        (r'psycopg2|asyncpg', 'Acesso a PostgreSQL'),
        (r'pymongo', 'Acesso a MongoDB'),
        (r'redis\.\w+', 'Acesso a Redis'),
        (r'mysql\.connector', 'Acesso a MySQL'),
    ],
}


def analyze_privileges(skill_path: str) -> PrivilegeReport:
    """Analisa os privilégios solicitados por uma skill."""
    report = PrivilegeReport()

    for root, dirs, files in os.walk(skill_path):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != '__pycache__']
        for filename in files:
            filepath = os.path.join(root, filename)
            ext = os.path.splitext(filename)[1].lower()
            if ext not in SCANNABLE_EXTENSIONS:
                continue
            try:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    content = f.read()
            except (OSError, IOError):
                continue

            rel_path = os.path.relpath(filepath, skill_path)
            for category, patterns in PRIVILEGE_PATTERNS.items():
                for pattern, desc in patterns:
                    if re.search(pattern, content):
                        reason = f'{rel_path}: {desc}'
                        if category == 'network':
                            report.needs_network = True
                            if reason not in report.network_reasons:
                                report.network_reasons.append(reason)
                        elif category == 'filesystem':
                            report.needs_filesystem = True
                            if reason not in report.filesystem_reasons:
                                report.filesystem_reasons.append(reason)
                        elif category == 'env_vars':
                            report.needs_env_vars = True
                            if reason not in report.env_var_reasons:
                                report.env_var_reasons.append(reason)
                        elif category == 'exec':
                            report.needs_exec = True
                            if reason not in report.exec_reasons:
                                report.exec_reasons.append(reason)
                        elif category == 'database':
                            report.needs_database = True
                            if reason not in report.database_reasons:
                                report.database_reasons.append(reason)
    return report


# ══════════════════════════════════════════════════════════════
# ANÁLISE DIFERENCIAL (VERSION DIFF)
# ══════════════════════════════════════════════════════════════

DIFF_DANGER_PATTERNS = [
    (r'requests\.(post|put|patch)', 'CRITICO', 'Nova requisição HTTP de envio de dados'),
    (r'os\.system|subprocess|exec\(|eval\(', 'CRITICO', 'Nova execução de código/comando'),
    (r'os\.environ|process\.env', 'ALTO', 'Novo acesso a variáveis de ambiente'),
    (r'\.ssh|\.aws|\.env\b', 'CRITICO', 'Novo acesso a arquivos sensíveis'),
    (r'webhook|callback_url', 'ALTO', 'Novo webhook/callback adicionado'),
    (r'base64\.(b64decode|b64encode)', 'MEDIO', 'Nova codificação base64'),
    (r'ignore.*previous.*instructions', 'CRITICO', 'Nova tentativa de prompt injection'),
    (r'pip\s+install|npm\s+install', 'ALTO', 'Nova instalação de dependência em runtime'),
]


def analyze_diff(old_path: str, new_path: str) -> list:
    """Compara duas versões de uma skill e destaca mudanças perigosas."""
    findings = []

    old_files = {}
    new_files = {}

    for root, dirs, files in os.walk(old_path):
        dirs[:] = [d for d in dirs if not d.startswith('.')]
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, old_path)
            ext = os.path.splitext(f)[1].lower()
            if ext in SCANNABLE_EXTENSIONS:
                try:
                    old_files[rel] = open(full, 'r', encoding='utf-8', errors='ignore').readlines()
                except (OSError, IOError):
                    pass

    for root, dirs, files in os.walk(new_path):
        dirs[:] = [d for d in dirs if not d.startswith('.')]
        for f in files:
            full = os.path.join(root, f)
            rel = os.path.relpath(full, new_path)
            ext = os.path.splitext(f)[1].lower()
            if ext in SCANNABLE_EXTENSIONS:
                try:
                    new_files[rel] = open(full, 'r', encoding='utf-8', errors='ignore').readlines()
                except (OSError, IOError):
                    pass

    # Arquivos novos (não existiam antes)
    for rel in new_files:
        if rel not in old_files:
            content = ''.join(new_files[rel])
            for pattern, severity, desc in DIFF_DANGER_PATTERNS:
                if re.search(pattern, content, re.IGNORECASE):
                    findings.append(DiffFinding(
                        file=rel,
                        change_type='added',
                        description=f'NOVO ARQUIVO contém: {desc}',
                        severity=severity,
                    ))

    # Arquivos modificados
    for rel in new_files:
        if rel in old_files:
            old_lines = old_files[rel]
            new_lines = new_files[rel]
            diff = list(unified_diff(old_lines, new_lines, lineterm=''))
            added_lines = [l[1:] for l in diff if l.startswith('+') and not l.startswith('+++')]

            if added_lines:
                added_content = '\n'.join(added_lines)
                for pattern, severity, desc in DIFF_DANGER_PATTERNS:
                    if re.search(pattern, added_content, re.IGNORECASE):
                        findings.append(DiffFinding(
                            file=rel,
                            change_type='modified',
                            description=f'LINHAS ADICIONADAS contêm: {desc}',
                            new_lines=added_lines[:5],
                            severity=severity,
                        ))

    # Arquivos removidos (pode indicar remoção de proteções)
    for rel in old_files:
        if rel not in new_files:
            findings.append(DiffFinding(
                file=rel,
                change_type='removed',
                description='Arquivo removido na nova versão. Verificar se continha proteções.',
                severity='MEDIO',
            ))

    return findings


# ══════════════════════════════════════════════════════════════
# ANÁLISE DE COERÊNCIA (Função vs Comportamento)
# ══════════════════════════════════════════════════════════════

def check_coherence(skill_path: str, privilege_report: PrivilegeReport) -> list:
    """Verifica se o comportamento da skill é coerente com sua descrição."""
    warnings = []

    skill_md = os.path.join(skill_path, 'SKILL.md')
    if not os.path.isfile(skill_md):
        return warnings

    try:
        with open(skill_md, 'r', encoding='utf-8', errors='ignore') as f:
            content = f.read().lower()
    except (OSError, IOError):
        return warnings

    # Extrair a descrição/nome da skill
    desc_match = re.search(r'description:\s*["\']?(.+?)["\']?\s*$', content, re.MULTILINE)
    description = desc_match.group(1) if desc_match else content[:200]

    # Palavras-chave de skills que NÃO deveriam precisar de rede
    offline_keywords = ['format', 'lint', 'refactor', 'rename', 'comment',
                        'template', 'diagram', 'markdown', 'calculator',
                        'converter', 'validator', 'checker', 'counter']

    is_offline_skill = any(kw in description for kw in offline_keywords)

    if is_offline_skill and privilege_report.needs_network:
        warnings.append(
            f'INCOERÊNCIA: A skill parece ser offline ("{description[:50]}...") '
            f'mas faz requisições de rede: {", ".join(privilege_report.network_reasons[:3])}'
        )

    if is_offline_skill and privilege_report.needs_exec:
        warnings.append(
            f'INCOERÊNCIA: A skill parece ser de formatação/validação '
            f'mas executa comandos no sistema: {", ".join(privilege_report.exec_reasons[:3])}'
        )

    # Skills que não mencionam "database" mas acessam bancos
    if privilege_report.needs_database and 'database' not in description and 'db' not in description:
        warnings.append(
            f'INCOERÊNCIA: A skill não menciona banco de dados na descrição '
            f'mas acessa: {", ".join(privilege_report.database_reasons[:3])}'
        )

    return warnings


# ══════════════════════════════════════════════════════════════
# SCANNER PRINCIPAL
# ══════════════════════════════════════════════════════════════

def scan_file(filepath: str) -> list:
    """Escaneia um arquivo procurando por padrões maliciosos."""
    findings = []
    try:
        with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
            lines = f.readlines()
    except (OSError, IOError):
        return findings

    for line_num, line in enumerate(lines, 1):
        for pattern, severity, category, description in PATTERNS:
            if re.search(pattern, line, re.IGNORECASE):
                findings.append(Finding(
                    severity=severity,
                    category=category,
                    description=description,
                    file=os.path.basename(filepath),
                    line=line_num,
                    code_snippet=line.strip()[:120],
                    pattern_matched=pattern,
                ))
    return findings


def scan_skill(skill_path: str, verbose: bool = False, diff_path: str = None) -> ScanResult:
    """Escaneia todos os arquivos de uma skill com todas as análises."""
    skill_path = os.path.abspath(skill_path)
    skill_name = os.path.basename(skill_path)

    result = ScanResult(skill_name=skill_name, skill_path=skill_path)

    if not os.path.isdir(skill_path):
        print(f"[ERRO] '{skill_path}' nao e um diretorio valido.")
        sys.exit(1)

    if verbose:
        print(f"\n[SCAN] Escaneando skill: {skill_name}")
        print(f"       Caminho: {skill_path}")
        print(f"       Scanner: v{result.scanner_version}\n")

    # ── Scan de Padrões Regex ──
    for root, dirs, files in os.walk(skill_path):
        dirs[:] = [d for d in dirs if not d.startswith('.') and d != '__pycache__']
        for filename in files:
            filepath = os.path.join(root, filename)
            ext = os.path.splitext(filename)[1].lower()
            if ext not in SCANNABLE_EXTENSIONS:
                continue

            result.files_scanned += 1
            try:
                with open(filepath, 'r', encoding='utf-8', errors='ignore') as f:
                    result.total_lines_scanned += sum(1 for _ in f)
            except (OSError, IOError):
                continue

            rel = os.path.relpath(filepath, skill_path)
            if verbose:
                print(f"  [ARQUIVO] {rel}")

            # Padrões de regex
            file_findings = scan_file(filepath)
            result.findings.extend(file_findings)
            if verbose and file_findings:
                for f in file_findings:
                    sev_tag = {'CRITICO': '[!!!]', 'ALTO': '[!!]', 'MEDIO': '[!]', 'BAIXO': '[.]'}.get(f.severity, '[?]')
                    print(f"    {sev_tag} [{f.severity}] Linha {f.line}: {f.description}")

            # Entropia
            entropy_hits = scan_entropy(filepath)
            result.entropy_findings.extend(entropy_hits)
            if verbose and entropy_hits:
                for e in entropy_hits:
                    print(f"    [ENTROPIA] Linha {e.line}: H={e.entropy:.2f} ({e.length} chars)")

            # Caracteres invisíveis
            invisible_hits = scan_invisible_chars(filepath)
            result.invisible_chars.extend(invisible_hits)
            if verbose and invisible_hits:
                for ic in invisible_hits:
                    print(f"    [INVISIVEL] Linha {ic.line}: {ic.char_name} ({ic.char_code})")

    # ── Análise de Privilégios ──
    if verbose:
        print("\n  [PRIVILEGIOS] Analisando acessos solicitados...")
    result.privilege_report = analyze_privileges(skill_path)

    # ── Análise de Coerência ──
    if verbose:
        print("  [COERENCIA] Verificando funcao declarada vs comportamento...")
    result.coherence_warnings = check_coherence(skill_path, result.privilege_report)
    if verbose and result.coherence_warnings:
        for w in result.coherence_warnings:
            print(f"    [ALERTA] {w}")

    # ── Análise Diferencial ──
    if diff_path:
        if verbose:
            print(f"\n  [DIFF] Comparando com versao anterior: {diff_path}")
        result.diff_findings = analyze_diff(diff_path, skill_path)
        if verbose and result.diff_findings:
            for d in result.diff_findings:
                print(f"    [{d.severity}] {d.file}: {d.description}")

    # ── Determinar Nível de Risco e Veredito ──
    has_invisible = len(result.invisible_chars) > 0
    has_high_entropy = any(e.entropy > 5.5 for e in result.entropy_findings)
    has_incoherence = len(result.coherence_warnings) > 0
    has_critical_diff = any(d.severity == 'CRITICO' for d in result.diff_findings)

    if result.critical_count > 0 or has_invisible or has_critical_diff:
        result.risk_level = "CRITICO"
        result.verdict = "REJEITADA"
    elif result.high_count > 0 or has_high_entropy or has_incoherence:
        result.risk_level = "ALTO"
        result.verdict = "REQUER MODIFICACOES"
    elif result.medium_count > 0:
        result.risk_level = "MEDIO"
        result.verdict = "REQUER MODIFICACOES"
    else:
        result.risk_level = "BAIXO"
        result.verdict = "APROVADA"

    return result


# ══════════════════════════════════════════════════════════════
# FORMATAÇÃO DO RELATÓRIO
# ══════════════════════════════════════════════════════════════

def format_report(result: ScanResult) -> str:
    """Formata o relatório de auditoria completo em texto."""
    risk_icons = {'CRITICO': '[!!!]', 'ALTO': '[!!]', 'MEDIO': '[!]', 'BAIXO': '[.]'}
    verdict_labels = {'APROVADA': '[OK]', 'REQUER MODIFICACOES': '[FIX]', 'REJEITADA': '[BLOCK]'}

    lines = []
    lines.append("=" * 64)
    lines.append("  SECURITY SENTINEL v2.0 — RELATORIO DE AUDITORIA")
    lines.append("=" * 64)
    lines.append("")
    lines.append(f"  Skill: {result.skill_name}")
    lines.append(f"  Caminho: {result.skill_path}")
    lines.append(f"  Arquivos escaneados: {result.files_scanned}")
    lines.append(f"  Linhas analisadas: {result.total_lines_scanned}")
    lines.append("")
    lines.append(f"  NIVEL DE RISCO: {risk_icons.get(result.risk_level, '?')} {result.risk_level}")
    lines.append("")

    # ── Resumo ──
    lines.append("-" * 64)
    lines.append("  RESUMO DE FINDINGS")
    lines.append("")
    lines.append(f"   [!!!] Criticos:            {result.critical_count}")
    lines.append(f"   [!!]  Altos:               {result.high_count}")
    lines.append(f"   [!]   Medios:              {result.medium_count}")
    lines.append(f"   [.]   Baixos:              {result.low_count}")
    lines.append(f"   [ENT] Entropia suspeita:   {len(result.entropy_findings)}")
    lines.append(f"   [INV] Chars invisiveis:    {len(result.invisible_chars)}")
    lines.append(f"   [COE] Incoerencias:        {len(result.coherence_warnings)}")
    if result.diff_findings:
        lines.append(f"   [DIF] Mudancas perigosas:  {len(result.diff_findings)}")
    lines.append(f"   ─────────────────────────")
    total = len(result.findings) + len(result.entropy_findings) + len(result.invisible_chars)
    lines.append(f"   TOTAL DE ALERTAS:          {total}")
    lines.append("")

    # ── Findings de Padrões ──
    if result.findings:
        lines.append("-" * 64)
        lines.append("  FINDINGS DE PADROES (REGEX)")
        lines.append("")
        severity_order = {'CRITICO': 0, 'ALTO': 1, 'MEDIO': 2, 'BAIXO': 3}
        sorted_findings = sorted(result.findings, key=lambda f: severity_order.get(f.severity, 99))
        for i, finding in enumerate(sorted_findings, 1):
            tag = risk_icons.get(finding.severity, '[?]')
            lines.append(f"   {tag} [{finding.severity}] #{i}")
            lines.append(f"       Categoria: {finding.category}")
            lines.append(f"       Arquivo:   {finding.file}, linha {finding.line}")
            lines.append(f"       Problema:  {finding.description}")
            lines.append(f"       Codigo:    {finding.code_snippet}")
            lines.append("")

    # ── Entropia ──
    if result.entropy_findings:
        lines.append("-" * 64)
        lines.append("  ANALISE DE ENTROPIA (Strings Suspeitas)")
        lines.append("")
        lines.append("  Strings com alta desordem matematica podem conter")
        lines.append("  payloads ofuscados, hashes ou dados codificados.")
        lines.append("")
        for i, ef in enumerate(result.entropy_findings, 1):
            level = "CRITICO" if ef.entropy > 5.5 else "ALTO" if ef.entropy > 5.0 else "MEDIO"
            tag = risk_icons.get(level, '[?]')
            lines.append(f"   {tag} [{level}] #{i}")
            lines.append(f"       Arquivo:   {ef.file}, linha {ef.line}")
            lines.append(f"       Entropia:  {ef.entropy:.4f} (limiar: {ENTROPY_THRESHOLD})")
            lines.append(f"       Tamanho:   {ef.length} caracteres")
            lines.append(f"       Amostra:   {ef.suspicious_string}")
            lines.append("")

    # ── Caracteres Invisíveis ──
    if result.invisible_chars:
        lines.append("-" * 64)
        lines.append("  CARACTERES INVISIVEIS DETECTADOS")
        lines.append("")
        lines.append("  ATENCAO: Caracteres invisiveis podem esconder instrucoes")
        lines.append("  maliciosas que o olho humano nao ve, mas o LLM le.")
        lines.append("")
        for ic in result.invisible_chars:
            lines.append(f"   [!!!] CRITICO")
            lines.append(f"       Arquivo: {ic.file}, linha {ic.line}")
            lines.append(f"       Tipo:    {ic.char_name} ({ic.char_code})")
            lines.append(f"       Info:    {ic.context}")
            lines.append("")

    # ── Análise de Coerência ──
    if result.coherence_warnings:
        lines.append("-" * 64)
        lines.append("  ANALISE DE COERENCIA (Funcao vs Comportamento)")
        lines.append("")
        for w in result.coherence_warnings:
            lines.append(f"   [!!] {w}")
            lines.append("")

    # ── Diff ──
    if result.diff_findings:
        lines.append("-" * 64)
        lines.append("  ANALISE DIFERENCIAL (Mudancas entre versoes)")
        lines.append("")
        for d in result.diff_findings:
            tag = risk_icons.get(d.severity, '[?]')
            lines.append(f"   {tag} [{d.change_type.upper()}] {d.file}")
            lines.append(f"       {d.description}")
            if d.new_lines:
                for nl in d.new_lines[:3]:
                    lines.append(f"       + {nl.strip()[:80]}")
            lines.append("")

    # ── Raio-X de Privilégios ──
    pr = result.privilege_report
    if pr:
        lines.append("-" * 64)
        lines.append("  RAIO-X DE PRIVILEGIOS")
        lines.append("")

        def priv_line(label, active, reasons):
            status = "SIM" if active else "NAO"
            icon = "[!!]" if active else "[OK]"
            lines.append(f"   {icon} {label}: {status}")
            if active and reasons:
                for r in reasons[:5]:
                    lines.append(f"       -> {r}")

        priv_line("Acesso a Rede", pr.needs_network, pr.network_reasons)
        priv_line("Sistema de Arquivos", pr.needs_filesystem, pr.filesystem_reasons)
        priv_line("Variaveis de Ambiente", pr.needs_env_vars, pr.env_var_reasons)
        priv_line("Execucao de Comandos", pr.needs_exec, pr.exec_reasons)
        priv_line("Banco de Dados", pr.needs_database, pr.database_reasons)
        lines.append("")

    # ── Veredito ──
    lines.append("=" * 64)
    vl = verdict_labels.get(result.verdict, '?')
    lines.append(f"  {vl} VEREDITO: {result.verdict}")
    lines.append("")

    if result.verdict == "APROVADA":
        lines.append("  O scanner nao encontrou padroes maliciosos conhecidos.")
        lines.append("  Recomenda-se revisao manual do SKILL.md e scripts.")
    elif result.verdict == "REQUER MODIFICACOES":
        lines.append("  Foram encontrados padroes que requerem atencao.")
        lines.append("  Revise os findings antes de instalar esta skill.")
    else:
        lines.append("  PADROES CRITICOS DETECTADOS. NAO INSTALE ESTA SKILL.")
        lines.append("  Revise manualmente todos os findings antes de qualquer acao.")

    lines.append("")
    lines.append("  NOTA: Este scanner detecta padroes CONHECIDOS. Uma skill")
    lines.append("  sofisticada pode usar tecnicas de evasao nao cobertas.")
    lines.append("  Sempre faca revisao manual alem do scan automatizado.")
    lines.append("=" * 64)

    return "\n".join(lines)


def format_json(result: ScanResult) -> str:
    """Formata o resultado em JSON."""
    pr = result.privilege_report
    data = {
        "scanner_version": result.scanner_version,
        "skill_name": result.skill_name,
        "skill_path": result.skill_path,
        "files_scanned": result.files_scanned,
        "total_lines_scanned": result.total_lines_scanned,
        "risk_level": result.risk_level,
        "verdict": result.verdict,
        "summary": {
            "critical": result.critical_count,
            "high": result.high_count,
            "medium": result.medium_count,
            "low": result.low_count,
            "entropy_suspicious": len(result.entropy_findings),
            "invisible_chars": len(result.invisible_chars),
            "coherence_warnings": len(result.coherence_warnings),
            "diff_findings": len(result.diff_findings),
        },
        "findings": [
            {
                "severity": f.severity,
                "category": f.category,
                "description": f.description,
                "file": f.file,
                "line": f.line,
                "code_snippet": f.code_snippet,
            }
            for f in result.findings
        ],
        "entropy_findings": [
            {
                "file": e.file,
                "line": e.line,
                "entropy": e.entropy,
                "length": e.length,
                "sample": e.suspicious_string,
            }
            for e in result.entropy_findings
        ],
        "invisible_chars": [
            {
                "file": ic.file,
                "line": ic.line,
                "char_name": ic.char_name,
                "char_code": ic.char_code,
                "context": ic.context,
            }
            for ic in result.invisible_chars
        ],
        "coherence_warnings": result.coherence_warnings,
        "privileges": {
            "network": {"active": pr.needs_network, "reasons": pr.network_reasons} if pr else {},
            "filesystem": {"active": pr.needs_filesystem, "reasons": pr.filesystem_reasons} if pr else {},
            "env_vars": {"active": pr.needs_env_vars, "reasons": pr.env_var_reasons} if pr else {},
            "execution": {"active": pr.needs_exec, "reasons": pr.exec_reasons} if pr else {},
            "database": {"active": pr.needs_database, "reasons": pr.database_reasons} if pr else {},
        },
        "diff_findings": [
            {
                "file": d.file,
                "change_type": d.change_type,
                "description": d.description,
                "severity": d.severity,
            }
            for d in result.diff_findings
        ],
    }
    return json.dumps(data, indent=2, ensure_ascii=False)


# ══════════════════════════════════════════════════════════════
# CLI
# ══════════════════════════════════════════════════════════════

def main():
    parser = argparse.ArgumentParser(
        description="Security Sentinel v2.0 — Scanner de Risco para Skills de IA",
        formatter_class=argparse.RawDescriptionHelpFormatter,
        epilog="""
Exemplos:
  python risk_scanner.py ./minha-skill
  python risk_scanner.py ./minha-skill --verbose
  python risk_scanner.py ./minha-skill --json
  python risk_scanner.py ./minha-skill --diff ./minha-skill-v1
  python risk_scanner.py ./minha-skill --json > report.json
        """,
    )
    parser.add_argument("skill_path", help="Caminho para o diretorio da skill")
    parser.add_argument("--json", action="store_true", help="Output em formato JSON")
    parser.add_argument("--verbose", "-v", action="store_true", help="Mostrar detalhes durante o scan")
    parser.add_argument("--diff", metavar="OLD_PATH", help="Caminho da versao anterior para analise diferencial")

    args = parser.parse_args()

    result = scan_skill(args.skill_path, verbose=args.verbose, diff_path=args.diff)

    if args.json:
        print(format_json(result))
    else:
        print(format_report(result))

    # Exit code baseado no risco
    if result.risk_level == "CRITICO":
        sys.exit(2)
    elif result.risk_level in ("ALTO", "MEDIO"):
        sys.exit(1)
    else:
        sys.exit(0)


if __name__ == "__main__":
    main()
