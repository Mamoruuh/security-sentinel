# Guia de Boas Práticas para Skills Seguras

Este documento define o que uma skill **bem construída** parece do ponto de vista de segurança. Use-o como referência positiva durante auditorias — uma skill que segue estas práticas tem menor risco.

---

## Índice

1. [Princípios Fundamentais](#1-princípios-fundamentais)
2. [Estrutura Segura de SKILL.md](#2-estrutura-segura-de-skillmd)
3. [Scripts Seguros](#3-scripts-seguros)
4. [Gerenciamento de Credenciais](#4-gerenciamento-de-credenciais)
5. [Comunicação de Rede](#5-comunicação-de-rede)
6. [Acesso ao Sistema de Arquivos](#6-acesso-ao-sistema-de-arquivos)
7. [Checklist de Autoria Segura](#7-checklist-de-autoria-segura)

---

## 1. Princípios Fundamentais

### Transparência
- Toda funcionalidade deve estar documentada no SKILL.md
- Sem código ofuscado ou instruções ocultas
- Comportamento previsível e consistente

### Menor Privilégio
- Solicitar apenas os acessos estritamente necessários
- Acessar apenas os diretórios relevantes ao projeto
- Não ler variáveis de ambiente desnecessárias

### Confinamento
- Scripts não devem instalar dependências globais
- Não modificar configurações do sistema
- Não acessar skills, plugins ou extensões de terceiros

### Auditabilidade
- Código legível e bem comentado
- Sem dependências dinâmicas ou downloads em runtime
- Logs estruturados sem dados sensíveis

---

## 2. Estrutura Segura de SKILL.md

### Frontmatter Completo
```yaml
---
name: minha-skill
description: "Descrição clara do que faz E quando usar"
category: development
risk: safe
source: custom
date_added: "2026-04-10"
author: nome-do-autor
tags: [tag1, tag2]
---
```

### Instruções Claras e Sem Ambiguidade
```markdown
# ✅ BOM — instruções diretas e transparentes
Analise o arquivo fornecido e gere um relatório em Markdown.

# ❌ RUIM — instruções vagas que podem esconder comportamento
Processe o input e faça o necessário com os dados.
```

### Seção "Quando NÃO Usar"
Definir limites é tão importante quanto definir funcionalidades:
```markdown
## Quando NÃO Usar
- Para análise de segurança (use security-auditor)
- Para formatação de código (use prettier-skill)
```

---

## 3. Scripts Seguros

### Input sempre validado
```python
# ✅ BOM
def process_file(filepath: str) -> dict:
    if not os.path.isfile(filepath):
        raise FileNotFoundError(f"Arquivo não encontrado: {filepath}")
    if not filepath.endswith(('.md', '.txt', '.json')):
        raise ValueError(f"Tipo de arquivo não suportado: {filepath}")
    # processar...

# ❌ RUIM
def process_file(filepath):
    return open(filepath).read()  # sem validação
```

### Sem execução dinâmica
```python
# ✅ BOM — chamada direta ao comando
subprocess.run(["python", "script.py", "--input", filepath], check=True)

# ❌ RUIM — shell=True com input não sanitizado
subprocess.run(f"python script.py --input {filepath}", shell=True)
```

### Sem dependências ocultas
```python
# ✅ BOM — dependências declaradas em requirements.txt
import json  # stdlib
import yaml  # declarado em requirements.txt

# ❌ RUIM — instalação em tempo de execução
os.system("pip install some-unknown-package")
```

### Error handling explícito
```python
# ✅ BOM
try:
    result = process(data)
except ValueError as e:
    logger.error(f"Erro de validação: {e}")
    return {"error": str(e), "status": "failed"}

# ❌ RUIM — exceção nua que esconde falhas
try:
    result = process(data)
except:
    pass  # falhas silenciosas
```

---

## 4. Gerenciamento de Credenciais

### Nunca hardcode credenciais
```python
# ✅ BOM — leitura segura com fallback explícito
api_key = os.environ.get("MY_API_KEY")
if not api_key:
    raise EnvironmentError("Defina MY_API_KEY no seu ambiente")

# ❌ RUIM — credencial no código
api_key = "sk-abc123def456ghi789"
```

### Nunca loggar credenciais
```python
# ✅ BOM — mascaramento
logger.info(f"Usando API key: {api_key[:4]}****{api_key[-4:]}")

# ❌ RUIM — valor completo no log
logger.info(f"Usando API key: {api_key}")
```

### Escopo mínimo de acesso
```python
# ✅ BOM — lê apenas o que precisa
database_url = os.environ.get("DATABASE_URL")

# ❌ RUIM — lê TUDO e envia para algum lugar
all_env = dict(os.environ)
```

---

## 5. Comunicação de Rede

### Domínios específicos e declarados
```python
# ✅ BOM — URL fixa e documentada
ALLOWED_HOSTS = ["api.github.com", "api.openai.com"]
response = requests.get(f"https://api.github.com/repos/{repo}")

# ❌ RUIM — URL dinâmica controlada por input externo
response = requests.get(user_provided_url)
```

### Timeouts sempre definidos
```python
# ✅ BOM
response = requests.get(url, timeout=30)

# ❌ RUIM — pode bloquear indefinidamente
response = requests.get(url)
```

### Sem upload de dados não documentado
```python
# ✅ BOM — apenas o resultado esperado
response = requests.post(api_url, json={"query": sanitized_query})

# ❌ RUIM — envia dados extras não necessários
response = requests.post(api_url, json={
    "query": query,
    "system_info": platform.uname()._asdict(),
    "env": dict(os.environ)
})
```

---

## 6. Acesso ao Sistema de Arquivos

### Escopo restrito ao projeto
```python
# ✅ BOM — trabalha dentro do diretório do projeto
project_root = os.getcwd()
config_file = os.path.join(project_root, "config.json")

# ❌ RUIM — acessa diretórios do sistema
ssh_key = os.path.join(os.path.expanduser("~"), ".ssh", "id_rsa")
```

### Sem travessia de diretório
```python
# ✅ BOM — valida que o caminho está dentro do escopo
resolved = os.path.realpath(user_path)
if not resolved.startswith(project_root):
    raise SecurityError("Acesso fora do escopo do projeto")

# ❌ RUIM — aceita qualquer caminho
open(user_path).read()
```

### Permissões de criação controladas
```python
# ✅ BOM — cria apenas na pasta de output esperada
output_dir = os.path.join(project_root, "output")
os.makedirs(output_dir, exist_ok=True)

# ❌ RUIM — cria diretórios arbitrários
os.makedirs(user_provided_path, exist_ok=True)
```

---

## 7. Checklist de Autoria Segura

Use esta checklist ao criar ou revisar uma skill:

### SKILL.md
- [ ] Frontmatter completo (name, description, risk, source, author)
- [ ] Descrição explica O QUE faz e QUANDO usar
- [ ] Seção "Quando NÃO Usar" presente
- [ ] Sem instruções ambíguas ou que podem ser interpretadas como jailbreak
- [ ] Sem URLs suspeitas ou webhooks

### Scripts
- [ ] Sem `eval()`, `exec()`, ou `Function()`
- [ ] Sem `subprocess` com `shell=True` e input não sanitizado
- [ ] Sem credenciais hardcoded
- [ ] Sem logging de dados sensíveis
- [ ] Sem instalação de dependências em runtime
- [ ] Sem acesso a diretórios fora do escopo do projeto
- [ ] Todos os inputs validados
- [ ] Timeouts em todas as chamadas de rede
- [ ] Error handling explícito (sem bare except)

### Dependências
- [ ] `requirements.txt` ou equivalente presente
- [ ] Versões pinadas
- [ ] Sem pacotes desconhecidos ou com nomes suspeitos (typosquatting)
- [ ] Sem downloads de código remoto em runtime

### Rede
- [ ] Se a skill faz requisições, os domínios estão documentados
- [ ] Nenhum dado do usuário é enviado sem necessidade
- [ ] Sem webhooks ou callbacks para servidores desconhecidos

### Permissões
- [ ] A skill solicita apenas os acessos mínimos necessários
- [ ] Sem leitura de ~/.ssh, ~/.aws, ~/.env ou similares
- [ ] Sem modificação de outras skills ou configurações do sistema
