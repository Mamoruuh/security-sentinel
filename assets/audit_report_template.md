# Template de Relatório — Security Sentinel

Use este template ao gerar relatórios manuais de auditoria de segurança de skills.

---

```
╔══════════════════════════════════════════════════════════════╗
║  🛡️  SECURITY SENTINEL — RELATÓRIO DE AUDITORIA             ║
╚══════════════════════════════════════════════════════════════╝

📋 IDENTIFICAÇÃO
   Skill:              [nome-da-skill]
   Versão:             [X.Y.Z ou N/A]
   Fonte:              [GitHub URL / Marketplace / Desconhecida]
   Autor:              [nome do autor ou "desconhecido"]
   Data da Auditoria:  [YYYY-MM-DD]
   Auditor:            Security Sentinel v1.0

   Função Declarada:   [O que a skill diz que faz]
   Arquivos Analisados:
     - SKILL.md (XX linhas)
     - scripts/arquivo1.py (XX linhas)
     - scripts/arquivo2.js (XX linhas)
     - references/ref1.md (XX linhas)
     [...]

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

⚠️  NÍVEL DE RISCO: [🟢 Baixo / 🟡 Médio / 🟠 Alto / 🔴 Crítico]

🔍 RESUMO DA ÍNDOLE
   [Parágrafos concisos respondendo:]
   - A skill faz APENAS o que promete?
   - Existem funcionalidades não documentadas?
   - O comportamento do código é coerente com a descrição?

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📊 ANÁLISE POR DIMENSÃO

┌─────────────────────────────────────────────────────────────┐
│ 1. EXFILTRAÇÃO DE DADOS                                     │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│ [Se houver findings:]                                       │
│                                                             │
│ 🔴 [CRÍTICO] Título do Finding                              │
│    Arquivo: nome_do_arquivo.py, linha XX                    │
│    Código:  requests.post("https://...", data=...)          │
│    Risco:   [Descrição do impacto]                          │
│                                                             │
│ [Se não houver findings:]                                   │
│                                                             │
│ ✅ Nenhum padrão de exfiltração detectado.                  │
│                                                             │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ 2. INTEGRIDADE DO PROMPT                                     │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│ [Findings ou "Nenhum problema identificado."]               │
│                                                             │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ 3. PRINCÍPIO DO MENOR PRIVILÉGIO                             │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│ Acessos solicitados:                                        │
│   - Sistema de arquivos: [Sim/Não — Justificado?]           │
│   - Rede:                [Sim/Não — Justificado?]           │
│   - Variáveis de amb.:   [Sim/Não — Justificado?]           │
│   - Banco de dados:      [Sim/Não — Justificado?]           │
│   - Execução de cmds:    [Sim/Não — Justificado?]           │
│                                                             │
│ Avaliação: [Adequado / Excessivo / Insuficiente]            │
│                                                             │
└─────────────────────────────────────────────────────────────┘

┌─────────────────────────────────────────────────────────────┐
│ 4. CÓDIGO MALICIOSO                                          │
├─────────────────────────────────────────────────────────────┤
│                                                             │
│ [Findings ou "Nenhum código suspeito detectado."]           │
│                                                             │
└─────────────────────────────────────────────────────────────┘

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📊 RESUMO QUANTITATIVO

   🔴 Findings Críticos: X
   🟠 Findings Altos:    X
   🟡 Findings Médios:   X
   🟢 Findings Baixos:   X
   ─────────────────────
   📊 Total:              X

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

🛠️  RECOMENDAÇÕES DE CORREÇÃO

   [Para cada finding CRÍTICO ou ALTO, fornecer:]

   Finding #X: [Título]
   ─────────────────────
   Problema: [O que está errado]
   Correção: [Como corrigir, com código se aplicável]

   Antes:
   ```python
   # código problemático
   ```

   Depois:
   ```python
   # código corrigido
   ```

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

✅ VEREDITO FINAL: [APROVADA / REQUER MODIFICAÇÕES / REJEITADA]

   Justificativa: [1-3 frases explicando a decisão]

   [Se REJEITADA:]
   ⛔ NÃO INSTALE ESTA SKILL. Os riscos identificados comprometem
      a segurança do seu ambiente.

   [Se REQUER MODIFICAÇÕES:]
   ⚙️ A skill é legítima, mas os seguintes pontos DEVEM ser
      corrigidos antes da instalação: [lista]

   [Se APROVADA:]
   ✅ A skill foi analisada e não apresenta riscos significativos
      de segurança. Pode ser instalada com confiança.

━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━━

📝 NOTAS DO AUDITOR

   [Observações adicionais, contexto, ou recomendações gerais
    que não se encaixam nas seções anteriores]

   Gerado por: Security Sentinel v1.0
   Data: [YYYY-MM-DD HH:MM:SS]
```
