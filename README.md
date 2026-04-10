<div align="center">

# 🛡️ Security Sentinel (AI Agent Skill)

**The Pre-Installation Security Auditor for AI Agent Skills**

[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
[![Python 3.8+](https://img.shields.io/badge/python-3.8+-blue.svg)](https://www.python.org/downloads/)
[![Version](https://img.shields.io/badge/version-2.0.0-orange.svg)](#)
<br>
[![Claude Code](https://img.shields.io/badge/Claude_Code-Compatible-6B5B95.svg)](#)
[![Google Antigravity](https://img.shields.io/badge/Antigravity-Compatible-4285F4.svg)](#)
[![Cursor](https://img.shields.io/badge/Cursor-Compatible-000000.svg)](#)

*Don't trust blind code. Scan before you install.*

</div>

---

## 🎯 The Problem

The AI skills ecosystem is incredibly powerful but inherently open. Anyone can publish a skill that will run with elevated privileges inside your environment. 
A malicious skill could silently steal your API keys, exfiltrate sensitive data, hijack your agent's sessions (Prompt Injection), or install persistent backdoors—all while pretending to perform a legitimate function like formatting text or fetching weather data.

## 💡 The Solution

**Security Sentinel** acts as your local forensic gatekeeper. It thoroughly analyzes source code, system prompts, and third-party configurations **BEFORE** they get a chance to enter your operational environment.

### Core Capabilities

| 🔍 Feature | 📜 Description |
|---|---|
| **60+ Detection Patterns** | Powerful Regex patterns targeting exfiltration, arbitrary code execution, supply chain risks, and persistence mechanisms. |
| **Shannon Entropy Analysis** | Detects obfuscated payloads and hidden malware by measuring the mathematical "disorder" in suspicious strings. |
| **Invisible Unicode Detection** | Hunts down over 30+ invisible characters known to be used for prompt smuggling and session hijacking. |
| **Privilege X-Ray** | Maps out an exact breakdown of requested access paths: network, filesystem, environment variables, system execution, and databases. |
| **Coherence Analysis** | Uses deep behavioral heuristics to verify if the actual code execution matches what the skill claims to do in its description. |
| **Differential Analysis** | Compares two versions of the same skill to surgically highlight dangerous changes in updates. |
| **Reputation OSINT** | Generates a dynamic Trust Score (0-100) based on age, GitHub popularity, contributor activity, and author profiling. |
| **Skill Isolator Sandbox** | Securely downloads skills directly from GitHub to a temporary sandboxed directory without executing any code. |

---

## 📦 Installation

To install Security Sentinel as a skill perfectly integrated into your AI Agent (like Claude Code, Antigravity or Cursor), use the universal `skills` manager:

```bash
npx skills add https://github.com/Mamoruuh/security-sentinel
```

---

## 🚀 Quick Start

No external dependencies are required. Security Sentinel is built perfectly to run using the Python 3.8+ standard library.

### 1. Check Repository Reputation
Before touching any code, check who built it:
```bash
python scripts/reputation_checker.py https://github.com/user/skill
```

### 2. Isolate and Scan Safely
Download a GitHub skill directly into a temporary sandbox and run the risk scanner:
```bash
python scripts/skill_isolator.py https://github.com/user/skill --scan --verbose
```

### 3. Scan Local Directories
If you already have a skill directory downloaded manually:
```bash
python scripts/risk_scanner.py ./my-skill --verbose
```

> **Tip:** You can output any scan natively to JSON by appending `--json` to the command line, making it perfect to integrate into CI/CD pipelines.

---

## 🛡️ Risk & Exit Codes

Security Sentinel has strict exit codes designed for easy automated integration:

- `0` : **Low Risk** — APPROVED. No known malicious patterns detected.
- `1` : **Medium/High Risk** — REQUIRES MODIFICATIONS. Found suspicious code or requested privileges that contradict the skill's purpose.
- `2` : **Critical Risk** — REJECTED. Confirmed prompt smuggling, critical file exfiltration, or immediate danger. Do not install.

---

## 📁 Repository Structure

```text
security-sentinel/
├── SKILL.md                              # Core instructions (6 dimensional analysis)
├── README.md                             # You are here
├── LICENSE                               # MIT License
├── scripts/
│   ├── risk_scanner.py                   # The core multi-dimensional scanner
│   ├── skill_isolator.py                 # Secure sandbox downloader
│   └── reputation_checker.py             # OSINT GitHub profiler
└── references/
    ├── threat_patterns.md                # Extensive Threat catalog
    └── safe_practices.md                 # Secure authoring guidelines
```

## 🤝 Contributing

Contributions are more than welcome! If you discover a new attack pattern, evasion technique, or missing security feature, please open an issue or submit a Pull Request. Security is a community effort.

## ⚠️ Disclaimer

This tool detects **known** patterns and leverages heuristic metrics to identify bad actors. Highly sophisticated adversaries may still use evasion techniques not yet covered by static or entropy analysis. It is highly recommended to always perform manual reviews of any critical alerts identified by the system.

---
<div align="center">
<i>Built to secure the agents of tomorrow.</i>
</div>
