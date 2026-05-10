# SOC Analyst Tools

Scripts de detecção, análise de logs e resposta a incidentes
desenvolvidos durante treinamento prático de SOC Analyst.

## Estrutura
soc-analyst-tools/
├── scripts/
│   ├── analise.sh        # Análise básica de logs Apache
│   ├── soc_analise.sh    # Analisador profissional com anomalias
│   └── detector.sh       # Motor de regras com MITRE ATT&CK
├── playbooks/
│   └── playbook_brute_force.sh  # IR para brute force + comprometimento
└── reports/
└── relatorio_capstone.txt   # Relatório de incidente completo

## Scripts

### soc_analise.sh — Analisador Profissional
Analisa logs Apache/Nginx/httpd automaticamente.

**Funcionalidades:**
- Detecção automática do arquivo de log
- Estatísticas de requisições por status HTTP
- Top 10 IPs e recursos acessados
- Detecção de scan de diretórios
- Alerta de IPs externos
- Relatório salvo com timestamp

**Uso:**
```bash
chmod +x soc_analise.sh
./soc_analise.sh
```

---

### detector.sh — Motor de Regras
Detecta ameaças em logs Apache e Windows Event Logs.

**Regras implementadas:**

| Regra | Ameaça | MITRE |
|-------|--------|-------|
| R1 | Scan de diretórios | T1595.002 |
| R2 | Tentativa de webshell | T1505.003 |
| R3 | Acesso a arquivo sensível | T1552.001 |
| R4 | Brute force + comprometimento | T1110.001 |
| R5 | Persistência — conta/tarefa | T1136.001 |
| R6 | Logs apagados | T1070.001 |

**Uso:**
```bash
chmod +x detector.sh
./detector.sh
```

---

### playbook_brute_force.sh — Playbook de IR
Resposta estruturada para incidente de brute force.

**Fases implementadas:**
- Detecção automática de tentativas falhas
- Contenção — bloqueia IP via iptables
- Erradicação — checklist de limpeza
- Documentação de IOCs e MITRE ATT&CK

**Uso:**
```bash
chmod +x playbook_brute_force.sh
sudo ./playbook_brute_force.sh
```

---

## Capstone — Incidente Simulado

Investigação completa de ataque real simulado contra
servidor WordPress de e-commerce.

**Técnicas identificadas:**
- T1595.002 — Vulnerability Scanning
- T1505.003 — Web Shell
- T1552.001 — Credentials in Files
- T1110.001 — Password Guessing
- T1003.001 — LSASS Memory (mimikatz)
- T1136.001 — Create Local Account
- T1053.005 — Scheduled Task
- T1070.001 — Clear Windows Event Logs

## Ambiente

- OS: Kali Linux
- Shell: Bash/Zsh
- Servidor web: Apache2
- Ferramentas: awk, grep, iptables, ss, journalctl

