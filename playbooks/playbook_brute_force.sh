#!/bin/bash

# ============================================
# PLAYBOOK — Brute Force + Comprometimento
# Baseado no incidente IR-2026-001
# ============================================

VERMELHO='\033[0;31m'
VERDE='\033[0;32m'
AMARELO='\033[1;33m'
RESET='\033[0m'

echo "============================================"
echo "  PLAYBOOK — BRUTE FORCE + COMPROMETIMENTO"
echo "============================================"
echo ""

IP_SUSPEITO="185.220.101.47"
USUARIO_BACKDOOR="backdoor"

# FASE 1 — DETECÇÃO
echo -e "${AMARELO}[ FASE 1 — DETECÇÃO ]${RESET}"
echo ""
echo "[*] Verificando tentativas de brute force..."
FALHAS=$(grep -c "4625" /tmp/windows_events.log 2>/dev/null || echo 0)
echo "    Tentativas falhas: $FALHAS"

COMPROMETIDO=$(grep "4624" /tmp/windows_events.log 2>/dev/null | grep -c "SUCCESS")
if [ "$COMPROMETIDO" -gt 0 ]; then
    echo -e "    ${VERMELHO}[!] LOGIN BEM-SUCEDIDO APÓS BRUTE FORCE!${RESET}"
fi
echo ""

# FASE 2 — CONTENÇÃO
echo -e "${AMARELO}[ FASE 2 — CONTENÇÃO ]${RESET}"
echo ""
echo "[*] Ações de contenção necessárias:"
echo "    1. Bloquear IP $IP_SUSPEITO no firewall"
echo "       Comando: iptables -I INPUT -s $IP_SUSPEITO -j DROP"
echo ""
echo "    2. Desabilitar usuário backdoor"
echo "       Comando Linux:  usermod -L $USUARIO_BACKDOOR"
echo "       Comando Windows: net user $USUARIO_BACKDOOR /active:no"
echo ""
echo "    3. Encerrar sessões ativas do atacante"
echo "       Comando: pkill -u $USUARIO_BACKDOOR"
echo ""

# Aplicar bloqueio real no Kali
echo "[*] Aplicando bloqueio do IP no firewall local..."
iptables -I INPUT -s $IP_SUSPEITO -j DROP 2>/dev/null && \
    echo -e "    ${VERDE}[✓] IP $IP_SUSPEITO bloqueado!${RESET}" || \
    echo "    [!] Verifique permissões do iptables"
echo ""

# FASE 3 — ERRADICAÇÃO
echo -e "${AMARELO}[ FASE 3 — ERRADICAÇÃO ]${RESET}"
echo ""
echo "[*] Checklist de erradicação:"
echo "    [ ] Remover usuário backdoor"
echo "    [ ] Verificar tarefas agendadas (crontab -l)"
echo "    [ ] Verificar chaves SSH não autorizadas (~/.ssh/authorized_keys)"
echo "    [ ] Verificar serviços instalados recentemente"
echo "    [ ] Aplicar patch na vulnerabilidade explorada"
echo "    [ ] Resetar senha do Administrator"
echo ""

# FASE 4 — EVIDÊNCIAS COLETADAS
echo -e "${AMARELO}[ FASE 4 — EVIDÊNCIAS ]${RESET}"
echo ""
echo "[*] IOCs documentados:"
echo "    IP atacante:    $IP_SUSPEITO (Tor Exit Node)"
echo "    Usuário criado: $USUARIO_BACKDOOR"
echo "    Event IDs:      4625, 4624, 4672, 4688, 4720, 4732, 5140, 1102"
echo "    Processos:      cmd.exe, whoami.exe, net.exe"
echo ""
echo "[*] MITRE ATT&CK mapeado:"
echo "    T1110.001 — Password Guessing"
echo "    T1078     — Valid Accounts"
echo "    T1059.003 — Windows Command Shell"
echo "    T1136.001 — Create Local Account"
echo "    T1070.001 — Clear Windows Event Logs"
echo ""

# RESUMO
echo "============================================"
echo "  RESUMO DO PLAYBOOK"
echo "============================================"
echo "Severidade:  P1 — CRÍTICO"
echo "IP bloqueado: $IP_SUSPEITO"
echo "Próximos passos: Executar checklist de erradicação"
echo "Responsável: Maurício"
echo "Data/Hora: $(date)"
