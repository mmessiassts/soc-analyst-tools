#!/bin/bash

# ============================================
# SOC Threat Detector v1.0
# Detecta ameaças baseado em regras
# ============================================

VERDE='\033[0;32m'
VERMELHO='\033[0;31m'
AMARELO='\033[1;33m'
RESET='\033[0m'

LOG_APACHE="/var/log/apache2/access.log"
LOG_WINDOWS="/tmp/windows_events.log"
ALERTAS=0

echo "============================================"
echo "  SOC THREAT DETECTOR v1.0"
echo "  $(date)"
echo "============================================"
echo ""

# ============================================
# REGRA 1 — Scan de diretórios
# ============================================
regra_scan_diretorios() {
    TOTAL=$(grep -c " 404 " $LOG_APACHE 2>/dev/null || echo 0)
    if [ "$TOTAL" -gt 5 ]; then
        echo -e "${VERMELHO}[ALERTA R1] SCAN DE DIRETÓRIOS${RESET}"
        echo "  Erros 404: $TOTAL"
        echo "  MITRE: T1595.002 — Vulnerability Scanning"
        echo "  IPs envolvidos:"
        grep " 404 " $LOG_APACHE | awk '{print $1}' | sort | uniq -c | sort -rn | head -5
        ALERTAS=$((ALERTAS+1))
    fi
}

# ============================================
# REGRA 2 — Webshell
# ============================================
regra_webshell() {
    RESULT=$(grep -iE "shell\.php|cmd\.php|c99|r57|wso\.php" $LOG_APACHE 2>/dev/null)
    if [ -n "$RESULT" ]; then
        echo -e "${VERMELHO}[ALERTA R2] TENTATIVA DE WEBSHELL${RESET}"
        echo "  MITRE: T1505.003 — Web Shell"
        echo "  Arquivos tentados:"
        echo "$RESULT" | awk '{print $7}' | sort -u
        ALERTAS=$((ALERTAS+1))
    fi
}

# ============================================
# REGRA 3 — Arquivo sensível
# ============================================
regra_arquivo_sensivel() {
    RESULT=$(grep -iE "\.env|wp-config|\.git|database\.yml|passwd" $LOG_APACHE 2>/dev/null)
    if [ -n "$RESULT" ]; then
        echo -e "${VERMELHO}[ALERTA R3] ACESSO A ARQUIVO SENSÍVEL${RESET}"
        echo "  MITRE: T1552.001 — Credentials in Files"
        echo "  Arquivos tentados:"
        echo "$RESULT" | awk '{print $7}' | sort -u
        ALERTAS=$((ALERTAS+1))
    fi
}

# ============================================
# REGRA 4 — Brute force Windows
# ============================================
regra_brute_force() {
    if [ -f "$LOG_WINDOWS" ]; then
        FALHAS=$(grep -c "4625" $LOG_WINDOWS 2>/dev/null || echo 0)
        if [ "$FALHAS" -gt 3 ]; then
            echo -e "${VERMELHO}[ALERTA R4] BRUTE FORCE DETECTADO${RESET}"
            echo "  Tentativas falhas: $FALHAS"
            echo "  MITRE: T1110.001 — Password Guessing"
            # Verificar se houve sucesso após falhas
            SUCESSO=$(grep "4624" $LOG_WINDOWS 2>/dev/null)
            if [ -n "$SUCESSO" ]; then
                echo -e "  ${VERMELHO}[CRÍTICO] Login bem-sucedido após brute force!${RESET}"
                echo "  $SUCESSO"
            fi
            ALERTAS=$((ALERTAS+1))
        fi
    fi
}

# ============================================
# REGRA 5 — Persistência Windows
# ============================================
regra_persistencia() {
    if [ -f "$LOG_WINDOWS" ]; then
        RESULT=$(grep -E "4720|4732|4698|7045" $LOG_WINDOWS 2>/dev/null)
        if [ -n "$RESULT" ]; then
            echo -e "${VERMELHO}[ALERTA R5] TENTATIVA DE PERSISTÊNCIA${RESET}"
            echo "  MITRE: T1136.001 — Create Local Account"
            echo "  Eventos:"
            echo "$RESULT"
            ALERTAS=$((ALERTAS+1))
        fi
    fi
}

# ============================================
# REGRA 6 — Cobertura de rastros
# ============================================
regra_cobertura_rastros() {
    if [ -f "$LOG_WINDOWS" ]; then
        RESULT=$(grep "1102" $LOG_WINDOWS 2>/dev/null)
        if [ -n "$RESULT" ]; then
            echo -e "${VERMELHO}[CRÍTICO R6] LOGS APAGADOS — COBERTURA DE RASTROS${RESET}"
            echo "  MITRE: T1070.001 — Clear Windows Event Logs"
            echo "  $RESULT"
            ALERTAS=$((ALERTAS+1))
        fi
    fi
}

# ============================================
# EXECUTAR TODAS AS REGRAS
# ============================================
echo "[ EXECUTANDO REGRAS DE DETECÇÃO ]"
echo ""

regra_scan_diretorios
echo ""
regra_webshell
echo ""
regra_arquivo_sensivel
echo ""
regra_brute_force
echo ""
regra_persistencia
echo ""
regra_cobertura_rastros
echo ""

# ============================================
# RESUMO FINAL
# ============================================
echo "============================================"
echo "  RESUMO"
echo "============================================"
if [ "$ALERTAS" -gt 0 ]; then
    echo -e "${VERMELHO}Total de alertas: $ALERTAS${RESET}"
    echo "Ação recomendada: Investigar imediatamente!"
else
    echo -e "${VERDE}Nenhuma ameaça detectada.${RESET}"
fi
echo "Scan concluído em: $(date)"
