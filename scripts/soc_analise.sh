#!/bin/bash

# ============================================
# SOC Log Analyzer v1.0
# Autor: Maurício
# Uso: ./soc_analise.sh [opções]
# ============================================

# ---- CORES para output bonito ----
VERDE='\033[0;32m'
VERMELHO='\033[0;31m'
AMARELO='\033[1;33m'
AZUL='\033[0;34m'
RESET='\033[0m'

# ---- CONFIGURAÇÕES ----
LIMITE_404=10
LIMITE_IP=20
DATA=$(date +%Y%m%d_%H%M%S)
SAIDA="/tmp/relatorio_$DATA.txt"

# ---- DETECTA O LOG AUTOMATICAMENTE ----
detectar_log() {
    if [ -f /var/log/apache2/access.log ]; then
        echo "/var/log/apache2/access.log"
    elif [ -f /var/log/httpd/access_log ]; then
        echo "/var/log/httpd/access_log"
    elif [ -f /var/log/nginx/access.log ]; then
        echo "/var/log/nginx/access.log"
    else
        echo ""
    fi
}

LOG=$(detectar_log)

# ---- VERIFICA SE ENCONTROU O LOG ----
if [ -z "$LOG" ]; then
    echo -e "${VERMELHO}[ERRO] Nenhum log encontrado!${RESET}"
    exit 1
fi

# ---- FUNÇÃO DE RELATÓRIO ----
gerar_relatorio() {
    echo "============================================"
    echo "  SOC LOG ANALYZER v1.0"
    echo "  Data: $(date)"
    echo "  Log: $LOG"
    echo "============================================"
    echo ""

    echo "[ ESTATÍSTICAS GERAIS ]"
    echo "Total de requisições: $(wc -l < $LOG)"
    echo ""

    echo "[ REQUISIÇÕES POR STATUS ]"
    awk '{print $9}' $LOG | sort | uniq -c | sort -rn
    echo ""

    echo "[ TOP 10 IPs ]"
    awk '{print $1}' $LOG | sort | uniq -c | sort -rn | head -10
    echo ""

    echo "[ TOP 10 RECURSOS ACESSADOS ]"
    awk '{print $7}' $LOG | sort | uniq -c | sort -rn | head -10
    echo ""

    echo "============================================"
    echo "  ANÁLISE DE ANOMALIAS"
    echo "============================================"

    # Verifica excesso de 404
    TOTAL_404=$(grep -c " 404 " $LOG 2>/dev/null || echo 0)
    echo "Total de erros 404: $TOTAL_404"
    if [ "$TOTAL_404" -gt "$LIMITE_404" ]; then
        echo "[ALERTA] Possível scan de diretórios!"
    else
        echo "[OK] Erros 404 normais"
    fi
    echo ""

    # Verifica IPs externos
    echo "[ IPs EXTERNOS DETECTADOS ]"
    IPS=$(awk '{print $1}' $LOG | grep -v "127.0.0.1" | grep -v "::1" | sort | uniq -c | sort -rn)
    if [ -n "$IPS" ]; then
        echo "[ALERTA] IPs externos:"
        echo "$IPS"
    else
        echo "[OK] Apenas acessos locais"
    fi
    echo ""

    # Verifica IPs com muitas requisições
    echo "[ IPs COM EXCESSO DE REQUISIÇÕES ]"
    awk '{print $1}' $LOG | sort | uniq -c | sort -rn | while read COUNT IP; do
        if [ "$COUNT" -gt "$LIMITE_IP" ]; then
            echo "[ALERTA] IP $IP fez $COUNT requisições!"
        fi
    done
    echo ""

    echo "Relatório salvo em: $SAIDA"
    echo "Análise concluída em: $(date)"
}

# ---- FUNÇÃO DE ALERTAS CRÍTICOS ----
detectar_criticos() {
    echo ""
    echo "============================================"
    echo "  ALERTAS CRÍTICOS"
    echo "============================================"

    # Webshells comuns
    WEBSHELLS="shell.php|cmd.php|c99.php|r57.php|wso.php|b374k.php"
    RESULT=$(grep -iE "$WEBSHELLS" $LOG)
    if [ -n "$RESULT" ]; then
        echo "[CRITICO] Tentativa de acesso a webshell!"
        echo "$RESULT" | awk '{print $7}' | sort -u
    fi

    # Arquivos sensíveis
    SENSIVEIS="\.env|config\.php|wp-config|database\.yml|\.git"
    RESULT=$(grep -iE "$SENSIVEIS" $LOG)
    if [ -n "$RESULT" ]; then
        echo "[CRITICO] Tentativa de acesso a arquivo sensível!"
        echo "$RESULT" | awk '{print $7}' | sort -u
    fi

    # SQL Injection básico
    SQLI="union|select|drop|insert|benchmark|sleep\("
    RESULT=$(grep -iE "$SQLI" $LOG)
    if [ -n "$RESULT" ]; then
        echo "[CRITICO] Possível SQL Injection detectado!"
        echo "$RESULT" | awk '{print $7}' | sort -u
    fi
}

# ---- EXECUTA E SALVA ----
detectar_criticos | tee $SAIDA
gerar_relatorio | tee -a $SAIDA

# ---- COLORIZA O OUTPUT ----
sed -i 's/\[ALERTA\]/\[⚠️  ALERTA\]/g' $SAIDA
sed -i 's/\[OK\]/\[✓ OK\]/g' $SAIDA

echo ""
echo -e "${VERDE}[✓] Relatório completo salvo em: $SAIDA${RESET}"


