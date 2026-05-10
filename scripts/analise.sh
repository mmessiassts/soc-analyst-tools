#!/bin/bash

echo "=============================="
echo "  RELATÓRIO DE LOG - APACHE  "
echo "=============================="
echo ""

LOG="/var/log/apache2/access.log"
LIMITE_404=10

echo "[*] Total de requisições:"
wc -l $LOG

echo ""
echo "[*] Requisições por status:"
awk '{print $9}' $LOG | sort | uniq -c | sort -rn

echo ""
echo "[*] IPs que mais acessaram:"
awk '{print $1}' $LOG | sort | uniq -c | sort -rn | head -5

echo ""
echo "[*] Últimos erros 404:"
grep " 404 " $LOG | tail -5

echo ""
echo "=============================="
echo "  ANÁLISE DE ANOMALIAS       "
echo "=============================="

# Contar total de 404
TOTAL_404=$(grep -c " 404 " $LOG)
echo "[*] Total de erros 404: $TOTAL_404"

if [ $TOTAL_404 -gt $LIMITE_404 ]; then
    echo "[⚠️  ALERTA] Muitos erros 404 — possível scan de diretórios!"
else
    echo "[✓] Erros 404 dentro do normal"
fi

# Verificar IPs externos (não localhost)
IPS_EXTERNOS=$(awk '{print $1}' $LOG | grep -v "127.0.0.1" | grep -v "::1" | sort -u)
if [ -n "$IPS_EXTERNOS" ]; then
    echo "[⚠️  ALERTA] IPs externos detectados:"
    echo "$IPS_EXTERNOS"
else
    echo "[✓] Apenas acessos locais"
fi

echo ""
echo "Análise concluída em: $(date)"#!/bin/bash

echo "=============================="
echo "   RELATÓRIO DE LOG - APACHE  "
echo "=============================="
echo ""

echo "[*] Total de requisições:"
wc -l /var/log/apache2/access.log

echo ""
echo "[*] Requisições por status:"
awk '{print $9}' /var/log/apache2/access.log | sort | uniq -c | sort -rn

echo ""
echo "[*] IPs que mais acessaram:"
awk '{print $1}' /var/log/apache2/access.log | sort | uniq -c | sort -rn | head -5

echo ""
echo "[*] Últimos erros 404:"
grep " 404 " /var/log/apache2/access.log | tail -5

echo ""
echo "Análise concluída em: $(date)"
