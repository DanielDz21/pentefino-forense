#!/bin/bash
# Roteiro de demonstração: roda a ferramenta de ponta a ponta num contêiner
# descartável e guarda a saída de cada comando e os produtos em /out.
set -u
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq >/dev/null 2>&1
apt-get install -y -qq cron python3 unzip curl >/dev/null 2>&1
mkdir -p /srv/demo /out/terminal && cp -r /src/repo /srv/demo/repo && cd /srv/demo
cp /src/pentefino /usr/local/bin/pentefino
N=0
# cap <nome> <comando...>: grava "$ comando" e a saída em /out/terminal/NN-nome.txt
cap() {
  N=$((N+1)); local nome=$1; shift
  local arq; arq=$(printf '/out/terminal/%02d-%s.txt' "$N" "$nome")
  { echo "\$ $*"; bash -c "$*" 2>&1; echo "[código de saída: $?]"; } > "$arq"
  echo "== $arq ($(wc -l < "$arq") linhas)"
}

cap ajuda            "pentefino < /dev/null"
cap versao           "pentefino versao"
cap perfis           "pentefino perfis"
cap listar           "pentefino listar -so linux -perfil rapido"
cap chaves           "pentefino chaves -saida chaves/assinatura && pentefino chaves -cifragem -saida chaves/cifragem && ls -l chaves/*"

# 1. máquina limpa: linha de base
cap coleta-base      "pentefino coletar -caso BASE-2027 -responsavel 'Ana Souza' -perfil completo -saida coletas -analisar=false"
BASE=$(ls coletas/*BASE*.zip)
cap hashes-conhecidos "pentefino hashes -de $BASE -saida conhecidos.txt && head -5 conhecidos.txt"

# 2. o ataque (cenários inofensivos do laboratório)
sh repo/lab/linux/simular.sh --sim-estou-no-laboratorio > /out/terminal/simulacao.log 2>&1

# 3. quem não usa terminal: o assistente (respostas: 6 = não sei, nome, caso padrão)
cap assistente       "printf '6\nAna Souza\n\n' | pentefino assistente -saida assistente -sem-elevar -sem-abrir"

# 4. coleta do incidente, completa: linha de base, assinatura, regras da equipe e amostras
cap coleta-incidente "pentefino coletar -caso INC-2027-001 -responsavel 'Ana Souza' -obs 'Alerta do monitoramento: conexao de saida suspeita' -perfil completo -saida coletas -base $BASE -chave chaves/assinatura/pentefino_chave_privada.pem -regras repo/docs/exemplos/regras -amostras chaves/cifragem/pentefino_cifra_chave_publica.txt"
INC=$(ls coletas/*INC-2027-001*.zip | grep -v amostras)
DIR=${INC%.zip}
cap arquivos-gerados "ls -1 coletas/ && echo && ls -1 $DIR | head -40 && echo && ls -1 ${DIR}_analise"

# 5. integridade
cap verificar        "pentefino verificar -chave-publica chaves/assinatura/pentefino_chave_publica.pem $INC"
mkdir adulterada && (cd adulterada && unzip -q ../$INC) && A=$(ls -d adulterada/*) && echo 'intruso:x:0:0::/root:/bin/bash' >> $A/arquivos/etc/passwd && echo x > $A/plantado.txt
cap verificar-adulterada "pentefino verificar $A"

# 6. análise com controle de falso positivo e indicadores
printf '203.0.113.9   # C2 informado pela inteligência de ameaças\n' > iocs.txt
cap regras-equipe    "pentefino regras -validar repo/docs/exemplos/regras -testar $INC"
cap excecoes         "pentefino excecoes -validar repo/docs/exemplos/excecoes.yaml -testar $INC"
cap analisar         "pentefino analisar -saida analise-completa -base $BASE -ioc iocs.txt -regras repo/docs/exemplos/regras -excecoes repo/docs/exemplos/excecoes.yaml -hashes-bons conhecidos.txt $INC"

# 7. exportação e artefato solto
cap exportar         "pentefino exportar -formato timesketch,ecs,l2tcsv,bodyfile -saida exportacao $INC && ls -l exportacao && head -c 600 exportacao/*timesketch*.jsonl"

# 8. amostras
AM=$(ls coletas/*_amostras.zip.age)
cap amostras         "pentefino decifrar -chave chaves/cifragem/pentefino_cifra_chave_privada.txt -saida amostras-abertas $AM && unzip -l amostras-abertas/*.zip && unzip -p amostras-abertas/*.zip '*/amostras.json' | head -40"

# 9. disco montado: a raiz desta máquina lida como disco de outra
cap disco-montado    "pentefino coletar -caso INC-2027-002 -responsavel 'Ana Souza' -saida coletas -raiz / -host srv-arquivos01 2>&1 | grep -v 'ignorado: fora do perfil' | tail -45"
DISCO=$(ls coletas/*INC-2027-002*.zip)

# 10. várias máquinas
cap consolidar       "pentefino consolidar -saida consolidado $INC $DISCO"

# 11. central: recebe por HTTP, analisa, consolida, avisa
cat > hook.py <<'PY'
import http.server
class H(http.server.BaseHTTPRequestHandler):
    def do_POST(self):
        b = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        open("/srv/demo/avisos.jsonl", "ab").write(b + b"\n")
        self.send_response(200); self.end_headers()
    def log_message(self, *a): pass
http.server.HTTPServer(("127.0.0.1", 9000), H).serve_forever()
PY
python3 hook.py & HOOK=$!
TOKEN=$(pentefino central -novo-token); echo "$TOKEN matriz" > tokens.txt
pentefino central -pasta central -escutar 127.0.0.1:8443 -token-arquivo tokens.txt -painel \
  -chave-publica chaves/assinatura/pentefino_chave_publica.pem -regras repo/docs/exemplos/regras \
  -avisar http://127.0.0.1:9000/hook -avisar-campos -endereco-publico https://central.exemplo:8443 \
  -espera 3s -intervalo 2s > central.log 2>&1 & CENTRAL=$!
for i in $(seq 30); do curl -sf http://127.0.0.1:8443/saude >/dev/null && break; sleep 1; done
DEST="http://127.0.0.1:8443/receber/{arquivo}?token=$TOKEN"
cap central-envio    "pentefino enviar -http '$DEST' $INC | sed 's/token=[A-Za-z0-9_-]*/token=<token>/g'"
# segunda máquina: coleta assinada e enviada direto pelo coletor
pentefino coletar -caso INC-2027-003 -responsavel 'Ana Souza' -saida coletas -raiz / -host srv-banco01 -analisar=false -silencioso \
  -chave chaves/assinatura/pentefino_chave_privada.pem -enviar "$DEST" -enviar-http
# pacote sem assinatura: a central exige a da equipe
pentefino enviar -http "$DEST" "$DISCO" > /dev/null 2>&1
for i in $(seq 90); do [ "$(grep -c . central/estado.jsonl 2>/dev/null)" = 3 ] && [ -f central/saida/consolidado/consolidado.html ] && break; sleep 2; done
# a equipe conduz o caso pelo painel: estado, responsável e anotação (o autor é o rótulo do token)
anotar() { curl -s -o /dev/null -u "equipe:$TOKEN" --data-urlencode "acao=$1" --data-urlencode "valor=$2" http://127.0.0.1:8443/painel/casos/INC-2027-001/; }
anotar estado 'em análise'
anotar responsavel 'Ana Souza'
anotar anotacao 'Servidor isolado da rede às 10h40. Conta labpentefino bloqueada; falta conferir o agendamento do cron com a equipe de sistemas.'
kill $CENTRAL; wait $CENTRAL 2>/dev/null; kill $HOOK 2>/dev/null
sed -i "s/$TOKEN/<token>/g" central.log
cap central-log      "cat central.log"
cap central-pastas   "ls -1 central central/saida central/pacotes central/quarentena/* && cat central/quarentena/*/MOTIVO.txt"
cap central-aviso    "python3 -c \"
import json
for l in open('avisos.jsonl'):
    print(json.dumps(json.loads(l), ensure_ascii=False, indent=2)); print()
\""

# 12. contenção: com o pacote selado, bloqueia a conta criada pelo invasor; depois desfaz
cap conter           "pentefino conter -pacote $INC -bloquear-conta labpentefino -operador 'Ana Souza' -chave chaves/assinatura/pentefino_chave_privada.pem -sim && echo && pentefino conter -pacote $INC -estado"
cap conter-desfazer  "pentefino conter -pacote $INC -desfazer -operador 'Ana Souza' -chave chaves/assinatura/pentefino_chave_privada.pem -sim && echo && pentefino verificar -chave-publica chaves/assinatura/pentefino_chave_publica.pem ${INC%.zip}_contencao.jsonl"

# produtos
mkdir -p /out/produtos
cp ${INC%.zip}_contencao.jsonl /out/produtos/contencao.jsonl
cp -r ${DIR}_analise /out/produtos/analise-da-coleta
cp -r analise-completa /out/produtos/analise-completa
cp $DIR/coleta.log $DIR/cadeia_de_custodia.txt $DIR/manifesto.json $DIR/SHA256SUMS /out/produtos/
cp -r consolidado /out/produtos/consolidado
cp -r central/saida /out/produtos/central-saida
cp -r exportacao /out/produtos/exportacao
ls assistente > /out/produtos/assistente-arquivos.txt
chmod -R a+rwX /out
echo "FIM: $N capturas"
