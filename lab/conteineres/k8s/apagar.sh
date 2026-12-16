#!/bin/sh
# Apaga o cluster de laboratório.
# uso: apagar.sh <caminho do binário kind>
set -eu
"$1" delete cluster --name "${NOME:-pentefino-lab}"
