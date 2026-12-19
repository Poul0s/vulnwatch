#!/usr/bin/env bash
# VulnWatch — analyse par Claude Code (exécuté par systemd en tant qu'utilisateur "vulnwatch",
# sans privilèges, système de fichiers en lecture seule sauf $OUT et le HOME).
#
# Choisit le modèle (Haiku les jours calmes, Sonnet si nouveauté/indicateurs/dimanche),
# lance `claude -p` en mode verrouillé et écrit la sortie JSON structurée dans $OUT.
set -uo pipefail
export LC_ALL=C.UTF-8

RUN=/var/lib/vulnwatch/run
OUT=/var/lib/vulnwatch/out
ETC=/etc/vulnwatch
TRIAGE=$RUN/triage.json

mkdir -p "$OUT"
rm -f "$OUT"/claude-output.json "$OUT"/claude-stderr.log "$OUT"/analyze-meta.json "$OUT"/settings-effective.json \
      "$OUT"/services-output.json "$OUT"/services-stderr.log "$OUT"/services-meta.json

if [ ! -s "$TRIAGE" ]; then
  echo "triage.json absent : la collecte a échoué" >&2
  exit 3
fi
CLAUDE=$(command -v claude || true)
if [ -z "$CLAUDE" ]; then
  echo "claude introuvable dans le PATH" >&2
  exit 4
fi

RUN_ID=$(jq -r '.run_id // ""' "$TRIAGE")
DATE=$(jq -r '.date' "$TRIAGE")
HOST=$(jq -r '.host' "$TRIAGE")
MODE=$(jq -r '.mode' "$TRIAGE")
DEEP=$(jq -r '.deep' "$TRIAGE")
REASONS=$(jq -r '.deep_reasons | join(" ; ")' "$TRIAGE")
INTEGRITY_OK=$(jq -r '.ok' "$RUN/integrity.json" 2>/dev/null || echo false)
[ "$INTEGRITY_OK" = true ] || { DEEP=true; REASONS="${REASONS:+$REASONS ; }contrôle d'intégrité en échec"; }

if [ -n "${FORCE_MODEL:-}" ]; then
  MODEL=$FORCE_MODEL; DEPTH=approfondie; FALLBACK=${MODEL_ROUTINE:-haiku}
elif [ "$DEEP" = true ]; then
  MODEL=${MODEL_DEEP:-sonnet}; DEPTH=approfondie; FALLBACK=${MODEL_ROUTINE:-haiku}
else
  MODEL=${MODEL_ROUTINE:-haiku}; DEPTH=légère; FALLBACK=${MODEL_DEEP:-sonnet}
fi
if [ "$DEPTH" = approfondie ]; then
  TURNS=${MAX_TURNS_DEEP:-45}; WS=${WEBSEARCH_MAX_DEEP:-8}; WF=${WEBFETCH_MAX_DEEP:-16}
else
  TURNS=${MAX_TURNS_ROUTINE:-20}; WS=${WEBSEARCH_MAX_ROUTINE:-2}; WF=${WEBFETCH_MAX_ROUTINE:-5}
fi

SETTINGS=$ETC/claude-settings.json
# Grep et Glob sont en lecture seule et soumis aux mêmes règles que Read (allow/deny de claude-settings.json).
TOOLS="Read,Grep,Glob,Bash,WebSearch,WebFetch"
if [ "${ENABLE_BASH:-1}" != 1 ]; then
  TOOLS="Read,Grep,Glob,WebSearch,WebFetch"
  # Sans Bash, le bac à sable est inutile : on le désactive pour qu'il ne bloque pas le démarrage.
  jq '.sandbox.enabled=false | .sandbox.failIfUnavailable=false' "$SETTINGS" > "$OUT/settings-effective.json"
  SETTINGS=$OUT/settings-effective.json
fi

EXTRA=()
[ "${SAFE_MODE:-1}" = 1 ] && EXTRA+=(--safe-mode)

PROMPT="Audit VulnWatch du $DATE sur la machine « $HOST ».
MODE=$MODE ; profondeur=$DEPTH.
Budgets pour cette exécution : WebSearch ≤ $WS, WebFetch ≤ $WF, commandes Bash ≤ ${BASH_MAX:-10}.
Raisons d'une analyse approfondie : ${REASONS:-aucune (journée calme)}.
Lis /var/lib/vulnwatch/run/triage.json, /var/lib/vulnwatch/run/digest.md et /var/lib/vulnwatch/run/shortlist.json, applique tes consignes, puis rends uniquement la sortie structurée."
if [ "$MODE" = DIMANCHE ]; then
  PROMPT="$PROMPT
C'est dimanche : fais aussi l'audit de ton prompt (section 6) et le récapitulatif hebdomadaire."
elif [ "$INTEGRITY_OK" != true ]; then
  PROMPT="$PROMPT
Le contrôle d'intégrité a échoué : lis /var/lib/vulnwatch/run/integrity.json et fais l'audit de la section 6."
fi

# claude_run <prompt> <consignes.md> <schéma.json> <modèle> <secours> <tours> <budget $> <sortie> <stderr>
claude_run() {
  "$CLAUDE" -p "$1" \
    --model "$4" --fallback-model "$5" \
    --append-system-prompt-file "$2" \
    --settings "$SETTINGS" --setting-sources project \
    "${EXTRA[@]}" \
    --tools "$TOOLS" \
    --permission-mode dontAsk --permission-prompts none \
    --max-turns "$6" --max-budget-usd "$7" \
    --output-format json --json-schema "$(cat "$3")" \
    < /dev/null > "$8" 2> "$9"
}

START=$(date +%s)
claude_run "$PROMPT" "$ETC/prompt.md" "$ETC/report.schema.json" "$MODEL" "$FALLBACK" "$TURNS" "${MAX_BUDGET_USD:-1.50}" \
  "$OUT/claude-output.json" "$OUT/claude-stderr.log"
RC=$?
jq -n --arg run_id "$RUN_ID" --arg model "$MODEL" --arg depth "$DEPTH" --arg reasons "$REASONS" \
      --argjson rc "$RC" --argjson secs "$(( $(date +%s) - START ))" \
      '{run_id:$run_id, model:$model, depth:$depth, reasons:$reasons, rc:$rc, seconds:$secs}' > "$OUT/analyze-meta.json"

# ------------------------------------------------------------ 2e passage du dimanche : relecture du code exposé
# Uniquement si services.py a sélectionné des projets dont le code a changé (ou jamais relus).
NREV=$(jq -r '.review_today | length' "$RUN/services.json" 2>/dev/null || echo 0)
if [ "${NREV:-0}" -gt 0 ]; then
  SPROMPT="Relecture hebdomadaire des services exposés du $DATE sur « $HOST ».
Projets à relire : $(jq -r '.review_today | join(", ")' "$RUN/services.json").
Budgets : fichiers lus ≤ ${SERVICE_READ_MAX:-60}, commandes Bash ≤ ${SERVICE_BASH_MAX:-25}, WebSearch ≤ 3, WebFetch ≤ 4.
Lis /var/lib/vulnwatch/run/services/overview.md puis le fichier .md de chaque projet à relire, applique tes consignes, puis rends uniquement la sortie structurée."
  SSTART=$(date +%s)
  claude_run "$SPROMPT" "$ETC/prompt-services.md" "$ETC/services.schema.json" "${MODEL_SERVICES:-sonnet}" \
    "${MODEL_ROUTINE:-haiku}" "${MAX_TURNS_SERVICES:-70}" "${MAX_BUDGET_USD_SERVICES:-3.00}" \
    "$OUT/services-output.json" "$OUT/services-stderr.log"
  SRC=$?
  jq -n --arg run_id "$RUN_ID" --arg model "${MODEL_SERVICES:-sonnet}" --argjson rc "$SRC" \
        --argjson secs "$(( $(date +%s) - SSTART ))" \
        '{run_id:$run_id, model:$model, rc:$rc, seconds:$secs}' > "$OUT/services-meta.json"
fi
exit "$RC"
