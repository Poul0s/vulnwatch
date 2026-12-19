#!/usr/bin/env bash
# VulnWatch — installation sur Debian 12/13 (à lancer en root depuis le dossier décompressé).
#
#   sudo ./install.sh               installation / mise à jour des fichiers
#   sudo ./install.sh --rebaseline  recalcule les empreintes après une modification VOLONTAIRE
#                                   du prompt, des réglages ou des scripts
set -euo pipefail
cd "$(dirname "$0")"
[ "$(id -u)" = 0 ] || { echo "À lancer en root (sudo)." >&2; exit 1; }

ETC=/etc/vulnwatch
LIB=/usr/local/lib/vulnwatch
BASE=/var/lib/vulnwatch
BASELINE=$ETC/baseline.sha256

rebaseline() {
  [ -f "$BASELINE" ] && chattr -i "$BASELINE" 2>/dev/null || true
  sha256sum "$ETC/prompt.md" "$ETC/report.schema.json" "$ETC/claude-settings.json" "$ETC/vulnwatch.conf" \
    "$ETC/prompt-services.md" "$ETC/services.schema.json" \
    "$LIB"/* /etc/systemd/system/vulnwatch.service /etc/systemd/system/vulnwatch.timer > "$BASELINE"
  chmod 0644 "$BASELINE"
  chattr +i "$BASELINE" 2>/dev/null || echo "⚠ chattr +i impossible (système de fichiers ?) : la référence reste modifiable par root."
  echo
  echo "Empreinte de référence du prompt (note-la HORS de la machine, ex. dans un gestionnaire de mots de passe) :"
  sha256sum "$ETC/prompt.md" | cut -d' ' -f1
}

if [ "${1:-}" = "--rebaseline" ]; then rebaseline; exit 0; fi

. /etc/os-release
echo "==> Debian détectée : ${PRETTY_NAME:-?}"

echo "==> Paquets"
apt-get update -qq
apt-get install -y -qq debsecan jq curl ca-certificates gnupg python3 bubblewrap socat e2fsprogs >/dev/null
# needrestart est facultatif (collect.sh s'en passe). Sur testing/sid, l'installer peut entraîner une
# transition en cours (ex. perl) : on ne l'installe que s'il ne met à jour ni ne retire aucun paquet.
if ! dpkg-query -W -f='${Status}' needrestart 2>/dev/null | grep -q 'install ok installed'; then
  NR_SIM=$(apt-get install -s needrestart 2>/dev/null || true)
  NR_UP=$(printf '%s\n' "$NR_SIM" | grep -cE '^(Inst [^ ]+ \[|Remv )' || true)
  if [ "$NR_UP" = 0 ] && printf '%s\n' "$NR_SIM" | grep -q '^Inst needrestart '; then
    apt-get install -y -qq needrestart >/dev/null
  else
    echo "⚠ needrestart non installé : il mettrait à jour ou retirerait $NR_UP autre(s) paquet(s)."
    echo "  Installe-le après ta prochaine mise à jour complète (apt full-upgrade)."
  fi
fi

echo "==> Claude Code (dépôt apt officiel signé, canal stable)"
if ! dpkg-query -W -f='${Status}' claude-code 2>/dev/null | grep -q 'install ok installed'; then
  install -d -m 0755 /etc/apt/keyrings
  curl -fsSL https://downloads.claude.ai/keys/claude-code.asc -o /etc/apt/keyrings/claude-code.asc
  if ! gpg --show-keys --with-colons /etc/apt/keyrings/claude-code.asc 2>/dev/null | grep -q '31DDDE24DDFAB679F42D7BD2BAA929FF1A7ECACE'; then
    echo "Empreinte de la clé de signature inattendue : arrêt." >&2; exit 1
  fi
  echo "deb [signed-by=/etc/apt/keyrings/claude-code.asc] https://downloads.claude.ai/claude-code/apt/stable stable main" \
    > /etc/apt/sources.list.d/claude-code.list
  apt-get update -qq
  apt-get install -y -qq claude-code >/dev/null
fi
claude --version || true

echo "==> Utilisateur et répertoires"
id vulnwatch >/dev/null 2>&1 || useradd --system --home-dir $BASE/home --shell /usr/sbin/nologin vulnwatch
install -d -o root      -g vulnwatch -m 0755 $BASE
install -d -o vulnwatch -g vulnwatch -m 0700 $BASE/home
install -d -o vulnwatch -g vulnwatch -m 0700 $BASE/out
install -d -o root      -g vulnwatch -m 0750 $BASE/run
install -d -o root      -g root      -m 0755 $BASE/work
install -d -o root      -g root      -m 0700 $BASE/state $BASE/snap $BASE/cache $BASE/reports

echo "==> Fichiers"
[ -f "$BASELINE" ] && chattr -i "$BASELINE" 2>/dev/null || true
install -d -o root -g vulnwatch -m 0750 $ETC
install -d -o root -g root -m 0755 $LIB
install -o root -g vulnwatch -m 0640 etc/prompt.md etc/report.schema.json etc/claude-settings.json \
  etc/prompt-services.md etc/services.schema.json $ETC/
[ -f $ETC/vulnwatch.conf ] || install -o root -g vulnwatch -m 0640 etc/vulnwatch.conf $ETC/
install -o root -g root -m 0755 lib/collect.sh lib/analyze.sh $LIB/
install -o root -g root -m 0644 lib/prioritize.py lib/integrity.py lib/post.py lib/services.py $LIB/
install -o root -g root -m 0644 systemd/vulnwatch.service systemd/vulnwatch.timer /etc/systemd/system/

if [ ! -f $ETC/claude.env ]; then
  install -o root -g root -m 0600 /dev/null $ETC/claude.env
  cat > $ETC/claude.env <<'EOF'
# Un seul des deux :
# Abonnement Pro/Max : jeton généré par `claude setup-token` (valable 1 an)
CLAUDE_CODE_OAUTH_TOKEN=
# OU clé API de la Claude Console (facturation à l'usage)
#ANTHROPIC_API_KEY=
EOF
fi
if [ ! -f $ETC/discord.env ]; then
  install -o root -g root -m 0600 /dev/null $ETC/discord.env
  echo "DISCORD_WEBHOOK_URL=" > $ETC/discord.env
fi

systemctl daemon-reload
rebaseline
systemctl enable --now vulnwatch.timer
echo
echo "Installé. Étapes restantes :"
echo "  1. Renseigner $ETC/claude.env et $ETC/discord.env"
echo "  2. Test : sudo systemctl start vulnwatch.service && journalctl -u vulnwatch -f"
echo "  3. Test du mode dimanche : sudo touch $BASE/force-sunday && sudo systemctl start vulnwatch.service"
echo "     (audit des services seul : sudo touch $BASE/force-services)"
if [ -f $ETC/vulnwatch.conf ] && ! grep -q '^MODEL_SERVICES=' $ETC/vulnwatch.conf; then
  echo "⚠ $ETC/vulnwatch.conf date d'une version précédente : ajoute-y le bloc « Audit hebdomadaire des services »"
  echo "  de etc/vulnwatch.conf (sinon les valeurs par défaut s'appliquent), puis sudo ./install.sh --rebaseline"
fi
