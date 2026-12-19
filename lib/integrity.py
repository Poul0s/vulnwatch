#!/usr/bin/env python3
"""VulnWatch — contrôle d'intégrité déterministe de l'installation (root, chaque jour).

Vérifie, sans IA :
  * empreintes SHA-256 du prompt, des réglages, des scripts et des unités systemd
    par rapport à /etc/vulnwatch/baseline.sha256 (fichier immuable, chattr +i) ;
  * propriétaire/droits (root, pas d'écriture groupe/autres) ;
  * fichiers inattendus dans /etc/vulnwatch et /usr/local/lib/vulnwatch ;
  * surcharges systemd (drop-ins) de vulnwatch.service ;
  * artefacts qui pourraient injecter des instructions dans Claude (CLAUDE.md, hooks,
    MCP, skills, mémoire…) dans le HOME de l'utilisateur vulnwatch ;
  * caractères invisibles dans le prompt ;
  * intégrité du paquet claude-code (dpkg --verify).
Écrit /var/lib/vulnwatch/run/integrity.json.
"""
import glob
import hashlib
import json
import os
import stat
import subprocess
import unicodedata

ETC = "/etc/vulnwatch"
LIB = "/usr/local/lib/vulnwatch"
BASELINE = os.path.join(ETC, "baseline.sha256")
HOME = "/var/lib/vulnwatch/home"
WORK = "/var/lib/vulnwatch/work"
OUT = "/var/lib/vulnwatch/run/integrity.json"
SECRETS = {os.path.join(ETC, "claude.env"), os.path.join(ETC, "discord.env"), BASELINE}

problems = []   # bloquants : l'intégrité est en échec
warnings = []   # à surveiller


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def run(cmd):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=120).stdout
    except Exception:
        return ""


# 1. Empreintes
baseline = {}
if not os.path.isfile(BASELINE):
    problems.append("Référence d'empreintes absente : " + BASELINE)
else:
    with open(BASELINE, encoding="utf-8") as f:
        for line in f:
            parts = line.strip().split(None, 1)
            if len(parts) == 2:
                baseline[parts[1].lstrip("*")] = parts[0]
    if "i" not in run(["lsattr", "-d", BASELINE]).split(" ")[0]:
        warnings.append("baseline.sha256 n'est pas immuable (chattr +i)")
for path, ref in baseline.items():
    if not os.path.isfile(path):
        problems.append("Fichier surveillé absent : " + path)
    elif sha256(path) != ref:
        problems.append("Empreinte modifiée : " + path)

# 2. Droits
for path in list(baseline) + [ETC, LIB, BASELINE]:
    try:
        st = os.stat(path)
    except OSError:
        continue
    if st.st_uid != 0:
        problems.append("Propriétaire non root : " + path)
    if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
        problems.append("Accessible en écriture au groupe/autres : " + path)
for secret in (os.path.join(ETC, "claude.env"), os.path.join(ETC, "discord.env")):
    try:
        st = os.stat(secret)
        if st.st_uid != 0 or st.st_mode & 0o077:
            problems.append("Fichier secret trop ouvert (attendu root 600) : " + secret)
    except OSError:
        warnings.append("Fichier secret absent : " + secret)

# 3. Fichiers inattendus
for d in (ETC, LIB):
    for p in glob.glob(d + "/**", recursive=True):
        if os.path.isfile(p) and p not in baseline and p not in SECRETS:
            problems.append("Fichier inattendu : " + p)

# 4. Surcharges systemd
for d in ("/etc/systemd/system/vulnwatch.service.d", "/run/systemd/system/vulnwatch.service.d",
          "/etc/systemd/system/vulnwatch.timer.d", "/run/systemd/system/vulnwatch.service"):
    if os.path.exists(d):
        problems.append("Surcharge systemd présente : " + d)

# 5. Artefacts dans le HOME de vulnwatch (ignorés grâce à --safe-mode, mais leur présence
#    signale une tentative de persistance)
claude_dir = os.path.join(HOME, ".claude")
for rel in ("CLAUDE.md", "CLAUDE.local.md", ".claude/CLAUDE.md", ".mcp.json", ".claude/settings.local.json"):
    p = os.path.join(HOME, rel)
    if os.path.exists(p):
        problems.append("Artefact d'instructions présent : " + p)
user_settings = os.path.join(claude_dir, "settings.json")
if os.path.exists(user_settings):
    try:
        with open(user_settings, encoding="utf-8") as f:
            s = json.load(f)
        bad = [k for k in ("hooks", "permissions", "env", "apiKeyHelper", "mcpServers", "enabledPlugins") if k in s]
        if bad:
            problems.append("~/.claude/settings.json de vulnwatch contient : " + ", ".join(bad))
    except (OSError, ValueError):
        warnings.append("~/.claude/settings.json illisible")
for sub in ("agents", "skills", "commands", "hooks", "output-styles", "rules"):
    files = [p for p in glob.glob(os.path.join(claude_dir, sub, "**"), recursive=True) if os.path.isfile(p)]
    if files:
        problems.append("Contenu dans ~/.claude/%s (%d fichiers)" % (sub, len(files)))
mem = [p for p in glob.glob(os.path.join(claude_dir, "projects", "*", "memory", "**"), recursive=True) if os.path.isfile(p)]
if mem:
    problems.append("Mémoire automatique présente (%d fichiers)" % len(mem))
try:
    with open(os.path.join(HOME, ".claude.json"), encoding="utf-8") as f:
        cj = json.load(f)
    servers = bool(cj.get("mcpServers")) or any(bool(p.get("mcpServers")) for p in cj.get("projects", {}).values() if isinstance(p, dict))
    if servers:
        problems.append("Serveurs MCP déclarés dans ~/.claude.json de vulnwatch")
except (OSError, ValueError, AttributeError):
    pass
if os.path.isdir(WORK):
    if os.listdir(WORK):
        problems.append("Le répertoire de travail n'est pas vide : " + WORK)
    if os.stat(WORK).st_uid != 0:
        problems.append("Le répertoire de travail n'appartient pas à root : " + WORK)

# 6. Caractères invisibles dans le prompt
invisible = 0
prompt_path = os.path.join(ETC, "prompt.md")
prompt_hash = None
if os.path.isfile(prompt_path):
    prompt_hash = sha256(prompt_path)
    with open(prompt_path, encoding="utf-8", errors="replace") as f:
        txt = f.read()
    invisible = sum(1 for ch in txt if unicodedata.category(ch) in ("Cf", "Co", "Cs") or ch == "�")
    if invisible:
        problems.append("Caractères invisibles/de contrôle dans prompt.md : %d" % invisible)

# 7. Paquet claude-code
claude_version = run(["dpkg-query", "-W", "-f=${Version}", "claude-code"]).strip()
if claude_version:
    verify = run(["dpkg", "--verify", "claude-code"]).strip()
    if verify:
        problems.append("dpkg --verify claude-code : " + verify.splitlines()[0][:150])
else:
    warnings.append("claude-code n'est pas installé via apt : intégrité du binaire non vérifiée")

result = {
    "ok": not problems,
    "problems": problems[:40],
    "warnings": warnings[:20],
    "checked_files": len(baseline),
    "prompt_sha256": prompt_hash,
    "invisible_chars": invisible,
    "claude_code_version": claude_version or None,
}
os.makedirs(os.path.dirname(OUT), exist_ok=True)
with open(OUT, "w", encoding="utf-8") as f:
    json.dump(result, f, ensure_ascii=False, indent=1)
try:
    import grp
    os.chown(OUT, 0, grp.getgrnam("vulnwatch").gr_gid)
    os.chmod(OUT, 0o640)
except (KeyError, OSError):
    pass
