#!/usr/bin/env python3
"""VulnWatch — audit hebdomadaire des services exposés (root, lancé par collect.sh le dimanche).

Tout ce qui peut être vérifié sans IA l'est ici, gratuitement :
  * découverte : ports en écoute, processus, conteneurs Docker, vhosts nginx/Apache/Caddy,
    reverse-proxies (un port local derrière nginx est exposé) ;
  * exposition : adresse d'écoute + estimation du pare-feu (nftables/ufw, Docker qui le contourne) ;
  * sondes locales non destructives : authentification Redis/Memcached/Elasticsearch/API Docker,
    fichiers sensibles servis (.git, .env, phpinfo, server-status, actuator…), listing de
    répertoires, en-têtes de sécurité, certificat TLS ;
  * projets (code) : dépendances vulnérables via l'API OSV, secrets en clair, routes,
    « puits » dangereux (exec, SQL concaténé, eval, désérialisation…) avec contexte ;
  * empreintes par fichier : seuls les projets dont le code a changé (ou jamais relus, ou
    relus il y a plus de N semaines) sont confiés à Claude, et seulement les fichiers modifiés,
    copiés et EXPURGÉS de leurs secrets dans run/review/.

Sorties :
  run/services.json            données complètes (post.py)
  run/services/overview.md     vue d'ensemble pour Claude
  run/services/<projet>.md     carte de chaque projet à relire
  run/review/<projet>/…        copies expurgées des fichiers à relire
  snap/AAAA-MM-JJ/services-state.json  empreintes à enregistrer après relecture (root)
Bibliothèque standard uniquement.
"""
import datetime as dt
import grp
import hashlib
import http.client
import ipaddress
import json
import os
import pwd
import re
import shutil
import socket
import ssl
import subprocess
import sys
import urllib.request
from collections import Counter

ENV = os.environ
RUN = ENV.get("RUN", "/var/lib/vulnwatch/run")
STATE = ENV.get("STATE", "/var/lib/vulnwatch/state")
CACHE_DIR = ENV.get("CACHE_DIR", "/var/lib/vulnwatch/cache")
SNAP = ENV.get("SNAP") or os.path.join("/var/lib/vulnwatch/snap", dt.date.today().isoformat())
TODAY = ENV.get("TODAY", dt.date.today().isoformat())
DIGEST = ENV.get("DIGEST", os.path.join(RUN, "digest.md"))
SVC_DIR = os.path.join(RUN, "services")
REVIEW = os.path.join(RUN, "review")


def env_int(name, default):
    try:
        return int(ENV.get(name, default))
    except ValueError:
        return default


MAX_PROJECTS = env_int("SERVICE_REVIEW_MAX_PROJECTS", 3)
MAX_FILES = env_int("SERVICE_REVIEW_MAX_FILES", 60)
MAX_BYTES = env_int("SERVICE_REVIEW_MAX_BYTES", 1_200_000)
FULL_WEEKS = env_int("SERVICE_FULL_REVIEW_WEEKS", 12)
EXTRA_PATHS = [p for p in ENV.get("SERVICE_EXTRA_PATHS", "").split() if os.path.isdir(p)]
OSV_ENABLED = ENV.get("OSV_ENABLED", "1") == "1"

INTERPRETERS = re.compile(r"^(node|nodejs|bun|deno|python[0-9.]*|gunicorn|uvicorn|hypercorn|daphne|php|php-fpm[0-9.]*|"
                          r"java|ruby|puma|unicorn|passenger|dotnet|perl|beam\.smp|pm2|next-server|npm|tsx|ts-node)$")
WEBSERVERS = {"nginx", "apache2", "httpd", "caddy", "lighttpd", "haproxy", "traefik"}
MARKERS = ("package.json", "pyproject.toml", "requirements.txt", "setup.py", "manage.py", "composer.json", "artisan",
           "go.mod", "Gemfile", "pom.xml", "build.gradle", "Cargo.toml", ".git")
SKIP_DIRS = {"node_modules", "vendor", "dist", "build", "out", "target", "__pycache__", "venv", "env", "site-packages",
             "coverage", "tmp", "logs", "log", "cache", "storage", "uploads", "bower_components", "public/build"}
CODE_EXT = {".js", ".mjs", ".cjs", ".jsx", ".ts", ".tsx", ".vue", ".svelte", ".py", ".php", ".phtml", ".rb", ".go",
            ".java", ".kt", ".cs", ".rs", ".ex", ".exs", ".pl", ".sh", ".html", ".htm", ".twig", ".ejs", ".hbs",
            ".erb", ".jinja", ".j2", ".njk", ".pug", ".sql", ".json", ".yml", ".yaml", ".toml", ".ini", ".conf",
            ".xml", ".properties", ".env.example"}
SERVER_EXT = {".js", ".mjs", ".cjs", ".ts", ".py", ".php", ".phtml", ".rb", ".go", ".java", ".kt", ".cs", ".rs", ".ex", ".pl"}
REVIEW_EXT = SERVER_EXT | {".jsx", ".tsx", ".vue", ".svelte", ".html", ".twig", ".ejs", ".hbs", ".erb", ".jinja", ".j2",
                           ".njk", ".pug", ".sql", ".sh"}
REVIEW_NAMES = {"Dockerfile", "docker-compose.yml", "compose.yml", ".htaccess", "settings.py", "config.php", "web.config",
                "application.properties", "application.yml", "nginx.conf", "package.json", "next.config.js"}
SPECIAL_NAMES = REVIEW_NAMES | {"Procfile"}
LOCKFILES = {"package-lock.json", "yarn.lock", "pnpm-lock.yaml", "requirements.txt", "poetry.lock", "uv.lock",
             "Pipfile.lock", "composer.lock", "Gemfile.lock", "go.mod", "Cargo.lock"}
SENSITIVE_PORTS = {6379: "Redis", 27017: "MongoDB", 9200: "Elasticsearch/OpenSearch", 11211: "Memcached",
                   5432: "PostgreSQL", 3306: "MySQL/MariaDB", 5984: "CouchDB", 2375: "API Docker", 2376: "API Docker (TLS)",
                   2379: "etcd", 8086: "InfluxDB", 9090: "Prometheus", 5601: "Kibana", 15672: "RabbitMQ (admin)",
                   10250: "Kubelet", 8500: "Consul", 9000: "PHP-FPM/MinIO", 9001: "MinIO console"}
SEV_ORDER = ["critique", "haute", "moyenne", "faible", "info"]

# ------------------------------------------------------------------ secrets
SECRET_PATTERNS = [
    ("clé privée", re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----")),
    ("clé AWS", re.compile(r"\bAKIA[0-9A-Z]{16}\b")),
    ("jeton GitHub", re.compile(r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{50,})\b")),
    ("jeton Slack", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b")),
    ("clé Stripe", re.compile(r"\b[sr]k_live_[A-Za-z0-9]{20,}\b")),
    ("clé Google", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b")),
    ("clé Anthropic", re.compile(r"\bsk-ant-[A-Za-z0-9_-]{20,}\b")),
    ("clé OpenAI", re.compile(r"\bsk-(?:proj-)?[A-Za-z0-9_-]{32,}\b")),
    ("webhook Discord", re.compile(r"https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+")),
    ("jeton Discord", re.compile(r"\b[MN][A-Za-z\d]{23,25}\.[\w-]{6}\.[\w-]{27,}\b")),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\b")),
]
URL_CREDS = re.compile(r"\b([a-z][a-z0-9+.-]*://[^\s:/@'\"]+:)([^\s@/'\"]{3,})(@)")
ASSIGN = re.compile(r"(?i)((?:password|passwd|pwd|secret|api[_-]?key|apikey|auth[_-]?token|access[_-]?token|"
                    r"private[_-]?key|client[_-]?secret|token)[\"']?\s*[:=]>?\s*)([\"'])([^\"'\s]{6,})\2")
PLACEHOLDER = re.compile(r"(?i)^(changeme|change_me|example|xxx+|\*+|your[_-]|<|\$\{|%\(|test|dummy|password|secret|none|null)")


def find_secrets(text):
    hits = []
    for name, rx in SECRET_PATTERNS:
        for m in rx.finditer(text):
            hits.append((name, text.count("\n", 0, m.start()) + 1))
    for m in URL_CREDS.finditer(text):
        hits.append(("identifiants dans une URL", text.count("\n", 0, m.start()) + 1))
    for m in ASSIGN.finditer(text):
        if not PLACEHOLDER.match(m.group(3)):
            hits.append(("mot de passe/secret en dur", text.count("\n", 0, m.start()) + 1))
    return hits


def redact(text):
    for name, rx in SECRET_PATTERNS:
        text = rx.sub("[SECRET:%s]" % name, text)
    text = URL_CREDS.sub(lambda m: m.group(1) + "[SECRET]" + m.group(3), text)
    text = ASSIGN.sub(lambda m: m.group(0) if PLACEHOLDER.match(m.group(3)) else m.group(1) + m.group(2) + "[SECRET]" + m.group(2), text)
    return text


# ------------------------------------------------------------------ puits dangereux et routes
SINKS = [
    ("exécution de commande", re.compile(r"\b(child_process|execSync|spawnSync|execFile)\b|\bexec\s*\(\s*[`'\"]?[^)]*(\+|\$\{)|"
                                         r"os\.system\s*\(|os\.popen\s*\(|subprocess\.\w+\([^)]*shell\s*=\s*True|"
                                         r"\b(shell_exec|passthru|proc_open|popen)\s*\(|\bsystem\s*\(\s*\$|`[^`]*\$\{?\w")),
    ("eval / code dynamique", re.compile(r"\beval\s*\(|new\s+Function\s*\(|\bvm\.runIn|create_function\s*\(|\bassert\s*\(\s*\$")),
    ("SQL construit dynamiquement", re.compile(r"(?i)\b(select|insert\s+into|update|delete\s+from)\b[^\n;]{0,160}"
                                               r"([\"'`]\s*(\+|\.)\s*[\w$]|\$\{|%s[\"']\s*%|\.format\(|\"\s*\.\s*\$)|"
                                               r"\.(query|execute|raw|whereRaw|exec)\(\s*(f[\"']|`[^`]*\$\{)")),
    ("inclusion de fichier variable", re.compile(r"\b(include|require)(_once)?\s*\(?\s*\$_(GET|POST|REQUEST|COOKIE)")),
    ("désérialisation", re.compile(r"\bunserialize\s*\(|pickle\.loads?\s*\(|yaml\.load\s*\((?![^)]*Loader=yaml\.SafeLoader)|"
                                   r"marshal\.loads|ObjectInputStream|node-serialize|jsonpickle\.decode")),
    ("SSTI (modèle construit à partir d'une entrée)", re.compile(r"render_template_string\s*\(|Template\s*\(\s*request|"
                                                                  r"\.renderString\s*\(|ejs\.render\s*\(\s*req")),
    ("sortie HTML non échappée", re.compile(r"dangerouslySetInnerHTML|\.innerHTML\s*=|\bv-html\b|\|\s*safe\b|\{\{\{|<%-|"
                                            r"Markup\s*\(|mark_safe\s*\(|echo\s+\$_(GET|POST|REQUEST)")),
    ("chemin de fichier contrôlé par l'utilisateur", re.compile(r"\b(readFile|readFileSync|createReadStream|sendFile|res\.download|"
                                                                r"send_file|send_from_directory|open|file_get_contents|fopen|readfile)\s*\("
                                                                r"[^)\n]*(req\.|request\.|params|query|args\.get|\$_(GET|POST|REQUEST))")),
    ("requête sortante contrôlée par l'utilisateur (SSRF)", re.compile(r"\b(requests\.(get|post)|urlopen|axios(\.\w+)?|fetch|got|"
                                                                        r"file_get_contents|curl_init|http\.get)\s*\([^)\n]*"
                                                                        r"(req\.|request\.|params|query|args\.get|\$_(GET|POST|REQUEST))")),
    ("mode debug", re.compile(r"(?i)\bdebug\s*=\s*true\b|app\.run\([^)]*debug\s*=\s*True|^\s*DEBUG\s*=\s*True|APP_DEBUG\s*=\s*true|"
                              r"display_errors\s*=\s*on")),
    ("CORS permissif", re.compile(r"(?i)access-control-allow-origin[\"']?\s*[:,]\s*[\"']\*|\bcors\(\s*\)|origin\s*:\s*(\"\*\"|'\*'|true)|"
                                  r"CORS_ALLOW_ALL_ORIGINS\s*=\s*True|allow_origins\s*=\s*\[\s*[\"']\*")),
    ("TLS non vérifié", re.compile(r"(?i)verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|"
                                   r"CURLOPT_SSL_VERIFYPEER\s*,\s*(0|false)|InsecureSkipVerify\s*:\s*true")),
    ("JWT mal vérifié", re.compile(r"(?i)jwt\.decode\([^)]*verify\s*=\s*False|verify_signature[\"']?\s*:\s*False|"
                                   r"algorithms\s*=\s*\[?\s*[\"']none|ignoreExpiration\s*:\s*true|jwt\.decode\(\s*\w+\s*\)")),
    ("téléversement de fichier", re.compile(r"\bmulter\s*\(|move_uploaded_file\s*\(|request\.files\[|\$_FILES\[|formidable\(|"
                                            r"UploadFile\b")),
    ("redirection ouverte", re.compile(r"\bres\.redirect\s*\(\s*req\.|redirect\s*\(\s*request\.(args|GET)|"
                                       r"header\s*\(\s*[\"']Location:\s*[\"']\s*\.\s*\$_GET")),
]
ROUTES = [
    re.compile(r"\b(?:app|router|server|api|fastify|route)\.(get|post|put|patch|delete|all|use|route)\s*\(\s*[\"'`]([^\"'`]{1,120})"),
    re.compile(r"@(?:\w+)\.(route|get|post|put|patch|delete|websocket)\s*\(\s*[\"']([^\"']{1,120})"),
    re.compile(r"\b(?:re_)?path\(\s*r?[\"']([^\"']{0,120})[\"']"),
    re.compile(r"Route::(get|post|put|patch|delete|any|match|resource)\s*\(\s*[\"']([^\"']{1,120})"),
    re.compile(r"@(Get|Post|Put|Delete|Patch|Request)Mapping\(\s*(?:value\s*=\s*|path\s*=\s*)?[\"']?([^\"')]{0,120})"),
    re.compile(r"\b(?:HandleFunc|Handle|GET|POST|PUT|DELETE)\(\s*\"(/[^\"]{0,120})\""),
]

# ------------------------------------------------------------------ textes des constats déterministes
CHECKS = {
    "redis_noauth": ("critique", "Redis accessible sans mot de passe",
                     "N'importe qui pouvant joindre le port lit/écrit toutes les données ; Redis sans auth est aussi un vecteur "
                     "classique de prise de contrôle (écriture de clés SSH/cron via CONFIG SET).",
                     "Dans /etc/redis/redis.conf : bind 127.0.0.1 ::1, protected-mode yes, requirepass <mot de passe long> "
                     "(ou ACL), puis systemctl restart redis-server ; fermer le port au pare-feu."),
    "memcached_open": ("haute", "Memcached accessible sans authentification",
                       "Lecture/écriture du cache par n'importe qui ; en UDP, sert aussi à des attaques par amplification.",
                       "Dans /etc/memcached.conf : -l 127.0.0.1 et -U 0, puis redémarrer ; fermer le port au pare-feu."),
    "es_noauth": ("critique", "Elasticsearch/OpenSearch sans authentification",
                  "L'API répond sans identification : lecture, modification et suppression de tous les index.",
                  "Activer la sécurité (xpack.security.enabled: true / plugin security), écouter sur 127.0.0.1, filtrer au pare-feu."),
    "docker_api": ("critique", "API Docker accessible sans TLS",
                   "Contrôler l'API Docker revient à être root sur la machine (lancement d'un conteneur privilégié monté sur /).",
                   "Retirer -H tcp://… de dockerd (ou exiger --tlsverify), utiliser le socket Unix ou SSH ; fermer 2375/2376."),
    "couch_noauth": ("haute", "CouchDB répond sans authentification", "Base de données lisible/modifiable sans identifiants.",
                     "Configurer un administrateur et require_valid_user = true ; écouter sur 127.0.0.1."),
    "db_exposed": ("haute", "Base de données ou service d'infrastructure exposé",
                   "Ce type de service ne devrait pas être joignable depuis Internet, même avec un mot de passe (force brute, failles pré-authentification).",
                   "Écouter sur 127.0.0.1 ou une interface VPN, et/ou n'autoriser au pare-feu que les IP nécessaires."),
    "git_exposed": ("critique", "Dépôt .git téléchargeable depuis le site",
                    "Permet de reconstruire tout le code source, l'historique et souvent des secrets (mots de passe, clés).",
                    "Bloquer les fichiers cachés : nginx « location ~ /\\.(?!well-known) { deny all; } », ou sortir .git de la racine web ; changer les secrets exposés."),
    "env_exposed": ("critique", "Fichier .env servi par le site",
                    "Les variables d'environnement (mots de passe de base de données, clés d'API) sont lisibles par tous.",
                    "Bloquer les fichiers cachés au niveau du serveur web, déplacer .env hors de la racine web, puis changer tous les secrets qu'il contient."),
    "phpinfo": ("moyenne", "Page phpinfo() accessible", "Révèle versions, chemins, variables d'environnement et configuration PHP.",
                "Supprimer le fichier phpinfo/info.php."),
    "server_status": ("moyenne", "Page de statut du serveur web accessible",
                      "Révèle les requêtes en cours (URL, IP clientes) et la configuration.",
                      "Restreindre /server-status (Require local) ou désactiver mod_status / stub_status public."),
    "actuator_env": ("haute", "Endpoint Spring Boot /actuator/env exposé",
                     "Expose la configuration et parfois des secrets ; d'autres endpoints actuator permettent l'exécution de code.",
                     "management.endpoints.web.exposure.include=health,info et protéger /actuator."),
    "pprof": ("moyenne", "Profilage Go /debug/pprof exposé", "Fuite d'informations internes et déni de service possible.",
              "Ne pas importer net/http/pprof en production ou le servir sur un port local."),
    "phpmyadmin": ("moyenne", "phpMyAdmin accessible", "Interface d'administration de base de données exposée à la force brute et à ses propres CVE.",
                   "Restreindre par IP/VPN ou authentification HTTP supplémentaire."),
    "dir_listing": ("moyenne", "Listing de répertoire activé", "Le contenu des dossiers est listé, ce qui facilite la découverte de fichiers sensibles.",
                    "nginx : autoindex off ; Apache : Options -Indexes."),
    "metrics": ("faible", "Métriques Prometheus publiques", "Fuite d'informations sur l'infrastructure et l'application.",
                "Servir /metrics sur un port local ou le protéger."),
    "ds_store": ("faible", "Fichier .DS_Store servi", "Révèle la liste des fichiers du dossier.", "Supprimer les .DS_Store et bloquer les fichiers cachés."),
    "tls_expired": ("critique", "Certificat TLS expiré", "Les clients refusent la connexion ou s'habituent à ignorer les alertes.",
                    "Renouveler (certbot renew) et vérifier le timer de renouvellement."),
    "tls_expiring": ("haute", "Certificat TLS proche de l'expiration", "Le site deviendra inaccessible à l'expiration.",
                     "Vérifier le renouvellement automatique : systemctl list-timers | grep certbot ; certbot renew --dry-run."),
    "tls_old": ("moyenne", "Version TLS obsolète négociée", "TLS 1.0/1.1 sont dépréciés et vulnérables à plusieurs attaques.",
                "nginx : ssl_protocols TLSv1.2 TLSv1.3;"),
    "http_plain": ("faible", "Site servi en HTTP sans redirection vers HTTPS", "Identifiants et cookies circulent en clair.",
                   "Rediriger tout le trafic HTTP vers HTTPS (return 301 https://$host$request_uri;) et activer HSTS."),
    "headers": ("faible", "En-têtes de sécurité manquants", "Moins de protection contre le clickjacking, le XSS et le reniflage de type MIME.",
                "Ajouter Content-Security-Policy, X-Content-Type-Options: nosniff, X-Frame-Options (ou frame-ancestors) et HSTS en HTTPS."),
    "version_leak": ("info", "Version du logiciel affichée dans les en-têtes", "Facilite le ciblage d'exploits connus.",
                     "nginx : server_tokens off; PHP : expose_php = Off ; Express : app.disable('x-powered-by')."),
    "root_service": ("moyenne", "Application exposée exécutée en root", "Toute faille dans l'application donne directement les droits root.",
                     "Lancer le service avec un utilisateur dédié (User= dans l'unité systemd)."),
    "secrets": ("haute", "Secrets en clair dans le code", "Toute fuite du code (dépôt, sauvegarde, .git exposé) expose ces identifiants.",
                "Déplacer les secrets dans des variables d'environnement ou un coffre, puis les changer (ils sont compromis s'ils ont été poussés)."),
    "env_in_webroot": ("haute", "Fichier .env ou .git dans la racine web", "Selon la configuration du serveur, il peut être téléchargé.",
                       "Placer la racine web sur un sous-dossier public/ et bloquer les fichiers cachés."),
    "deps": ("haute", "Dépendances applicatives vulnérables", "Bibliothèques du projet concernées par des vulnérabilités publiées (base OSV).",
             "Mettre à jour les paquets listés (npm audit fix, pip install -U, composer update…) puis redéployer."),
    "docker_bypass": ("moyenne", "Port publié par Docker non couvert par le pare-feu",
                      "Docker redirige ce port vers le conteneur avant la chaîne input : les règles d'entrée (ufw, input) ne s'y appliquent pas.",
                      "Publier sur 127.0.0.1:PORT:PORT derrière le reverse proxy, ou filtrer en prerouting (priorité < -100) ou dans DOCKER-USER."),
    "no_firewall": ("moyenne", "Aucun pare-feu effectif alors que des services sont joignables depuis le réseau",
                    "Aucune règle ne bloque les connexions entrantes (les chaînes créées par Docker/LXC sont en « policy accept ») : "
                    "tout service qui écoute sur le réseau est joignable, y compris en IPv6 si la machine a une adresse publique.",
                    "Pare-feu en refus par défaut dans une table nftables dédiée (sans flush ruleset, pour ne pas effacer les règles "
                    "de Docker) : n'ouvrir que les ports nécessaires, à tous, à certaines IP ou à certains pays."),
}


def sh(cmd, timeout=60, inp=None):
    try:
        return subprocess.run(cmd, capture_output=True, text=True, timeout=timeout, input=inp).stdout
    except Exception:
        return ""


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data, mode=0o640):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    os.chmod(path, mode)


def short(s, n):
    s = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", "", str(s or ""))
    return s if len(s) <= n else s[: n - 1] + "…"


# ------------------------------------------------------------------ 1. sockets et processus
def parse_sockets():
    socks = []
    for line in sh(["ss", "-H", "-tulnp"]).splitlines():
        parts = line.split()
        if len(parts) < 5:
            continue
        proto, local = parts[0], parts[4]
        addr, _, port = local.rpartition(":")
        addr = addr.strip("[]").split("%")[0]
        if not port.isdigit():
            continue
        procs = re.findall(r'\("([^"]+)",pid=(\d+)', line)
        socks.append({"proto": proto, "addr": addr or "*", "port": int(port), "procs": [(n, int(p)) for n, p in procs]})
    return socks


# Interfaces virtuelles (conteneurs, VM) : leurs adresses ne sont pas joignables depuis le réseau local.
VIRTUAL_IF = re.compile(r"^(lo$|docker|br-|veth|lxcbr|lxdbr|incusbr|virbr|vnet|cni|flannel|cali|vxlan|podman|kube|tap)")
VPN_IF = re.compile(r"^(wg|tun|tailscale|zt|nebula|ipsec|ppp)")
# Rempli par net_info() au début de main()
NET = {"lan_ifaces": set(), "lan_addrs": set(), "lan_nets": [], "vpn_addrs": set()}


def net_info():
    """Interfaces « réseau » (physiques, ponts créés à la main…) : tout ce qui y écoute est joignable
    depuis le réseau local, donc considéré comme PUBLIC. Les VPN sont mis à part."""
    try:
        data = json.loads(sh(["ip", "-j", "addr", "show"]) or "[]")
    except ValueError:
        data = []
    for itf in data:
        name = itf.get("ifname", "")
        if VIRTUAL_IF.match(name):
            continue
        vpn = bool(VPN_IF.match(name))
        if not vpn:
            NET["lan_ifaces"].add(name)
        for a in itf.get("addr_info", []):
            if not a.get("local") or a.get("scope") == "host":
                continue
            try:
                iface = ipaddress.ip_interface("%s/%s" % (a["local"], a.get("prefixlen", 128)))
            except ValueError:
                continue
            if vpn:
                NET["vpn_addrs"].add(str(iface.ip))
                continue
            NET["lan_addrs"].add(str(iface.ip))
            if not iface.ip.is_link_local:
                NET["lan_nets"].append(iface.network)


def scope(addr):
    """toutes | publique (adresse d'une interface réseau : joignable depuis le LAN, donc publique) |
    vpn | privée (ponts de conteneurs/VM) | locale | inconnue"""
    if addr in ("0.0.0.0", "::", "*"):
        return "toutes"
    try:
        ip = ipaddress.ip_address(addr)
    except ValueError:
        return "inconnue"
    if getattr(ip, "ipv4_mapped", None):
        ip = ip.ipv4_mapped
    if ip.is_loopback:
        return "locale"
    if str(ip) in NET["vpn_addrs"]:
        return "vpn"
    if str(ip) in NET["lan_addrs"]:
        return "publique"
    if ip.version == 4 and ip in ipaddress.ip_network("100.64.0.0/10"):
        return "vpn"
    if ip.is_private or ip.is_link_local:
        return "privée"
    return "publique"


def bind_families(binds):
    """Familles IP sur lesquelles le service écoute ('*' = double pile)."""
    fams = set()
    for b in binds:
        if b in ("*",):
            fams |= {"4", "6"}
        elif b == "0.0.0.0" or "." in b:
            fams.add("4")
        else:
            fams.add("6")
    return tuple(sorted(fams)) or ("4", "6")


SCOPE_RANK = {"locale": 0, "inconnue": 1, "privée": 2, "vpn": 2, "publique": 3, "toutes": 4}


def proc_info(pid):
    info = {"pid": pid}
    try:
        info["comm"] = open("/proc/%d/comm" % pid).read().strip()
        info["exe"] = os.readlink("/proc/%d/exe" % pid)
        info["cwd"] = os.readlink("/proc/%d/cwd" % pid)
        raw = open("/proc/%d/cmdline" % pid, "rb").read().split(b"\0")
        info["argv"] = [a.decode("utf-8", "replace") for a in raw if a]
        uid = int(re.search(r"^Uid:\s+(\d+)", open("/proc/%d/status" % pid).read(), re.M).group(1))
        info["user"] = pwd.getpwuid(uid).pw_name if uid >= 0 else str(uid)
        info["uid"] = uid
    except Exception:
        pass
    exe = info.get("exe", "")
    info["package"] = (sh(["dpkg", "-S", exe.replace(" (deleted)", "")], 20).split(":")[0].strip() if exe else "") or None
    info["cmdline"] = short(redact(" ".join(info.get("argv", []))), 300)
    return info


# ------------------------------------------------------------------ 2. pare-feu (estimation nftables / ufw)
class Firewall:
    """Estimation, depuis `nft -j list ruleset`, du sort d'une NOUVELLE connexion entrante vers un port :

    - « autorisé » : joignable par tous. Un accès limité au réseau local, à des pays entiers (géo-IP)
      ou à de grands réseaux compte comme autorisé : tout ce qui est joignable depuis le LAN est public ;
    - « restreint » : seulement quelques IP/réseaux précis, ou une interface VPN/conteneur ;
    - « bloqué », « incertain » (règles non interprétées) ou « aucun pare-feu ».

    Chaînes prises en compte : celles de type filter accrochées à prerouting et à input. Pour un port
    publié par Docker, seulement prerouting (le trafic redirigé vers un conteneur ne passe pas par input).
    """
    FAMILIES = {"4": ("ip", "inet"), "6": ("ip6", "inet")}
    SAMPLE_PORTS = (22, 80, 443, 3306, 5432, 6379, 8080, 9000, 12345, 40000)

    def __init__(self):
        self.chains, self.rules, self.sets = {}, {}, {}
        self.bases, self.pre = [], []
        out = sh(["nft", "-j", "list", "ruleset"]) if shutil.which("nft") else ""
        try:
            objs = json.loads(out).get("nftables", []) if out else []
        except ValueError:
            objs = []
        for o in objs:
            if "chain" in o:
                c = o["chain"]
                key = (c.get("family"), c.get("table"), c.get("name"))
                self.chains[key] = c
                self.rules.setdefault(key, [])
                if c.get("type", "filter") == "filter":
                    if c.get("hook") == "input":
                        self.bases.append(key)
                    elif c.get("hook") == "prerouting":
                        self.pre.append(key)
            elif "rule" in o:
                r = o["rule"]
                self.rules.setdefault((r.get("family"), r.get("table"), r.get("chain")), []).append(r.get("expr", []))
            elif "set" in o:
                s = o["set"]
                self.sets[(s.get("family"), s.get("table"), s.get("name"))] = s.get("elem", [])
        self.ufw = []
        if shutil.which("ufw"):
            self.ufw = [l for l in sh(["ufw", "status"]).splitlines() if l.strip()][:40]
        self.kind = "nftables" if (self.bases or self.pre) else "aucun"
        self.policies = ["%s %s/%s (%s) : policy %s" % (k[0], k[1], k[2], self.chains[k].get("hook"),
                                                        self.chains[k].get("policy", "accept")) for k in self.pre + self.bases]
        # Pare-feu « effectif » = bloque ou restreint au moins un port courant. Docker et LXC créent des
        # chaînes input en « policy accept » : leur seule présence ne protège rien.
        self.effective = any(self.verdict(p, "tcp") in ("bloqué", "restreint") for p in self.SAMPLE_PORTS)

    # ---------------------------------------------------------------- correspondances
    def _named(self, right, key):
        """Remplace une référence à un ensemble nommé (@nom) par ses éléments."""
        if isinstance(right, str) and right.startswith("@"):
            elems = self.sets.get((key[0], key[1], right[1:]))
            return {"set": elems} if elems is not None else None
        return right

    @staticmethod
    def _port_in(port, right):
        if isinstance(right, int):
            return port == right
        if isinstance(right, str):
            try:
                return port == socket.getservbyname(right)
            except OSError:
                return None
        if isinstance(right, dict):
            if "elem" in right:
                return Firewall._port_in(port, (right["elem"] or {}).get("val"))
            if "set" in right:
                res = [Firewall._port_in(port, x) for x in right["set"] or []]
                return True if any(r is True for r in res) else (None if any(r is None for r in res) else False)
            if "range" in right:
                a, b = right["range"]
                return a <= port <= b if isinstance(a, int) and isinstance(b, int) else None
        if isinstance(right, list):
            return Firewall._port_in(port, {"set": right})
        return None

    @staticmethod
    def _as_set(right):
        if isinstance(right, dict) and "set" in right:
            right = right["set"]
        if isinstance(right, list):
            return {str(x) for x in right}
        return {str(right)}

    def _addr_items(self, right, key, depth=0):
        if depth > 6:
            return None
        right = self._named(right, key)
        if right is None:
            return None
        if isinstance(right, dict) and "set" in right:
            right = right["set"] or []
        if isinstance(right, list):
            out = []
            for x in right:
                sub = self._addr_items(x, key, depth + 1)
                if sub is None:
                    return None
                out += sub
            return out
        if isinstance(right, dict) and "elem" in right:
            return self._addr_items((right["elem"] or {}).get("val"), key, depth + 1)
        return [right]

    def _population(self, right, key):
        """« large » : couvre le réseau local, ou vaste (pays, gros réseaux) -> public ;
        « petit » : quelques IP/réseaux précis -> restreint ; « inconnue »."""
        items = self._addr_items(right, key)
        if items is None:
            return "inconnue"
        if len(items) > 256:
            return "large"
        nets = []
        try:
            for x in items:
                if isinstance(x, str):
                    nets.append(ipaddress.ip_network(x, strict=False))
                elif isinstance(x, dict) and "prefix" in x:
                    nets.append(ipaddress.ip_network("%s/%s" % (x["prefix"]["addr"], x["prefix"]["len"]), strict=False))
                elif isinstance(x, dict) and "range" in x:
                    a, b = (ipaddress.ip_address(v) for v in x["range"])
                    nets += list(ipaddress.summarize_address_range(a, b))
                else:
                    return "inconnue"
        except (ValueError, TypeError, KeyError):
            return "inconnue"
        for lan in NET["lan_nets"]:
            if any(n.version == lan.version and lan.subnet_of(n) for n in nets):
                return "large"
        if sum(n.num_addresses for n in nets if n.version == 4) > 65536 or \
                any(n.version == 6 and n.prefixlen < 48 for n in nets):
            return "large"
        return "petit"

    def _match(self, expr, port, proto, verdict, key):
        """Pour un paquet NEW vers port/proto : 'oui' | 'non' | 'restreint' | 'incertain', ou 'sources'
        pour une règle de blocage qui ne laisse passer ensuite qu'un petit ensemble d'IP
        (ex. « ip saddr != { IP autorisées } tcp dport 22 drop »)."""
        res, narrows = 0, False  # res : 0 oui, 1 restreint, 2 incertain
        blocking = verdict in ("drop", "reject")
        for item in expr:
            if "xt" in item:
                name = (item["xt"] or {}).get("name", "")
                if name in ("addrtype", "comment", "limit", "conntrack", "state"):
                    continue
                if name in ("recent", "hashlimit"):
                    return "non"
                res = max(res, 2)
                continue
            if "match" not in item:
                continue
            m = item["match"]
            left, right, op = m.get("left", {}), m.get("right"), m.get("op", "==")
            if not isinstance(left, dict):
                res = max(res, 2)
                continue
            if "payload" in left:
                pl = left["payload"]
                field, protocol = pl.get("field"), pl.get("protocol")
                if protocol in ("icmp", "icmpv6", "igmp"):
                    return "non"
                if field == "dport":
                    if protocol in ("tcp", "udp") and protocol != proto:
                        return "non"
                    right = self._named(right, key)
                    inside = self._port_in(port, right) if right is not None else None
                    if inside is None:
                        res = max(res, 2)
                    elif (op in ("==", "in") and not inside) or (op == "!=" and inside):
                        return "non"
                elif field == "saddr":
                    pop = self._population(right, key)
                    if blocking:
                        # Un blocage par source laisse passer les autres ; « != petit ensemble » :
                        # seules ces IP passeront la suite des règles.
                        if op == "!=" and pop == "petit":
                            narrows = True
                        res = max(res, 1)
                    elif op == "!=" or pop == "large":
                        continue  # « tout sauf… », réseau local, pays entiers : reste public
                    else:
                        res = max(res, 1)
                elif field == "sport":
                    return "non"
                else:
                    res = max(res, 2)
            elif "meta" in left:
                mkey = left["meta"].get("key")
                vals = self._as_set(right)
                if mkey == "l4proto":
                    if (op in ("==", "in") and proto not in vals) or (op == "!=" and proto in vals):
                        return "non"
                elif mkey in ("iifname", "iif"):
                    lan = bool(vals & NET["lan_ifaces"])
                    if op in ("==", "in"):
                        if "lo" in vals or all(VIRTUAL_IF.match(v) for v in vals):
                            return "non"  # boucle locale, ponts Docker/LXC/VM : pas le trafic du réseau
                        if not lan:
                            res = max(res, 1)  # interface VPN/conteneur : restreint
                    elif blocking and "lo" not in vals and not lan:
                        narrows = True  # « bloquer tout sauf l'interface VPN »
                        res = max(res, 1)
                elif mkey in ("nfproto", "protocol"):
                    continue
                else:
                    res = max(res, 2)
            elif "ct" in left:
                if left["ct"].get("key") == "state":
                    st = self._as_set(right)
                    has_new = bool(st & {"new", "untracked"})
                    if (op in ("==", "in") and not has_new) or (op == "!=" and has_new):
                        return "non"
                else:
                    res = max(res, 2)
            elif "fib" in left:
                fib = left["fib"]
                if fib.get("result") == "type" and "daddr" in fib.get("flags", []):
                    types = self._as_set(right)
                    if (op in ("==", "in") and "local" not in types) or (op == "!=" and "local" in types):
                        return "non"
                else:
                    res = max(res, 2)
            else:
                res = max(res, 2)
        if res == 2:
            return "incertain"
        if narrows:
            return "sources"
        return ["oui", "restreint"][res]

    @staticmethod
    def _verdict(expr):
        for item in expr:
            for k in ("accept", "drop", "reject", "return"):
                if k in item:
                    return k, None
            for k in ("jump", "goto"):
                if k in item:
                    return k, (item[k] or {}).get("target")
        return None, None

    def _walk(self, key, port, proto, depth, flags):
        if depth > 10 or key not in self.rules:
            return None
        for expr in self.rules[key]:
            verdict, target = self._verdict(expr)
            if verdict is None:
                continue
            m = self._match(expr, port, proto, verdict, key)
            if m == "non":
                continue
            if m == "sources":
                flags.add("sources")
                continue
            if m in ("restreint", "incertain"):
                if verdict == "accept":
                    flags.add(m)
                elif verdict in ("jump", "goto"):
                    sub = set()
                    if self._walk((key[0], key[1], target), port, proto, depth + 1, sub) == "accept" or sub:
                        flags.add(m)
                continue
            if verdict == "accept":
                return "accept"
            if verdict in ("drop", "reject"):
                return "drop"
            if verdict == "return":
                return None
            r = self._walk((key[0], key[1], target), port, proto, depth + 1, flags)
            if r is not None:
                return r
            if verdict == "goto":
                return None
        return None

    def _path(self, keys, port, proto):
        """Un paquet doit passer toutes les chaînes de base : le résultat le plus restrictif l'emporte."""
        outs = []
        for key in keys:
            flags = set()
            r = self._walk(key, port, proto, 0, flags) or self.chains[key].get("policy", "accept")
            if r == "accept":
                outs.append("restreint" if "sources" in flags else "autorisé")
            elif "incertain" in flags:
                outs.append("incertain")
            elif "restreint" in flags:
                outs.append("restreint")
            else:
                outs.append("bloqué")
        for o in ("bloqué", "restreint", "incertain"):
            if o in outs:
                return o
        return "autorisé"

    def verdict(self, port, proto, docker=False, fams=("4", "6")):
        """Le plus ouvert des chemins IPv4/IPv6 sur lesquels le service écoute (un service joignable en
        IPv6 sans filtrage est exposé même si IPv4 est filtré)."""
        keys = self.pre + ([] if docker else self.bases)
        res = []
        for f in fams:
            fk = [k for k in keys if k[0] in self.FAMILIES[f]]
            res.append(self._path(fk, port, proto) if fk else "aucun pare-feu")
        for o in ("aucun pare-feu", "autorisé", "incertain", "restreint", "bloqué"):
            if o in res:
                return o
        return "aucun pare-feu"


# ------------------------------------------------------------------ 3. serveurs web et Docker
def parse_conf_tree(text):
    text = re.sub(r"(?m)(^|\s)#[^\n]*", r"\1", text)
    tokens = re.findall(r"\"[^\"]*\"|'[^']*'|[{};]|[^\s{};]+", text)
    root = {"name": "root", "args": [], "children": []}
    stack, cur = [root], []
    for t in tokens:
        if t == "{":
            node = {"name": cur[0] if cur else "", "args": cur[1:], "children": []}
            stack[-1]["children"].append(node)
            stack.append(node)
            cur = []
        elif t == "}":
            if len(stack) > 1:
                stack.pop()
            cur = []
        elif t == ";":
            if cur:
                stack[-1]["children"].append({"name": cur[0], "args": cur[1:], "children": []})
            cur = []
        else:
            cur.append(t.strip("\"'"))
    return root


def walk_nodes(node, name):
    for c in node.get("children", []):
        if c["name"] == name:
            yield c
        yield from walk_nodes(c, name)


def upstream_port(target, upstreams):
    """proxy_pass http://127.0.0.1:3000/ → [3000] ; upstream nommé → ports de ses serveurs."""
    m = re.match(r"^(?:https?|grpc|uwsgi|fastcgi)?:?/{0,2}([^/:]+|\[[^\]]+\])(?::(\d+))?", target or "")
    if not m:
        return []
    host, port = m.group(1), m.group(2)
    if host in upstreams:
        return upstreams[host]
    if host in ("127.0.0.1", "localhost", "[::1]", "0.0.0.0") and port:
        return [int(port)]
    return []


def nginx_sites():
    if not shutil.which("nginx"):
        return []
    tree = parse_conf_tree(sh(["nginx", "-T"], 30))
    upstreams = {}
    for up in walk_nodes(tree, "upstream"):
        ports = []
        for s in up["children"]:
            if s["name"] == "server" and s["args"]:
                ports += upstream_port("http://" + s["args"][0], {})
        if up["args"]:
            upstreams[up["args"][0]] = ports
    sites = []
    for srv in walk_nodes(tree, "server"):
        if not srv["children"] or all(c["name"] == "server" for c in srv["children"]):
            continue
        d = {"server": "nginx", "names": [], "listen": [], "roots": [], "proxied_ports": [], "fastcgi": [], "autoindex": False,
             "hidden_files_blocked": False}
        for c in srv["children"]:
            if c["name"] == "listen" and c["args"]:
                d["listen"].append(" ".join(c["args"]))
            elif c["name"] == "server_name":
                d["names"] += [a for a in c["args"] if a not in ("_", '""', "")]
            elif c["name"] in ("root", "alias") and c["args"]:
                d["roots"].append(c["args"][0])
            elif c["name"] == "autoindex" and c["args"][:1] == ["on"]:
                d["autoindex"] = True
        for loc in walk_nodes(srv, "location"):
            if re.search(r"/\\\.|\\\.\(|\\\.git|\\\.env|/\\\.\(\?!", " ".join(loc["args"])) and any(c["name"] in ("deny", "return") for c in loc["children"]):
                d["hidden_files_blocked"] = True
            for c in loc["children"]:
                if c["name"] in ("root", "alias") and c["args"]:
                    d["roots"].append(c["args"][0])
                elif c["name"] in ("proxy_pass", "uwsgi_pass", "grpc_pass") and c["args"]:
                    d["proxied_ports"] += upstream_port(c["args"][0], upstreams)
                elif c["name"] == "fastcgi_pass" and c["args"]:
                    d["fastcgi"].append(c["args"][0])
                    d["proxied_ports"] += upstream_port("http://" + c["args"][0], upstreams)
                elif c["name"] == "autoindex" and c["args"][:1] == ["on"]:
                    d["autoindex"] = True
        d["ports"] = sorted({int(m) for l in d["listen"] for m in re.findall(r"(?:^|:|\s)(\d{2,5})(?:\s|$)", " " + l + " ")})
        d["tls"] = any("ssl" in l or "quic" in l for l in d["listen"])
        d["loopback_only"] = bool(d["listen"]) and all(
            l.split()[0].startswith(("127.", "[::1]", "localhost", "unix:")) for l in d["listen"])
        d["roots"] = sorted(set(d["roots"]))
        sites.append(d)
    return sites


def apache_sites():
    sites = []
    for path in sorted(glob_list("/etc/apache2/sites-enabled/*.conf")):
        try:
            txt = open(path, encoding="utf-8", errors="replace").read()
        except OSError:
            continue
        for block in re.findall(r"(?is)<VirtualHost\s+([^>]*)>(.*?)</VirtualHost>", txt):
            hdr, body = block
            d = {"server": "apache", "names": re.findall(r"(?im)^\s*Server(?:Name|Alias)\s+(.+)$", body),
                 "listen": [hdr.strip()], "roots": re.findall(r"(?im)^\s*DocumentRoot\s+\"?([^\"\s]+)", body),
                 "proxied_ports": [], "fastcgi": [], "autoindex": bool(re.search(r"(?im)^\s*Options\s+.*\+?Indexes", body)),
                 "hidden_files_blocked": False}
            for t in re.findall(r"(?im)^\s*ProxyPass(?:Match)?\s+\S+\s+(\S+)", body):
                d["proxied_ports"] += upstream_port(t, {})
            d["names"] = [n for line in d["names"] for n in line.split()]
            d["ports"] = sorted({int(p) for p in re.findall(r":(\d{2,5})", hdr)})
            d["tls"] = "SSLEngine on" in body
            sites.append(d)
    return sites


def caddy_sites():
    path = "/etc/caddy/Caddyfile"
    if not os.path.isfile(path):
        return []
    txt = open(path, encoding="utf-8", errors="replace").read()
    d = {"server": "caddy", "names": re.findall(r"(?m)^([a-z0-9.*:-]+\.[a-z]{2,}[^\s{]*)\s*\{", txt), "listen": ["80", "443"],
         "roots": re.findall(r"(?m)^\s*root\s+(?:\*\s+)?(\S+)", txt), "proxied_ports": [], "fastcgi": [], "autoindex": "browse" in txt,
         "hidden_files_blocked": False, "ports": [80, 443], "tls": True}
    for t in re.findall(r"(?m)^\s*(?:reverse_proxy|php_fastcgi)\s+(?:\S+\s+)?(\S+)", txt):
        d["proxied_ports"] += upstream_port(t if "://" in t else "http://" + t, {})
    return [d]


def glob_list(pattern):
    import glob
    return glob.glob(pattern)


def docker_containers():
    if not shutil.which("docker"):
        return []
    out = []
    for line in sh(["docker", "ps", "--no-trunc", "--format", "{{json .}}"], 30).splitlines():
        try:
            c = json.loads(line)
        except ValueError:
            continue
        labels = dict(kv.split("=", 1) for kv in (c.get("Labels") or "").split(",") if "=" in kv)
        ports = []
        for host, hport, cport, proto in re.findall(r"(?:(\[?[0-9a-fA-F:.]*\]?):)?(\d+)->(\d+)/(tcp|udp)", c.get("Ports", "")):
            ports.append({"host_ip": host.strip("[]") or "0.0.0.0", "host_port": int(hport), "container_port": int(cport), "proto": proto})
        out.append({"id": c.get("ID", "")[:12], "name": c.get("Names", ""), "image": c.get("Image", ""), "ports": ports,
                    "workdir": labels.get("com.docker.compose.project.working_dir"),
                    "compose_service": labels.get("com.docker.compose.service")})
    return out


# ------------------------------------------------------------------ 4. sondes locales non destructives
def tcp_exchange(ip, port, payload, n=256, timeout=3):
    try:
        with socket.create_connection((ip, port), timeout=timeout) as s:
            s.settimeout(timeout)
            if payload:
                s.sendall(payload)
            return s.recv(n)
    except OSError:
        return None


class SNIConn(http.client.HTTPSConnection):
    def __init__(self, ip, port, sni, **kw):
        super().__init__(ip, port, **kw)
        self._sni = sni

    def connect(self):
        sock = socket.create_connection((self.host, self.port), self.timeout)
        self.sock = self._context.wrap_socket(sock, server_hostname=self._sni)


def http_get(ip, port, tls, host=None, path="/", n=4096):
    ctx = ssl.create_default_context()
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    try:
        conn = SNIConn(ip, port, host or None, timeout=4, context=ctx) if tls else http.client.HTTPConnection(ip, port, timeout=4)
        conn.request("GET", path, headers={"Host": host or ip, "User-Agent": "vulnwatch-selfcheck/1.0", "Connection": "close"})
        # Infos TLS lues avant la réponse : http.client ferme le socket dès que le serveur annonce « close »
        tls_version = conn.sock.version() if tls and conn.sock else None
        der = conn.sock.getpeercert(binary_form=True) if tls and conn.sock else None
        r = conn.getresponse()
        body = r.read(n)
        res = {"status": r.status, "headers": {k.lower(): v for k, v in r.getheaders()}, "body": body}
        if tls:
            res["tls_version"] = tls_version
            if der:
                pem = ssl.DER_cert_to_PEM_cert(der)
                txt = sh(["openssl", "x509", "-noout", "-enddate", "-subject", "-issuer"], 10, inp=pem)
                end = re.search(r"notAfter=(.+)", txt)
                if end:
                    try:
                        exp = dt.datetime.strptime(end.group(1).strip(), "%b %d %H:%M:%S %Y %Z")
                        res["cert_days"] = (exp - dt.datetime.utcnow()).days
                    except ValueError:
                        pass
                subj = re.search(r"subject=(.+)", txt)
                iss = re.search(r"issuer=(.+)", txt)
                res["cert_subject"] = short(subj.group(1) if subj else "", 120)
                res["cert_self_signed"] = bool(subj and iss and subj.group(1).strip() == iss.group(1).strip())
        conn.close()
        return res
    except Exception:
        return None


SENSITIVE_PATHS = [
    ("/.git/HEAD", "git_exposed", lambda r: r["status"] == 200 and (r["body"].startswith(b"ref:") or re.match(rb"^[0-9a-f]{40}\s*$", r["body"]))),
    ("/.env", "env_exposed", lambda r: r["status"] == 200 and b"<html" not in r["body"][:300].lower()
     and re.search(rb"(?m)^[A-Z][A-Z0-9_]{2,}=", r["body"]) is not None),
    ("/server-status", "server_status", lambda r: r["status"] == 200 and (b"Server Status" in r["body"] or b"Active connections" in r["body"])),
    ("/nginx_status", "server_status", lambda r: r["status"] == 200 and b"Active connections" in r["body"]),
    ("/phpinfo.php", "phpinfo", lambda r: r["status"] == 200 and (b"phpinfo()" in r["body"] or b"PHP Version" in r["body"])),
    ("/info.php", "phpinfo", lambda r: r["status"] == 200 and (b"phpinfo()" in r["body"] or b"PHP Version" in r["body"])),
    ("/actuator/env", "actuator_env", lambda r: r["status"] == 200 and b"propertySources" in r["body"]),
    ("/debug/pprof/", "pprof", lambda r: r["status"] == 200 and b"pprof" in r["body"]),
    ("/phpmyadmin/", "phpmyadmin", lambda r: r["status"] == 200 and b"phpMyAdmin" in r["body"]),
    ("/metrics", "metrics", lambda r: r["status"] == 200 and b"# HELP" in r["body"]),
    ("/.DS_Store", "ds_store", lambda r: r["status"] == 200 and r["body"][:8] == b"\x00\x00\x00\x01Bud1"),
]
SECURITY_HEADERS = ["content-security-policy", "x-content-type-options", "x-frame-options", "strict-transport-security"]


def probe_http(ip, port, hosts, tls_hint=None):
    """Retourne la liste des résultats par hôte virtuel (au plus 4)."""
    results = []
    for host in (hosts or [None])[:4]:
        modes = [tls_hint] if tls_hint is not None else [False, True]
        for tls in modes:
            r = http_get(ip, port, tls, host)
            if r is None:
                continue
            item = {"host": host or ip, "tls": tls, "status": r["status"], "server": r["headers"].get("server", ""),
                    "powered_by": r["headers"].get("x-powered-by", ""), "location": short(r["headers"].get("location", ""), 120),
                    "missing_headers": [h for h in SECURITY_HEADERS if h not in r["headers"] and (tls or h != "strict-transport-security")],
                    "auth": r["status"] in (401, 403) or bool(re.search(r"login|signin|auth", r["headers"].get("location", ""), re.I)),
                    "dir_listing": b"<title>Index of /" in r["body"] or b"Directory listing for" in r["body"],
                    "findings": []}
            for k in ("tls_version", "cert_days", "cert_subject", "cert_self_signed"):
                if k in r:
                    item[k] = r[k]
            if "cluster_name" in r["body"].decode("utf-8", "replace") and r["status"] == 200:
                item["findings"].append("es_noauth")
            if b'"ApiVersion"' in r["body"]:
                item["findings"].append("docker_api")
            if b'"couchdb"' in r["body"].lower():
                item["findings"].append("couch_noauth")
            for path, key, check in SENSITIVE_PATHS:
                rr = http_get(ip, port, tls, host, path, 1024)
                try:
                    if rr and check(rr):
                        item["findings"].append(key)
                except Exception:
                    pass
            results.append(item)
            break
    return results


def probe_tcp(ip, port):
    """Protocoles non HTTP connus. Retourne (banner, [constats])."""
    if port == 6379 or port == 6380:
        r = tcp_exchange(ip, port, b"PING\r\n", 64)
        if r is not None:
            return short(r.decode("utf-8", "replace").strip(), 60), (["redis_noauth"] if r.startswith(b"+PONG") else [])
    if port == 11211:
        r = tcp_exchange(ip, port, b"version\r\n", 64)
        if r is not None:
            return short(r.decode("utf-8", "replace").strip(), 60), (["memcached_open"] if r.startswith(b"VERSION") else [])
    r = tcp_exchange(ip, port, None, 160, timeout=2)
    if r:
        txt = re.sub(r"[^\x20-\x7e]+", " ", r.decode("latin-1")).strip()
        return short(txt, 100), []
    return "", []


# ------------------------------------------------------------------ 5. projets
def find_root(path):
    if not path:
        return None
    p = os.path.realpath(path)
    stops = {"/", "/home", "/srv", "/var/www", "/opt", "/var", "/usr", "/root", "/etc", "/tmp", "/var/lib"}
    for _ in range(7):
        if p in stops:
            break
        if any(os.path.exists(os.path.join(p, m)) for m in MARKERS):
            return p
        p = os.path.dirname(p)
    rp = os.path.realpath(path)
    return rp if rp not in stops and not rp.startswith(("/usr/", "/proc", "/sys", "/etc")) else None


def file_hash(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()[:16]


def scan_project(root):
    files, lockfiles, langs, envs, gitdirs = {}, [], Counter(), [], []
    for dirpath, dirnames, filenames in os.walk(root):
        rel_dir = os.path.relpath(dirpath, root)
        if ".git" in dirnames:
            gitdirs.append(rel_dir)
        dirnames[:] = [d for d in dirnames if d not in SKIP_DIRS and not d.startswith(".")]
        for fn in filenames:
            p = os.path.join(dirpath, fn)
            rel = os.path.normpath(os.path.join(rel_dir, fn))
            if fn == ".env" or (fn.startswith(".env.") and not fn.endswith(".example")):
                envs.append(rel)
                continue
            if fn in LOCKFILES:
                lockfiles.append(rel)
            ext = os.path.splitext(fn)[1].lower()
            if ext not in CODE_EXT and fn not in SPECIAL_NAMES:
                continue
            try:
                st = os.lstat(p)
            except OSError:
                continue
            if not os.path.isfile(p) or os.path.islink(p) or st.st_size > 262144 or fn.endswith((".min.js", ".map", "-lock.json")):
                continue
            try:
                files[rel] = file_hash(p)
            except OSError:
                continue
            langs[ext] += 1
        if len(files) >= 5000:
            break
    return files, lockfiles, langs, envs, gitdirs


def review_relevant(rel):
    fn = os.path.basename(rel)
    return os.path.splitext(fn)[1].lower() in REVIEW_EXT or fn in REVIEW_NAMES


def read_text(path, limit=262144):
    try:
        with open(path, "rb") as f:
            raw = f.read(limit)
    except OSError:
        return ""
    if b"\0" in raw[:4096]:
        return ""
    return raw.decode("utf-8", "replace")


def analyze_code(root, files, changed):
    """Secrets, puits dangereux (avec contexte expurgé) et routes. Fichiers modifiés en premier."""
    secrets, sinks, routes, sink_files, route_files = [], [], [], Counter(), set()
    order = sorted(files, key=lambda f: (f not in changed, f))
    for rel in order:
        txt = read_text(os.path.join(root, rel))
        if not txt:
            continue
        for kind, line in find_secrets(txt):
            if len(secrets) < 40:
                secrets.append({"file": rel, "line": line, "type": kind})
        ext = os.path.splitext(rel)[1].lower()
        if ext not in REVIEW_EXT:
            continue
        lines = txt.splitlines()
        for i, l in enumerate(lines):
            if len(l) > 1000:
                continue
            for label, rx in SINKS:
                if rx.search(l):
                    sink_files[rel] += 1
                    if len(sinks) < 50:
                        ctx = "\n".join("%5d  %s" % (j + 1, short(redact(lines[j]), 160)) for j in range(max(0, i - 3), min(len(lines), i + 4)))
                        sinks.append({"file": rel, "line": i + 1, "type": label, "context": ctx})
                    break
            for rx in ROUTES:
                m = rx.search(l)
                if m:
                    route_files.add(rel)
                    if len(routes) < 120:
                        routes.append("%s:%d  %s" % (rel, i + 1, short(" ".join(g for g in m.groups() if g), 120)))
                    break
    return secrets, sinks, routes, sink_files, route_files


# ------------------------------------------------------------------ 6. dépendances (OSV)
def parse_lockfile(path):
    name = os.path.basename(path)
    txt = read_text(path, 20_000_000)
    pk = []
    try:
        if name == "package-lock.json":
            data = json.loads(txt)
            for k, v in (data.get("packages") or {}).items():
                if k.startswith("node_modules/") or "/node_modules/" in k:
                    if not v.get("dev") and v.get("version"):
                        pk.append(("npm", k.split("node_modules/")[-1], v["version"]))
            if not pk:
                def rec(deps):
                    for n, v in (deps or {}).items():
                        if not v.get("dev") and v.get("version"):
                            pk.append(("npm", n, v["version"]))
                        rec(v.get("dependencies"))
                rec(data.get("dependencies"))
        elif name == "yarn.lock":
            for spec, ver in re.findall(r'(?m)^"?((?:@[^@\s/"]+/)?[^@\s"]+)@[^\n]*:\n\s+version:? "?([^"\s]+)', txt):
                pk.append(("npm", spec, ver))
        elif name == "pnpm-lock.yaml":
            for n, ver in re.findall(r"(?m)^\s{2}'?/?((?:@[^/\s]+/)?[^@\s/']+)@(\d[\w.+-]*)", txt):
                pk.append(("npm", n, ver))
        elif name == "requirements.txt":
            for n, ver in re.findall(r"(?m)^\s*([A-Za-z0-9_.\-\[\]]+)\s*==\s*([\w.+!-]+)", txt):
                pk.append(("PyPI", n.split("[")[0], ver))
        elif name in ("poetry.lock", "uv.lock", "Cargo.lock"):
            eco = "crates.io" if name == "Cargo.lock" else "PyPI"
            for block in txt.split("[[package]]")[1:]:
                n = re.search(r'(?m)^name = "([^"]+)"', block)
                v = re.search(r'(?m)^version = "([^"]+)"', block)
                if n and v and 'category = "dev"' not in block:
                    pk.append((eco, n.group(1), v.group(1)))
        elif name == "Pipfile.lock":
            for n, v in (json.loads(txt).get("default") or {}).items():
                if str(v.get("version", "")).startswith("=="):
                    pk.append(("PyPI", n, v["version"][2:]))
        elif name == "composer.lock":
            for p in json.loads(txt).get("packages", []):
                pk.append(("Packagist", p.get("name"), str(p.get("version", "")).lstrip("v")))
        elif name == "Gemfile.lock":
            for n, ver in re.findall(r"(?m)^    ([A-Za-z0-9_.-]+) \((\d[^)]*)\)$", txt):
                pk.append(("RubyGems", n, ver))
        elif name == "go.mod":
            for n, ver in re.findall(r"(?m)^\s*(?:require\s+)?([a-z0-9.-]+\.[a-z]+/[^\s]+)\s+v([^\s]+)", txt):
                pk.append(("Go", n, ver))
    except (ValueError, AttributeError):
        pass
    return sorted({p for p in pk if p[1] and p[2]})


def osv_query(packages):
    """{(eco, name, version): [ids]} via /v1/querybatch (identifiants seulement)."""
    res = {}
    for i in range(0, len(packages), 500):
        batch = packages[i:i + 500]
        body = json.dumps({"queries": [{"package": {"ecosystem": e, "name": n}, "version": v} for e, n, v in batch]}).encode()
        req = urllib.request.Request("https://api.osv.dev/v1/querybatch", data=body,
                                     headers={"Content-Type": "application/json", "User-Agent": "vulnwatch/1.0"})
        with urllib.request.urlopen(req, timeout=60) as r:
            data = json.load(r)
        for pkg, result in zip(batch, data.get("results", [])):
            ids = [v["id"] for v in (result or {}).get("vulns", []) if "id" in v]
            if ids:
                res[pkg] = ids
    return res


def osv_details(vid, budget):
    os.makedirs(os.path.join(CACHE_DIR, "osv"), exist_ok=True)
    path = os.path.join(CACHE_DIR, "osv", re.sub(r"[^\w.-]", "_", vid) + ".json")
    fresh = os.path.exists(path) and (dt.datetime.now().timestamp() - os.path.getmtime(path)) < 30 * 86400
    if fresh or budget[0] <= 0:
        return load_json(path, None)
    budget[0] -= 1
    try:
        with urllib.request.urlopen(urllib.request.Request("https://api.osv.dev/v1/vulns/" + vid,
                                                           headers={"User-Agent": "vulnwatch/1.0"}), timeout=30) as r:
            data = json.load(r)
        write_json(path, data, 0o600)
        return data
    except Exception:
        return load_json(path, None)


OSV_SEV = {"CRITICAL": "critique", "HIGH": "haute", "MODERATE": "moyenne", "MEDIUM": "moyenne", "LOW": "faible"}


def deps_vulns(root, lockfiles, budget):
    pkgs = []
    for lf in lockfiles:
        pkgs += parse_lockfile(os.path.join(root, lf))
    pkgs = sorted(set(pkgs))[:3000]
    if not pkgs or not OSV_ENABLED:
        return {"packages": len(pkgs), "vulns": [], "error": None if pkgs else "aucun fichier de dépendances"}
    try:
        hits = osv_query(pkgs)
    except Exception as exc:
        return {"packages": len(pkgs), "vulns": [], "error": "OSV injoignable : %s" % short(exc, 120)}
    vulns = []
    for (eco, name, ver), ids in hits.items():
        for vid in ids[:5]:
            d = osv_details(vid, budget) or {}
            sev = OSV_SEV.get(str((d.get("database_specific") or {}).get("severity", "")).upper(), "?")
            fixed = sorted({ev["fixed"] for a in d.get("affected", []) if (a.get("package") or {}).get("name", "").lower() == name.lower()
                            for r in a.get("ranges", []) for ev in r.get("events", []) if "fixed" in ev})
            vulns.append({"ecosystem": eco, "package": name, "version": ver, "id": vid,
                          "aliases": [a for a in d.get("aliases", []) if a.startswith("CVE-")][:3],
                          "severity": sev, "summary": short(d.get("summary") or d.get("details", ""), 160),
                          "fixed": fixed[:3]})
    vulns.sort(key=lambda v: (SEV_ORDER.index(v["severity"]) if v["severity"] in SEV_ORDER else 5, v["package"]))
    return {"packages": len(pkgs), "vulns": vulns, "error": None}


def framework_hints(root):
    hints = []
    pj = load_json(os.path.join(root, "package.json"), {})
    deps = {**(pj.get("dependencies") or {})}
    for k in ("express", "fastify", "koa", "next", "@nestjs/core", "nuxt", "hapi", "socket.io", "sequelize", "mongoose", "prisma", "pg", "mysql2"):
        if k in deps:
            hints.append("%s %s" % (k, deps[k]))
    req = read_text(os.path.join(root, "requirements.txt")) + read_text(os.path.join(root, "pyproject.toml"))
    for k in ("django", "flask", "fastapi", "sqlalchemy", "jinja2", "aiohttp", "tornado"):
        if re.search(r"(?im)^\W*%s\b" % k, req):
            hints.append(k)
    comp = load_json(os.path.join(root, "composer.json"), {}).get("require") or {}
    for k in ("laravel/framework", "symfony/framework-bundle", "slim/slim"):
        if k in comp:
            hints.append("%s %s" % (k, comp[k]))
    if os.path.exists(os.path.join(root, "wp-config.php")) or os.path.exists(os.path.join(root, "wp-login.php")):
        hints.append("WordPress")
    return hints


# ------------------------------------------------------------------ 7. assemblage
def main():
    os.makedirs(SVC_DIR, exist_ok=True)
    shutil.rmtree(REVIEW, ignore_errors=True)
    os.makedirs(REVIEW, exist_ok=True)
    cache = load_json(os.path.join(STATE, "services-cache.json"), {"projects": {}})
    cproj = cache.get("projects", {})

    net_info()
    socks = parse_sockets()
    fw = Firewall()
    sites = nginx_sites() + apache_sites() + caddy_sites()
    containers = docker_containers()
    docker_pub = {(p["host_port"], p["proto"]): c for c in containers for p in c["ports"] if scope(p["host_ip"]) != "locale"}
    proxied = {}  # port -> [site]
    for s in sites:
        for p in s["proxied_ports"]:
            proxied.setdefault(p, []).append(s)
    host_ip = (re.search(r"\bsrc (\S+)", sh(["ip", "route", "get", "1.1.1.1"])) or [None, None])[1]
    # Un site qui n'écoute qu'en local (ex. 127.0.0.1:8443 derrière un « stream » ssl_preread sur 443)
    # est exposé par les ports publics du serveur web.
    web_public_ports = sorted({s["port"] for s in socks if s["proto"] == "tcp" and scope(s["addr"]) != "locale"
                               and any(n in WEBSERVERS for n, _ in s["procs"])})

    def front_ports_of(site):
        return web_public_ports if site.get("loopback_only") else site["ports"]

    # Services regroupés par port/protocole
    services = {}
    for s in socks:
        key = (s["proto"], s["port"])
        svc = services.setdefault(key, {"proto": s["proto"], "port": s["port"], "binds": set(), "pids": {}})
        svc["binds"].add(s["addr"])
        for name, pid in s["procs"]:
            svc["pids"].setdefault(name, pid)
    findings, svc_list, projects = [], [], {}

    def add_finding(key, service, extra="", sev=None):
        sev0, title, detail, fix = CHECKS[key]
        findings.append({"check": key, "severity": sev or sev0, "title": title, "service": service,
                         "detail": (detail + (" " + extra if extra else "")).strip(), "fix": fix})

    def add_project(root, origin, svc_label, exposure):
        if not root or not os.path.isdir(root):
            return
        pid = hashlib.sha1(root.encode()).hexdigest()[:8] + "-" + re.sub(r"[^\w.-]", "_", os.path.basename(root) or "racine")[:30]
        p = projects.setdefault(pid, {"id": pid, "path": root, "origins": [], "services": [], "exposure": "locale"})
        p["origins"].append(origin)
        p["services"].append(svc_label)
        order = ["locale", "filtré", "privée/vpn", "incertain", "restreint", "public"]
        if order.index(exposure) > order.index(p["exposure"]):
            p["exposure"] = exposure

    public_any = False
    for (proto, port), svc in sorted(services.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        bscope = max((scope(b) for b in svc["binds"]), key=lambda x: SCOPE_RANK[x])
        procs = [proc_info(pid) for pid in list(svc["pids"].values())[:2]]
        main_p = procs[0] if procs else {}
        comm = main_p.get("comm") or next(iter(svc["pids"]), "?")
        label = "%s/%d (%s)" % (proto, port, comm)
        is_docker = (port, proto) in docker_pub
        fwv = fw.verdict(port, proto, docker=is_docker, fams=bind_families(svc["binds"]))
        via = ""
        if is_docker:
            exposure = {"bloqué": "filtré", "restreint": "restreint", "incertain": "incertain"}.get(fwv, "public")
            via = "port publié par Docker : seul un filtrage en prerouting s'applique (input est contourné)"
            if fw.effective and exposure == "public":
                add_finding("docker_bypass", label, "Conteneur : %s." % docker_pub[(port, proto)]["name"])
        elif bscope == "locale":
            fronts = proxied.get(port, [])
            exposure = "locale"
            if fronts:
                front_ports = sorted({p for f in fronts for p in front_ports_of(f)})
                exposure = "public" if any(fw.verdict(fp, "tcp") in ("autorisé", "aucun pare-feu", "incertain") for fp in front_ports or [80]) else "restreint"
                via = "derrière %s (%s)" % (fronts[0]["server"], ", ".join((fronts[0]["names"] or ["?"])[:3]))
        elif bscope in ("privée", "vpn"):
            exposure = "privée/vpn" if fwv != "bloqué" else "filtré"
        else:
            exposure = {"autorisé": "public", "aucun pare-feu": "public", "restreint": "restreint",
                        "incertain": "incertain", "bloqué": "filtré"}[fwv]
        if exposure == "public" and bscope in ("toutes", "publique"):
            public_any = True
        entry = {"proto": proto, "port": port, "binds": sorted(svc["binds"]), "bind_scope": bscope, "firewall": fwv,
                 "exposure": exposure, "via": via, "process": comm, "user": main_p.get("user"), "exe": main_p.get("exe"),
                 "package": main_p.get("package"), "cmdline": main_p.get("cmdline"), "probes": [], "banner": ""}
        # Sondes (TCP uniquement ; on vise l'IP de la machine plutôt que 127.0.0.1 quand c'est possible,
        # pour ne pas bénéficier des règles « allow 127.0.0.1 »)
        if proto == "tcp" and exposure not in ("filtré", "locale"):
            target = "127.0.0.1"
            if bscope == "toutes" and host_ip:
                target = host_ip
            elif bscope not in ("toutes", "locale"):
                target = sorted(svc["binds"])[0]
            hosts = [n for s in sites if port in s["ports"] for n in s["names"] if "*" not in n and "~" not in n][:4]
            banner, tcp_f = probe_tcp(target, port)
            entry["banner"] = banner
            for k in tcp_f:
                add_finding(k, label, sev="moyenne" if exposure == "privée/vpn" else None)
            # Un serveur qui parle en premier (SSH, SMTP, MySQL…) n'est pas un serveur HTTP
            if not banner and port not in (22, 25, 53, 3306, 5432, 6379, 11211, 27017):
                entry["probes"] = probe_http(target, port, hosts)
            for pr in entry["probes"]:
                where = "%s (%s)" % (label, pr["host"])
                for k in sorted(set(pr["findings"])):
                    add_finding(k, where)
                if pr.get("dir_listing"):
                    add_finding("dir_listing", where)
                if exposure in ("public", "incertain"):
                    if pr.get("cert_days") is not None:
                        if pr["cert_days"] < 0:
                            add_finding("tls_expired", where)
                        elif pr["cert_days"] < 14:
                            add_finding("tls_expiring", where, "Expire dans %d jours." % pr["cert_days"])
                    if pr.get("tls_version") in ("TLSv1", "TLSv1.1"):
                        add_finding("tls_old", where, pr["tls_version"])
                    if not pr["tls"] and pr["status"] < 300 and not entry["via"]:
                        add_finding("http_plain", where)
                    if len(pr["missing_headers"]) >= 2 and pr["status"] < 400:
                        add_finding("headers", where, "Manquants : " + ", ".join(pr["missing_headers"]) + ".")
                    leak = [v for v in (pr["server"], pr["powered_by"]) if re.search(r"\d", v or "")]
                    if leak:
                        add_finding("version_leak", where, " / ".join(short(x, 60) for x in leak))
        if port in SENSITIVE_PORTS and exposure in ("public", "incertain") and not any(f["service"] == label and f["severity"] == "critique" for f in findings):
            add_finding("db_exposed", label, "%s sur le port %d." % (SENSITIVE_PORTS[port], port))
        # Projets derrière ce service
        if exposure not in ("filtré", "locale"):
            for pi in procs:
                c = pi.get("comm", "")
                if INTERPRETERS.match(c) or (pi.get("exe") and not pi.get("package") and c not in WEBSERVERS and c != "docker-proxy"):
                    script = next((a for a in pi.get("argv", [])[1:] if re.search(r"\.(js|mjs|cjs|ts|py|php|rb)$", a)), None)
                    base = os.path.dirname(os.path.join(pi.get("cwd", "/"), script)) if script else pi.get("cwd")
                    root = find_root(base)
                    if root:
                        add_project(root, "processus %s" % c, label, exposure)
                    if pi.get("uid") == 0 and exposure in ("public", "incertain", "restreint"):
                        add_finding("root_service", label, "Processus %s (pid %s)." % (c, pi.get("pid")))
            if c_in := next((c for c in containers for p in c["ports"] if p["host_port"] == port), None):
                if c_in.get("workdir"):
                    add_project(c_in["workdir"], "conteneur %s (%s)" % (c_in["name"], c_in["image"]), label, exposure)
        svc_list.append(entry)

    for s in sites:
        exp = "public" if any(fw.verdict(p, "tcp") in ("autorisé", "aucun pare-feu", "incertain") for p in front_ports_of(s) or [80]) else "restreint"
        for r in s["roots"]:
            if os.path.isdir(r):
                if not s["hidden_files_blocked"] and s["server"] == "nginx":
                    for hidden in (".env", ".git"):
                        if os.path.exists(os.path.join(r, hidden)):
                            add_finding("env_in_webroot", "%s %s" % (s["server"], ", ".join(s["names"][:2]) or r),
                                        "%s présent dans %s et aucune règle nginx ne bloque les fichiers cachés." % (hidden, r))
                add_project(find_root(r) or r, "racine web %s (%s)" % (s["server"], ", ".join(s["names"][:2]) or "défaut"),
                            "%s:%s" % (s["server"], ",".join(map(str, s["ports"]))), exp)
    for p in EXTRA_PATHS:
        add_project(os.path.realpath(p), "chemin ajouté (SERVICE_EXTRA_PATHS)", "configuré", "public")
    if not fw.effective and public_any:
        add_finding("no_firewall", "machine")

    # Analyse des projets
    osv_budget = [60]
    staged_total = 0
    candidates = []
    for pid, p in projects.items():
        files, lockfiles, langs, envs, gitdirs = scan_project(p["path"])
        prev = cproj.get(pid, {})
        prev_hashes = prev.get("file_hashes") or {}
        changed = sorted([f for f in files if prev_hashes.get(f) != files[f]])
        deleted = sorted([f for f in prev_hashes if f not in files])
        relevant_changed = [f for f in changed if review_relevant(f)]
        server_code = any(e in SERVER_EXT for e in langs) and not (set(langs) <= {".js", ".html", ".htm", ".json", ".css"} and "package.json" not in files)
        secrets, sinks, routes, sink_files, route_files = analyze_code(p["path"], files, set(changed))
        deps = deps_vulns(p["path"], lockfiles, osv_budget)
        p.update({"languages": dict(langs.most_common(6)), "files": len(files), "lockfiles": lockfiles, "frameworks": framework_hints(p["path"]),
                  "env_files": envs[:10], "git_dirs": gitdirs[:5], "secrets": secrets, "sinks": sinks, "routes": routes, "deps": deps,
                  "server_code": server_code, "changed": len(changed), "deleted": len(deleted),
                  "last_review": prev.get("last_review"), "previous_issues": [
                      {"id": i, **{k: v for k, v in iss.items() if k in ("title", "severity", "category", "location")}}
                      for i, iss in (prev.get("issues") or {}).items() if iss.get("status", "ouvert") == "ouvert"][:30]})
        if secrets:
            add_finding("secrets", "projet %s" % p["path"], "%d occurrence(s) : %s." % (len(secrets), ", ".join(
                sorted({"%s (%s)" % (s["file"], s["type"]) for s in secrets})[:6])))
        if deps["vulns"]:
            worst = deps["vulns"][0]["severity"]
            add_finding("deps", "projet %s" % p["path"], "%d vulnérabilité(s) dans %d paquet(s), ex. %s." % (
                len(deps["vulns"]), len({v["package"] for v in deps["vulns"]}),
                ", ".join("%s %s (%s)" % (v["package"], v["version"], v["aliases"][0] if v["aliases"] else v["id"]) for v in deps["vulns"][:4])),
                sev=worst if worst in SEV_ORDER else "haute")
        # Faut-il relire ce projet avec Claude ?
        reason = None
        if not server_code:
            reason = None
        elif not prev_hashes:
            reason, rtype = "jamais relu", "complète"
        elif relevant_changed or [d for d in deleted if review_relevant(d)]:
            reason, rtype = "%d fichier(s) de code modifié(s) depuis la relecture du %s" % (len(relevant_changed), prev.get("last_review", "?")), "incrémentale"
        else:
            last_full = prev.get("last_full_review") or prev.get("last_review")
            try:
                age = (dt.date.fromisoformat(TODAY) - dt.date.fromisoformat(last_full)).days
            except (TypeError, ValueError):
                age = 9999
            if age > FULL_WEEKS * 7:
                reason, rtype = "dernière relecture complète il y a %d jours" % age, "complète"
        p["review"] = {"needed": bool(reason), "reason": reason or ("pas de code serveur" if not server_code else
                                                                     "inchangé depuis la relecture du %s" % prev.get("last_review", "?"))}
        if reason and p["exposure"] in ("public", "incertain", "restreint", "privée/vpn"):
            prio = (["public", "incertain", "restreint", "privée/vpn"].index(p["exposure"]), 0 if rtype == "incrémentale" else 1)
            candidates.append((prio, pid, rtype, files, relevant_changed if rtype == "incrémentale" else [f for f in files if review_relevant(f)],
                               sink_files, route_files, prev_hashes, changed, deleted))
        p["_files"], p["_prev"], p["_changed"], p["_deleted"] = files, prev_hashes, changed, deleted

    candidates.sort()
    to_review = candidates[:MAX_PROJECTS]
    queued = [c[1] for c in candidates[MAX_PROJECTS:]]
    state = {"date": TODAY, "projects": {}}
    try:
        gid = grp.getgrnam("vulnwatch").gr_gid
    except KeyError:
        gid = 0
    for prio, pid, rtype, files, pool, sink_files, route_files, prev_hashes, changed, deleted in to_review:
        p = projects[pid]
        entry_names = re.compile(r"(^|/)(server|app|main|index|routes?|api|urls|views|controllers?|settings|config|wsgi|asgi)\b")
        pool = sorted(pool, key=lambda f: (-sink_files.get(f, 0), f not in route_files, not entry_names.search(f), f.count("/"), f))
        staged, size = [], 0
        dest_root = os.path.join(REVIEW, pid)
        for rel in pool:
            if len(staged) >= MAX_FILES or size >= MAX_BYTES:
                break
            txt = read_text(os.path.join(p["path"], rel), 200_000)
            if not txt:
                continue
            dest = os.path.join(dest_root, rel)
            os.makedirs(os.path.dirname(dest), exist_ok=True)
            with open(dest, "w", encoding="utf-8") as f:
                f.write(redact(txt))
            staged.append(rel)
            size += len(txt)
        staged_total += len(staged)
        # Empreintes à enregistrer SI Claude relit bien ce projet : fichiers relus + fichiers non pertinents
        # pour la sécurité ; un fichier modifié mais non relu (quota) garde son ancienne empreinte et
        # sera donc repris la semaine suivante.
        new_hashes = {f: h for f, h in prev_hashes.items() if f in files}
        for f in files:
            if f in staged or not review_relevant(f):
                new_hashes[f] = files[f]
        state["projects"][pid] = {"path": p["path"], "review_type": rtype, "staged": staged, "file_hashes": new_hashes}
        p["review"].update({"today": True, "type": rtype, "staged": staged, "not_staged": max(0, len(pool) - len(staged)),
                            "changed_files": [f for f in changed if review_relevant(f)][:100],
                            "deleted_files": [f for f in deleted if review_relevant(f)][:30]})
    for pid in queued:
        projects[pid]["review"]["queued"] = True

    # Permissions de la zone de relecture (lisible par vulnwatch, pas modifiable)
    for dirpath, dirnames, filenames in os.walk(REVIEW):
        os.chown(dirpath, 0, gid)
        os.chmod(dirpath, 0o750)
        for fn in filenames:
            fp = os.path.join(dirpath, fn)
            os.chown(fp, 0, gid)
            os.chmod(fp, 0o640)

    findings.sort(key=lambda f: SEV_ORDER.index(f["severity"]))
    for p in projects.values():
        for k in ("_files", "_prev", "_changed", "_deleted"):
            p.pop(k, None)
    out = {"date": TODAY, "host_ip": host_ip,
           "firewall": {"kind": fw.kind, "effective": fw.effective, "policies": fw.policies, "ufw": fw.ufw},
           "services": svc_list, "sites": sites, "containers": containers, "findings": findings,
           "projects": list(projects.values()), "review_today": [c[1] for c in to_review], "queued": queued}
    write_json(os.path.join(RUN, "services.json"), out)
    os.chown(os.path.join(RUN, "services.json"), 0, gid)
    write_json(os.path.join(SNAP, "services-state.json"), state, 0o600)
    write_markdown(out, gid)

    with open(os.path.join(SNAP, "ioc.txt"), "a", encoding="utf-8") as f:
        f.write("services_public=%d\n" % sum(1 for s in svc_list if s["exposure"] == "public"))
        f.write("services_critical=%d\n" % sum(1 for x in findings if x["severity"] == "critique"))
        f.write("projects_to_review=%d\n" % len(to_review))
    with open(DIGEST, "a", encoding="utf-8") as d:
        d.write("\n## 14. Services exposés (audit hebdomadaire)\n")
        d.write("- Pare-feu : %s, filtrage effectif : %s%s\n" % (fw.kind, "oui" if fw.effective else "NON",
                                                                (" ; " + " | ".join(fw.policies)) if fw.policies else ""))
        d.write("- « public » = joignable depuis le réseau local ou Internet (une restriction au LAN ou à des pays entiers "
                "compte comme public) ; « restreint » = quelques IP ou une interface VPN seulement.\n")
        for s in svc_list:
            if s["exposure"] != "locale" or s["via"]:
                d.write("- %s/%d %s · écoute %s · pare-feu %s · exposition **%s**%s\n" % (
                    s["proto"], s["port"], s["process"], ",".join(s["binds"])[:60], s["firewall"], s["exposure"],
                    (" · " + s["via"]) if s["via"] else ""))
        d.write("- Constats automatiques : %s. Projets à relire aujourd'hui : %d, en attente : %d.\n" % (
            ", ".join("%s %d" % (k, v) for k, v in Counter(x["severity"] for x in findings).items()) or "aucun",
            len(to_review), len(queued)))


def write_markdown(out, gid):
    """Fichiers lisibles par Claude (lignes courtes, Markdown)."""
    for fn in os.listdir(SVC_DIR):
        os.remove(os.path.join(SVC_DIR, fn))
    L = ["# Services exposés — %s" % out["date"], "",
         "Exposition = adresse d'écoute + estimation du pare-feu (nftables/ufw). **public** = joignable depuis le réseau "
         "local ou Internet : un service accessible au LAN, ou réservé à des pays entiers (géo-IP), est public. "
         "**restreint** = quelques IP précises ou une interface VPN seulement. Les sondes ont été faites depuis la machine "
         "elle-même (IP %s) : une vérification externe reste recommandée." % (out["host_ip"] or "?"), "",
         "## Pare-feu", "- Type : %s · filtrage effectif : %s" % (out["firewall"]["kind"], "oui" if out["firewall"]["effective"] else "NON")]
    L += ["- %s" % p for p in out["firewall"]["policies"]]
    if out["firewall"]["ufw"]:
        L += ["- ufw :", "```untrusted"] + out["firewall"]["ufw"][:25] + ["```"]
    L += ["", "## Services (port · processus · utilisateur · écoute · pare-feu · exposition)"]
    for s in out["services"]:
        L.append("- %s/%d · %s · %s · %s · %s · **%s**%s%s" % (
            s["proto"], s["port"], s["process"], s.get("user") or "?", ",".join(s["binds"])[:50], s["firewall"], s["exposure"],
            (" · " + s["via"]) if s["via"] else "", (" · paquet " + s["package"]) if s.get("package") else " · hors paquet"))
        if s.get("banner"):
            L.append("  - bannière : `%s`" % short(s["banner"], 90).replace("`", "'"))
        for pr in s["probes"]:
            L.append("  - HTTP%s %s → %s%s · serveur « %s »%s · en-têtes manquants : %s%s" % (
                "S" if pr["tls"] else "", pr["host"], pr["status"], (" → " + pr["location"]) if pr["location"] else "",
                short(pr["server"], 40), (" · " + short(pr["powered_by"], 40)) if pr["powered_by"] else "",
                ", ".join(pr["missing_headers"]) or "aucun",
                (" · cert %s j" % pr["cert_days"]) if "cert_days" in pr else ""))
    L += ["", "## Sites (serveurs web)"]
    for s in out["sites"]:
        L.append("- %s %s · ports %s · racines %s · proxy → %s · fichiers cachés bloqués : %s" % (
            s["server"], ", ".join(s["names"][:4]) or "(défaut)", s["ports"], ", ".join(s["roots"][:3]) or "-",
            s["proxied_ports"] or "-", "oui" if s["hidden_files_blocked"] else "non"))
    if out["containers"]:
        L += ["", "## Conteneurs"] + ["- %s · %s · ports %s" % (c["name"], c["image"], ", ".join(
            "%s:%d→%d" % (p["host_ip"], p["host_port"], p["container_port"]) for p in c["ports"]) or "-") for c in out["containers"]]
    L += ["", "## Constats automatiques (déjà vérifiés, inutile de les refaire)"]
    for i, f in enumerate(out["findings"]):
        L.append("- [D%d] %s · %s · %s — %s" % (i, f["severity"], f["title"], f["service"], short(f["detail"], 220)))
    L += ["", "## Projets"]
    for p in out["projects"]:
        r = p["review"]
        L.append("- `%s` %s · exposition %s · %s · %s" % (p["id"], p["path"], p["exposure"], ", ".join(p["frameworks"]) or "?",
                                                          ("À RELIRE (%s) → services/%s.md" % (r.get("type"), p["id"])) if r.get("today")
                                                          else ("en attente (quota)" if r.get("queued") else r["reason"])))
    with open(os.path.join(SVC_DIR, "overview.md"), "w", encoding="utf-8") as f:
        f.write("\n".join(L) + "\n")

    for p in out["projects"]:
        r = p["review"]
        if not r.get("today"):
            continue
        M = ["# Projet %s — %s" % (p["id"], p["path"]), "",
             "- Origine : %s" % "; ".join(sorted(set(p["origins"]))), "- Services : %s" % ", ".join(sorted(set(p["services"]))),
             "- Exposition : %s" % p["exposure"], "- Langages : %s" % p["languages"], "- Frameworks : %s" % (", ".join(p["frameworks"]) or "?"),
             "- Relecture : **%s** — %s" % (r["type"], r["reason"]),
             "- Copies expurgées à lire : %s/%s/<chemin relatif> (%d fichiers%s)" % (
                 REVIEW, p["id"], len(r["staged"]), (", %d non copiés faute de quota" % r["not_staged"]) if r["not_staged"] else ""),
             "- Fichiers .env présents (non copiés) : %s" % (", ".join(p["env_files"]) or "aucun"), ""]
        if r["type"] == "incrémentale":
            M += ["## Fichiers modifiés depuis la dernière relecture"] + ["- %s" % f for f in r["changed_files"]]
            if r["deleted_files"]:
                M += ["## Fichiers supprimés"] + ["- %s" % f for f in r["deleted_files"]]
            M.append("")
        if p["previous_issues"]:
            M += ["## Problèmes encore ouverts de la relecture précédente (vérifie s'ils sont corrigés quand le fichier a changé)"]
            M += ["- [%s] %s · %s · %s" % (i["id"], i.get("severity"), i.get("title"), i.get("location")) for i in p["previous_issues"]]
            M.append("")
        M += ["## Fichiers copiés"] + ["- %s" % f for f in r["staged"]] + [""]
        M += ["## Routes / points d'entrée détectés"] + ["- %s" % x for x in p["routes"][:120]] + [""]
        M += ["## Puits potentiellement dangereux (contexte expurgé)"]
        for s in p["sinks"]:
            M += ["### %s:%d — %s" % (s["file"], s["line"], s["type"]), "```untrusted", s["context"].replace("```", "'''"), "```"]
        M += ["", "## Secrets détectés (valeurs retirées des copies)"] + ["- %s:%d %s" % (s["file"], s["line"], s["type"]) for s in p["secrets"]]
        d = p["deps"]
        M += ["", "## Dépendances (OSV, hors dépendances de développement) : %d paquets%s" % (d["packages"], (" — " + d["error"]) if d.get("error") else "")]
        M += ["- %s %s %s · %s · %s · corrigé en %s" % (v["package"], v["version"], v["id"], ",".join(v["aliases"]) or "-", v["severity"],
                                                     ",".join(v["fixed"]) or "?") for v in d["vulns"][:25]]
        with open(os.path.join(SVC_DIR, p["id"] + ".md"), "w", encoding="utf-8") as f:
            f.write("\n".join(M) + "\n")
    for fn in os.listdir(SVC_DIR):
        os.chown(os.path.join(SVC_DIR, fn), 0, gid)
        os.chmod(os.path.join(SVC_DIR, fn), 0o640)
    os.chown(SVC_DIR, 0, gid)
    os.chmod(SVC_DIR, 0o750)


def firewall_summary():
    """Pour le digest QUOTIDIEN (collect.sh --> section 4) : sort d'une nouvelle connexion entrante,
    d'après le pare-feu, pour chaque port à l'écoute hors boucle locale et chaque port publié par
    Docker. Même calcul que l'audit du dimanche, sans sondes réseau ni lecture des projets."""
    def safe(v, n):  # noms de processus/conteneurs : choisis par qui les lance, donc non fiables
        return re.sub(r"[^\w.:@+/-]", "_", str(v or ""))[:n] or "?"

    net_info()
    fw = Firewall()
    svcs = {}
    for s in parse_sockets():
        if scope(s["addr"]) == "locale":
            continue
        g = svcs.setdefault((s["proto"], s["port"]), {"binds": set(), "procs": set()})
        g["binds"].add(s["addr"])
        g["procs"].update(safe(n, 30) for n, _ in s["procs"])
    docker_pub = {}
    for c in docker_containers():
        for p in c["ports"]:
            if scope(p["host_ip"]) != "locale":
                docker_pub[(p["proto"], p["host_port"])] = safe(c["name"], 40)
                svcs.setdefault((p["proto"], p["host_port"]), {"binds": set(), "procs": set()})["binds"].add(p["host_ip"])
    L = ["- Pare-feu : %s · filtrage effectif : %s" % (fw.kind, "oui" if fw.effective else "NON")]
    if fw.policies:
        L.append("  Chaînes de base : " + " | ".join(fw.policies))
        L.append("  Lecture : un paquet doit être accepté par CHAQUE chaîne de base d'un même hook. Une seule chaîne "
                 "en policy drop suffit donc à bloquer ce qu'elle n'autorise pas ; les chaînes en accept (Docker, LXC) "
                 "n'ouvrent rien. Le verdict par port ci-dessous tient compte de toutes les chaînes.")
    L.append("- Nouvelle connexion entrante, par port hors boucle locale (« autorisé » = joignable par tous ; un accès "
             "limité au réseau local ou à des pays entiers compte comme autorisé) :")
    for (proto, port), g in sorted(svcs.items(), key=lambda kv: (kv[0][1], kv[0][0])):
        bscope = max((scope(b) for b in g["binds"]), key=lambda x: SCOPE_RANK[x])
        dname = docker_pub.get((proto, port))
        fwv = fw.verdict(port, proto, docker=bool(dname), fams=bind_families(g["binds"]))
        if dname:
            exp = {"bloqué": "filtré", "restreint": "restreint", "incertain": "incertain"}.get(fwv, "public")
        elif bscope in ("privée", "vpn"):
            exp = "privée/vpn" if fwv != "bloqué" else "filtré"
        else:
            exp = {"autorisé": "public", "aucun pare-feu": "public", "restreint": "restreint",
                   "incertain": "incertain", "bloqué": "filtré"}[fwv]
        L.append("  %s/%d %s · écoute %s · pare-feu %s · exposition %s%s" % (
            proto, port, ",".join(sorted(g["procs"])) or "?", ",".join(sorted(g["binds"])), fwv, exp,
            (" · conteneur Docker %s (input contourné)" % dname) if dname else ""))
    print("\n".join(L))


if __name__ == "__main__":
    if sys.argv[1:] == ["--firewall"]:
        try:
            firewall_summary()
        except Exception as exc:
            print("- ⚠ Estimation du pare-feu impossible : %s" % short(exc, 200))
        sys.exit(0)
    try:
        main()
    except Exception as exc:  # l'audit quotidien ne doit jamais échouer à cause de ce module
        import traceback
        traceback.print_exc()
        with open(DIGEST, "a", encoding="utf-8") as d:
            d.write("\n## 14. Services exposés\n- ⚠ services.py a échoué : %s\n" % short(exc, 200))
        sys.exit(0)
