#!/usr/bin/env python3
"""VulnWatch — priorisation des CVE et triage (exécuté en root par collect.sh).

  prioritize.py cve     croise debsecan, CISA KEV, EPSS et le cache -> shortlist.json
                        + ajoute la section « 3. Vulnérabilités » au digest
  prioritize.py triage  lit les indicateurs (ioc.txt) -> triage.json (choix du modèle)

Bibliothèque standard uniquement.
"""
import datetime as dt
import glob
import json
import os
import re
import sys
import urllib.request
from collections import Counter

ENV = os.environ
SNAP = ENV.get("SNAP", "")
PREV = ENV.get("PREV", "")
RUN = ENV.get("RUN", "/var/lib/vulnwatch/run")
STATE = ENV.get("STATE", "/var/lib/vulnwatch/state")
CACHE_DIR = ENV.get("CACHE_DIR", "/var/lib/vulnwatch/cache")
DIGEST = ENV.get("DIGEST", os.path.join(RUN, "digest.md"))
TODAY = ENV.get("TODAY", dt.date.today().isoformat())
MODE = ENV.get("MODE", "QUOTIDIEN")


def env_int(name, default):
    try:
        return int(ENV.get(name, default))
    except ValueError:
        return default


SHORTLIST_MAX = env_int("SHORTLIST_MAX", 40)
RESEARCH_MAX = env_int("RESEARCH_MAX", 12)
SOFTWARE_CHECK_MAX = env_int("SOFTWARE_CHECK_MAX", 5)
EPSS_ENABLED = ENV.get("EPSS_ENABLED", "1") == "1"
REFRESH_DAYS = 30
SW_REFRESH_DAYS = 14

ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|TEMP-[0-9A-Za-z-]{1,40})$")
URG_RANK = {"high": 3, "medium": 2, "?": 1, "low": 1, "unimportant": 0}

# Indicateurs qui justifient le modèle « approfondi » (Sonnet)
DEEP_IOC = {
    "new_listening": "nouveau port en écoute",
    "new_suid": "nouveau fichier SUID/SGID",
    "new_suid_unowned": "SUID hors paquet",
    "pkg_files_modified_new": "binaire de paquet modifié",
    "uid0_extra": "compte uid 0 supplémentaire",
    "auth_files_changed": "fichiers d'authentification modifiés",
    "ssh_keys_changed": "clés SSH modifiées",
    "persistence_changed": "persistance modifiée (cron/systemd/APT/profils)",
    "new_enabled_units": "nouvelle unité systemd activée",
    "ld_preload": "ld.so.preload utilisé",
    "deleted_exe_unowned": "processus au binaire supprimé hors paquet",
    "proc_in_tmp": "processus lancé depuis un répertoire temporaire",
    "memfd_exec_new": "nouveau processus exécuté depuis la mémoire (memfd)",
    "exec_in_tmp_new": "nouvel exécutable dans /tmp",
    "ssh_login_new_ip": "connexion SSH depuis une IP inconnue",
    "suspicious_shell_conn": "shell ou outil de tunnel avec connexion réseau",
    "interp_conn_new": "interpréteur avec connexion réseau dans un contexte jamais vu",
    "account_changes": "gestion de comptes",
    "rkhunter_warnings": "avertissements rkhunter",
}


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def write_json(path, data):
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)


def days_since(iso):
    try:
        return (dt.date.fromisoformat(TODAY) - dt.date.fromisoformat(iso[:10])).days
    except (TypeError, ValueError):
        return None


def parse_debsecan(path):
    """Format « summary » : ID PAQUET (drapeaux…). Analyse tolérante."""
    out = {}
    try:
        f = open(path, encoding="utf-8", errors="replace")
    except OSError:
        return out
    with f:
        for line in f:
            parts = line.split()
            if len(parts) < 2 or not ID_RE.match(parts[0]):
                continue
            vid, pkg = parts[0], parts[1]
            rest = " ".join(parts[2:]).lower()
            e = out.setdefault(vid, {"pkgs": set(), "obs": set(), "remote": False, "urgency": "?"})
            e["pkgs"].add(pkg)
            if "obsolete" in rest:
                e["obs"].add(pkg)
            if "remotely exploitable" in rest:
                e["remote"] = True
            m = re.search(r"(low|medium|high)\s+urgency", rest)
            urg = m.group(1) if m else ("unimportant" if "unimportant" in rest else "?")
            if URG_RANK[urg] > URG_RANK[e["urgency"]] or e["urgency"] == "?":
                e["urgency"] = urg
    return out


EXEC_DIRS = ("/bin/", "/sbin/", "/usr/bin/", "/usr/sbin/", "/usr/libexec/", "/usr/games/", "/usr/local/bin/", "/usr/local/sbin/")
USRMERGE = ("/usr/lib/", "/usr/lib32/", "/usr/lib64/", "/usr/libx32/", "/usr/bin/", "/usr/sbin/")


def canon(path):
    """/usr/lib/x.so et /lib/x.so désignent le même fichier (usrmerge)."""
    for p in USRMERGE:
        if path.startswith(p):
            return path[4:]
    return path


def read_lines(path):
    try:
        with open(path, encoding="utf-8", errors="replace") as f:
            return [l.strip() for l in f if l.strip()]
    except OSError:
        return []


class OldVersions:
    """Paquets d'ancienne version dont les CVE ne sont pas analysées une par une.

    Un paquet est une « ancienne version » s'il est obsolète (absent de la suite, selon debsecan), si
    sa version installée n'existe dans aucun dépôt (vieux noyaux…), ou s'il est remplacé (son paquet
    source est installé dans une version plus récente via un autre binaire : libavutil59 / libavutil61), ET
    qu'il ne fournit aucune commande, qu'aucun processus n'a chargé un de ses fichiers, et qu'il ne
    s'agit ni du noyau en cours ni du plus récent installé. Ses CVE sont résumées en une seule
    recommandation : le purger.
    """

    def __init__(self, obsolete):
        self.obsolete = obsolete
        self.local = set(read_lines(os.path.join(SNAP, "local-pkgs.txt")))
        self.superseded = set(read_lines(os.path.join(SNAP, "superseded-pkgs.txt")))
        self.mapped = {canon(p) for p in read_lines(os.path.join(SNAP, "mapped-files.txt"))}
        # Versions protégées : noyau en cours, plus récent installé, et noyau de secours (le plus
        # récent parmi ceux plus anciens que le noyau en cours), pour pouvoir redémarrer dessus.
        def kkey(v):
            return [int(x) if x.isdigit() else x for x in re.split(r"(\d+)", v)]
        running = os.uname().release
        installed = sorted((f[len("/boot/vmlinuz-"):] for f in glob.glob("/boot/vmlinuz-*")), key=kkey)
        older = [v for v in installed if kkey(v) < kkey(running)]
        self.kernels = set()
        for rel in (running, ENV.get("KLATEST", ""), installed[-1] if installed else "", older[-1] if older else ""):
            if rel:
                self.kernels.add(rel.rsplit("-", 1)[0] if "-" in rel else rel)
        self.in_use = set()   # anciennes versions gardées car chargées par un processus
        self._cache = {}

    def _protected_kernel(self, pkg):
        return pkg.startswith("linux-") and any(re.search(r"-%s(-|$)" % re.escape(k), pkg) for k in self.kernels)

    def is_old(self, pkg):
        if pkg in self._cache:
            return self._cache[pkg]
        old = False
        if (pkg in self.obsolete or pkg in self.local or pkg in self.superseded) and not self._protected_kernel(pkg):
            files = []
            for lst in glob.glob("/var/lib/dpkg/info/%s.list" % glob.escape(pkg)) + \
                    glob.glob("/var/lib/dpkg/info/%s:*.list" % glob.escape(pkg)):
                files += read_lines(lst)
            if not files:
                old = True  # paquet déjà désinstallé (instantané précédent)
            elif any(f.startswith(EXEC_DIRS) for f in files):
                old = False  # fournit une commande : peut être lancé à tout moment
            elif any(canon(f) in self.mapped for f in files):
                self.in_use.add(pkg)
            else:
                old = True
        self._cache[pkg] = old
        return old

    def split(self, parsed):
        """-> (vulnérabilités actives, vulnérabilités ne touchant que des anciennes versions).
        Les paquets d'ancienne version sont retirés de la liste des paquets des CVE actives."""
        active, old = {}, {}
        for vid, e in parsed.items():
            keep = {p for p in e["pkgs"] if not self.is_old(p)}
            if keep:
                active[vid] = dict(e, pkgs=keep)
            else:
                old[vid] = e
        return active, old


def load_kev():
    data = load_json(os.path.join(CACHE_DIR, "kev.json"), {})
    kev = {}
    for v in data.get("vulnerabilities", []):
        cid = v.get("cveID")
        if cid:
            kev[cid] = {
                "date_added": v.get("dateAdded", ""),
                "ransomware": v.get("knownRansomwareCampaignUse", ""),
                "name": (v.get("vulnerabilityName") or "")[:120],
            }
    return kev, data.get("catalogVersion", "?")


def fetch_epss(cves):
    """Scores EPSS (FIRST.org), par lots de 50, mis en cache pour la journée."""
    path = os.path.join(CACHE_DIR, "epss-%s.json" % TODAY)
    cache = load_json(path, {})
    todo = [c for c in cves if c.startswith("CVE-") and c not in cache]
    for i in range(0, len(todo), 50):
        batch = todo[i:i + 50]
        url = "https://api.first.org/data/v1/epss?cve=" + ",".join(batch)
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "vulnwatch/1.0"})
            with urllib.request.urlopen(req, timeout=30) as r:
                payload = json.load(r)
            for d in payload.get("data", []):
                cache[d["cve"]] = [float(d.get("epss", 0)), float(d.get("percentile", 0))]
            for c in batch:
                cache.setdefault(c, [0.0, 0.0])
        except Exception as exc:  # réseau indisponible : on continue sans EPSS
            print("EPSS indisponible :", exc, file=sys.stderr)
            break
    write_json(path, cache)
    for old in os.listdir(CACHE_DIR):
        if old.startswith("epss-") and old != os.path.basename(path):
            try:
                os.remove(os.path.join(CACHE_DIR, old))
            except OSError:
                pass
    return cache


def needs_research(item, centry):
    if not centry:
        return True
    if item["kev"] and not centry.get("kev"):
        return True
    if item["fix_available"] and centry.get("status") == "pas_de_correctif":
        return True
    age = days_since(centry.get("last_researched"))
    return age is None or age > REFRESH_DAYS


def cmd_cve():
    raw_all = parse_debsecan(os.path.join(SNAP, "debsecan-all.txt"))
    fixed = set(parse_debsecan(os.path.join(SNAP, "debsecan-fixed.txt")))
    have_prev = bool(PREV) and os.path.exists(os.path.join(PREV, "debsecan-all.txt"))
    raw_prev = parse_debsecan(os.path.join(PREV, "debsecan-all.txt")) if have_prev else {}
    obsolete = set()
    for e in list(raw_all.values()) + list(raw_prev.values()):
        obsolete |= e["obs"]
    ov = OldVersions(obsolete)
    allv, old = ov.split(raw_all)
    prev = set(ov.split(raw_prev)[0])
    kev, kev_version = load_kev()

    # Anciennes versions : une seule recommandation (purge) au lieu de milliers de CVE
    old_pkgs = Counter()
    for vid, e in raw_all.items():
        for p in e["pkgs"]:
            if ov.is_old(p):
                old_pkgs[p] += 1
    # Tous les paquets de noyau versionnés hors noyau en cours / plus récent (même sans CVE listée :
    # une vieille image reste démarrable depuis le menu de GRUB)
    installed = [l.split()[2] for l in read_lines(os.path.join(SNAP, "pkg-sources.txt")) if len(l.split()) >= 3]
    old_kernels = sorted({p for p in old_pkgs if p.startswith("linux-")} | {
        p for p in installed
        if re.match(r"^linux-(image|headers|modules|modules-extra|base|kbuild|support)-\d", p) and not ov._protected_kernel(p)})
    old_others = [p for p, _ in old_pkgs.most_common() if not p.startswith("linux-")]
    old_versions = {
        "packages": len(old_pkgs),
        "cve_ignored": len(old),
        "kev_ignored": sorted(v for v in old if v in kev)[:15],
        "kernels": old_kernels,
        "others": [[p, old_pkgs[p]] for p in old_others][:40],
        "others_count": len(old_others),
        "in_use_kept": sorted(ov.in_use)[:30],
        "purge_kernels": ("sudo apt purge " + " ".join(old_kernels)) if old_kernels else "",
        "purge_others": ("sudo apt purge --simulate " + " ".join(sorted(old_others))) if old_others else "",
    }
    cache = load_json(os.path.join(STATE, "cache.json"), {"version": 1, "entries": {}})
    entries = cache.get("entries", {})

    def base_score(vid, e):
        s = URG_RANK.get(e["urgency"], 1) * 50
        if vid in kev:
            s += 1000
        if vid in fixed:
            s += 120
        if e["remote"]:
            s += 100
        if have_prev and vid not in prev:
            s += 50
        c = entries.get(vid, {})
        if c.get("status") == "ouverte" and c.get("severity") in ("critique", "haute"):
            s += 150
        return s

    candidates = []
    for vid, e in allv.items():
        is_new = have_prev and vid not in prev
        keep = (
            vid in kev
            or vid in fixed
            or (e["remote"] and e["urgency"] in ("high", "medium", "?"))
            or (is_new and e["urgency"] in ("high", "medium"))
            or entries.get(vid, {}).get("severity") in ("critique", "haute")
        )
        if keep:
            candidates.append((base_score(vid, e), vid))
    candidates.sort(reverse=True)
    candidates = candidates[:300]

    epss = fetch_epss([v for _, v in candidates]) if EPSS_ENABLED else {}

    items = []
    for s, vid in candidates:
        e = allv[vid]
        ep = epss.get(vid, [None, None])
        score = s + (int(ep[0] * 400) if ep[0] else 0)
        c = entries.get(vid)
        item = {
            "id": vid,
            "packages": sorted(e["pkgs"]),
            "urgency": e["urgency"],
            "remote": e["remote"],
            "fix_available": vid in fixed,
            "is_new": have_prev and vid not in prev,
            "kev": vid in kev,
            "kev_info": kev.get(vid),
            "epss": ep[0],
            "epss_percentile": ep[1],
            "score": score,
            "tracker": "https://security-tracker.debian.org/tracker/" + vid,
        }
        if c:
            item["cache"] = {k: c.get(k) for k in ("status", "severity", "summary_fr", "fix", "dsa", "last_researched") if c.get(k) is not None}
        item["_needs"] = needs_research(item, c)
        items.append(item)
    items.sort(key=lambda x: (not x["kev"], -x["score"]))

    quota = RESEARCH_MAX
    queued = []
    for it in items:
        need = it.pop("_needs")
        if need and quota > 0:
            it["research_today"] = True
            quota -= 1
        else:
            it["research_today"] = False
            if need:
                queued.append(it["id"])

    shortlist = [it for it in items if it["kev"] or it["research_today"]]
    for it in items:
        if len(shortlist) >= SHORTLIST_MAX:
            break
        if it not in shortlist:
            shortlist.append(it)

    resolved = []
    if have_prev:
        for vid in sorted(prev - set(allv)):
            if vid in entries or len(resolved) < 30:
                resolved.append({"id": vid, "cache": entries.get(vid, {}).get("summary_fr")})
        resolved = resolved[:50]

    # Logiciels hors apt à vérifier (versionnés uniquement)
    software_to_check = []
    try:
        with open(os.path.join(SNAP, "software.txt"), encoding="utf-8", errors="replace") as f:
            sw = [l.strip() for l in f if l.strip()]
    except OSError:
        sw = []
    for line in sw:
        kind = line.split(":", 1)[0]
        if kind not in ("docker-running", "podman-running", "pip", "npm", "snap", "flatpak"):
            continue
        if kind.endswith("-running") and (line.endswith(":latest") or ":" not in line.split(":", 1)[1].split("/")[-1]):
            continue  # pas de version exploitable
        key = "sw:" + line
        c = entries.get(key)
        age = days_since(c.get("last_researched")) if c else None
        if c is None or age is None or age > SW_REFRESH_DAYS:
            software_to_check.append({"key": key, "item": line, "cache": c and c.get("summary_fr")})
        if len(software_to_check) >= SOFTWARE_CHECK_MAX:
            break

    pkg_count = {}
    for e in allv.values():
        for p in e["pkgs"]:
            pkg_count[p] = pkg_count.get(p, 0) + 1
    top_pkgs = sorted(pkg_count.items(), key=lambda kv: -kv[1])[:10]

    stats = {
        "ids_total": len(allv),
        "cve_total": sum(1 for v in allv if v.startswith("CVE-")),
        "fixable": sum(1 for v in allv if v in fixed),
        "remote_high": sum(1 for e in allv.values() if e["remote"] and e["urgency"] == "high"),
        "new": sum(1 for v in allv if have_prev and v not in prev),
        "resolved": len(prev - set(allv)) if have_prev else 0,
        "kev": sum(1 for v in allv if v in kev),
        "candidates": len(candidates),
        "shortlist": len(shortlist),
        "research_today": sum(1 for it in shortlist if it["research_today"]),
        "queued": len(queued),
        "kev_catalog_version": kev_version,
        "debsecan_ok": os.path.getsize(os.path.join(SNAP, "debsecan-all.txt")) > 0 if os.path.exists(os.path.join(SNAP, "debsecan-all.txt")) else False,
        "first_run": not have_prev,
        "suite": ENV.get("SUITE", ""),
        "old_ids": len(old),
        "old_pkgs": len(old_pkgs),
    }
    # Toutes les vulnérabilités encore ouvertes déjà analysées (pour le rappel hebdomadaire)
    sev_rank = {"critique": 0, "haute": 1, "moyenne": 2, "faible": 3, "info": 4}
    open_cached = []
    for vid, e in allv.items():
        c = entries.get(vid)
        if c and c.get("status") in ("ouverte", "pas_de_correctif"):
            open_cached.append({"id": vid, "packages": sorted(e["pkgs"])[:3], "severity": c.get("severity", "?"),
                                "summary_fr": c.get("summary_fr", ""), "fix": c.get("fix", ""),
                                "first_seen": c.get("first_seen"), "days_open": days_since(c.get("first_seen")),
                                "kev": vid in kev, "fix_available": vid in fixed})
    open_cached.sort(key=lambda x: (not x["kev"], sev_rank.get(x["severity"], 5), -(x["days_open"] or 0)))

    write_json(os.path.join(RUN, "shortlist.json"), {
        "open_cached": open_cached[:300],
        "date": TODAY,
        "stats": stats,
        "items": shortlist,
        "queued": queued[:100],
        "resolved": resolved,
        "software_to_check": software_to_check,
        "top_packages": top_pkgs,
        "old_versions": old_versions,
    })

    kev_hits = [it for it in items if it["kev"]]
    with open(DIGEST, "a", encoding="utf-8") as d:
        d.write("\n## 3. Vulnérabilités connues (debsecan + CISA KEV + EPSS)\n")
        if not stats["debsecan_ok"]:
            d.write("- ⚠ debsecan n'a rien renvoyé (absent, hors ligne ou suite inconnue) : analyse CVE incomplète.\n")
        d.write("- %d identifiants ouverts (%d CVE), dont %d avec correctif disponible et %d exploitables à distance en urgence haute.\n"
                % (stats["ids_total"], stats["cve_total"], stats["fixable"], stats["remote_high"]))
        if have_prev:
            d.write("- Depuis l'instantané précédent : %d nouveaux, %d disparus (corrigés ou retirés).\n" % (stats["new"], stats["resolved"]))
        else:
            d.write("- Premier passage : pas de comparaison possible, la file d'attente se videra sur plusieurs jours.\n")
        d.write("- Catalogue KEV de la CISA (version %s) : %d CVE de la machine y figurent.\n" % (kev_version, len(kev_hits)))
        for it in kev_hits[:15]:
            d.write("  - %s (%s) — ajoutée au KEV le %s%s\n" % (
                it["id"], ", ".join(it["packages"][:3]), (it["kev_info"] or {}).get("date_added", "?"),
                ", correctif disponible" if it["fix_available"] else ", pas de correctif Debian"))
        d.write("- Paquets les plus concernés : %s\n" % ", ".join("%s (%d)" % kv for kv in top_pkgs))
        if old_pkgs:
            d.write("- Anciennes versions (CVE non analysées une par une) : %d CVE ne concernent que %d paquets d'anciennes "
                    "versions inutilisés (obsolètes, absents des dépôts ou remplacés par une version plus récente, sans commande, non chargés en mémoire), dont %d "
                    "paquets de noyau. CVE KEV concernées : %s.\n" % (
                        len(old), len(old_pkgs), len(old_kernels), ", ".join(old_versions["kev_ignored"]) or "aucune"))
            if old_kernels:
                d.write("  - Anciens noyaux (noyau en cours, plus récent installé et noyau de secours exclus) : `%s`\n"
                        % old_versions["purge_kernels"])
            if old_others:
                d.write("  - Autres (vérifier d'abord ce qu'apt retirerait avec --simulate) : %s%s\n" % (
                    ", ".join("%s (%d)" % (p, old_pkgs[p]) for p in old_others[:15]),
                    " …" if len(old_others) > 15 else ""))
        if ov.in_use:
            d.write("- Paquets d'ancienne version encore chargés par un processus (gardés dans l'analyse) : %s\n"
                    % ", ".join(sorted(ov.in_use)[:15]))
        d.write("- shortlist.json : %d entrées, %d à rechercher aujourd'hui, %d en file d'attente. Logiciels hors apt à vérifier : %d.\n"
                % (stats["shortlist"], stats["research_today"], stats["queued"], len(software_to_check)))


def cmd_triage():
    ioc = {}
    try:
        with open(os.path.join(SNAP, "ioc.txt"), encoding="utf-8") as f:
            for line in f:
                k, _, v = line.strip().partition("=")
                try:
                    ioc[k] = int(v.split()[0]) if v.strip() else 0
                except ValueError:
                    ioc[k] = 0
    except OSError:
        pass
    sl = load_json(os.path.join(RUN, "shortlist.json"), {})
    stats = sl.get("stats", {})
    items = sl.get("items", [])
    reasons = []
    if MODE == "DIMANCHE":
        reasons.append("dimanche : récapitulatif + audit du prompt")
    if stats.get("first_run"):
        reasons.append("premier passage")
    hot = [it["id"] for it in items if it.get("research_today") and (it.get("kev") or it.get("score", 0) >= 300)]
    if hot:
        reasons.append("CVE prioritaires à analyser : " + ", ".join(hot[:6]))
    if stats.get("research_today", 0) >= 5:
        reasons.append("%d CVE à analyser" % stats["research_today"])
    for k, label in DEEP_IOC.items():
        if ioc.get(k, 0) > 0:
            reasons.append("%s (%d)" % (label, ioc[k]))
    write_json(os.path.join(RUN, "triage.json"), {
        "run_id": ENV.get("RUN_ID", ""),
        "date": TODAY,
        "host": ENV.get("HOST", ""),
        "mode": MODE,
        "since": ENV.get("SINCE", ""),
        "previous_snapshot": os.path.basename(PREV) if PREV else None,
        "deep": bool(reasons),
        "deep_reasons": reasons,
        "cve": stats,
        "ioc": ioc,
    })


if __name__ == "__main__":
    {"cve": cmd_cve, "triage": cmd_triage}[sys.argv[1]]()
