#!/usr/bin/env python3
"""VulnWatch — post-traitement (root, ExecStopPost : s'exécute même si l'analyse échoue).

  * valide et nettoie la sortie structurée de Claude (longueurs, identifiants, mentions) ;
  * met à jour le cache (/var/lib/vulnwatch/state/cache.json) — Claude n'a aucun droit
    d'écriture, c'est ce script qui fusionne ses `cache_updates` ;
  * construit et envoie le rapport au webhook Discord (embeds + rapport complet en .md) ;
  * en cas d'échec de Claude, envoie quand même les alertes déterministes (KEV, indicateurs).
Bibliothèque standard uniquement.
"""
import datetime as dt
import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
import uuid

BASE = "/var/lib/vulnwatch"
RUN, OUT, STATE, REPORTS = BASE + "/run", BASE + "/out", BASE + "/state", BASE + "/reports"
DISCORD_ENV = "/etc/vulnwatch/discord.env"
WEBHOOK_RE = re.compile(r"^https://(?:canary\.|ptb\.)?discord(?:app)?\.com/api/webhooks/\d+/[\w-]+$")
ID_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|TEMP-[0-9A-Za-z-]{1,40}|DSA-\d{3,5}-\d{1,2}|DLA-\d{3,5}-\d{1,2})$")
KEY_RE = re.compile(r"^(CVE-\d{4}-\d{4,}|TEMP-[0-9A-Za-z-]{1,40}|sw:[\w.:@/+=~-]{1,150})$")
SEV = ["critique", "haute", "moyenne", "faible", "info"]
SEV_EMOJI = {"critique": "🔴", "haute": "🟠", "moyenne": "🟡", "faible": "🔵", "info": "⚪"}
STATUS_COLOR = {"ok": 0x2ECC71, "attention": 0xF39C12, "critique": 0xE74C3C, "erreur": 0x7F8C8D}
EXPLOIT_LABEL = {
    "indices_forts": "🚨 Indices forts d'exploitation",
    "indices_faibles": "⚠️ Indices faibles",
    "aucun_indice": "✅ Aucun indice trouvé",
    "non_verifiable": "❔ Non vérifiable",
}
MAX_EMBED_FINDINGS = 10  # au-delà : seulement dans le rapport .md joint
CTRL_RE = re.compile(r"[\x00-\x08\x0b-\x1f\x7f​-‏‪-‮⁠-⁤﻿]")


def load(path, default=None):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except (OSError, ValueError):
        return default


def clean(s, n):
    """Texte sûr pour Discord : pas de contrôle/invisibles, pas de mentions, longueur bornée."""
    if s is None:
        return ""
    s = CTRL_RE.sub("", str(s))
    s = s.replace("@everyone", "@​everyone").replace("@here", "@​here")
    s = re.sub(r"<@[!&]?(\d+)>", r"<@​\1>", s)
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def enum(v, allowed, default):
    return v if v in allowed else default


# ------------------------------------------------------------------ chargement
triage = load(RUN + "/triage.json", {}) or {}
integ = load(RUN + "/integrity.json", {}) or {}
shortlist = load(RUN + "/shortlist.json", {}) or {}
meta = load(OUT + "/analyze-meta.json", {}) or {}
raw = load(OUT + "/claude-output.json", None)
same_run = bool(triage) and meta.get("run_id") == triage.get("run_id")
if not same_run:
    raw, meta = None, {}
report = raw.get("structured_output") if isinstance(raw, dict) else None
if not isinstance(report, dict):
    report = None

host = triage.get("host") or os.uname().nodename
date = triage.get("date") or dt.date.today().isoformat()
sunday = triage.get("mode") == "DIMANCHE"
ioc = triage.get("ioc", {})
cve_stats = triage.get("cve", {})
items = {it["id"]: it for it in shortlist.get("items", []) if isinstance(it, dict) and "id" in it}

# ------------------------------------------------------------------ validation
findings, others = [], []
if report:
    for f in (report.get("findings") or [])[:25]:
        if not isinstance(f, dict):
            continue
        fid = str(f.get("id", "")).strip()
        if not ID_RE.match(fid):
            continue
        sl = items.get(fid, {})
        findings.append({
            "id": fid,
            "aliases": [a for a in (f.get("aliases") or []) if isinstance(a, str) and ID_RE.match(a)][:8],
            "package": clean(f.get("package"), 80),
            "installed_version": clean(f.get("installed_version"), 60),
            "fixed_version": clean(f.get("fixed_version"), 60),
            "severity": enum(f.get("severity"), SEV, "moyenne"),
            "is_new": bool(f.get("is_new")),
            # KEV/EPSS : on préfère les données déterministes de la shortlist
            "kev": bool(sl.get("kev")) if sl else bool(f.get("kev")),
            "epss": sl.get("epss") if sl.get("epss") is not None else (f.get("epss") if isinstance(f.get("epss"), (int, float)) else None),
            "exposure": clean(f.get("exposure"), 300),
            "how_it_works": clean(f.get("how_it_works"), 900),
            "fix": clean(f.get("fix"), 700),
            "exploited_here": enum(f.get("exploited_here"), EXPLOIT_LABEL, "non_verifiable"),
            "evidence": clean(f.get("exploitation_evidence"), 500),
            "sources": [s for s in (f.get("sources") or []) if isinstance(s, str) and s.startswith("https://")][:3],
        })
    findings.sort(key=lambda x: (SEV.index(x["severity"]), not x["kev"]))
    for o in (report.get("other_issues") or [])[:15]:
        if isinstance(o, dict) and o.get("title"):
            others.append({"title": clean(o.get("title"), 120), "severity": enum(o.get("severity"), SEV, "info"),
                           "detail": clean(o.get("detail"), 350), "fix": clean(o.get("fix"), 300)})
    others.sort(key=lambda x: SEV.index(x["severity"]))

status = enum((report or {}).get("overall_status"), STATUS_COLOR, "attention") if report else "erreur"
if not integ.get("ok", False) and status != "erreur":
    status = "critique"
expl = (report or {}).get("exploitation_assessment") or {}
paudit = (report or {}).get("prompt_audit") or {}

# ------------------------------------------------------------------ cache
cache = load(STATE + "/cache.json", None) or {"version": 1, "entries": {}}
entries = cache.setdefault("entries", {})
if report:
    for u in (report.get("cache_updates") or [])[:80]:
        if not isinstance(u, dict):
            continue
        key = str(u.get("key", "")).strip()
        if not KEY_RE.match(key):
            continue
        e = entries.setdefault(key, {"first_seen": date})
        for field, n in (("package", 80), ("summary_fr", 450), ("fix", 300), ("dsa", 60)):
            if u.get(field):
                e[field] = clean(u[field], n)
        if u.get("severity") in SEV:
            e["severity"] = u["severity"]
        if u.get("status") in ("ouverte", "corrigee", "non_applicable", "pas_de_correctif"):
            e["status"] = u["status"]
        if isinstance(u.get("kev"), bool):
            e["kev"] = u["kev"]
        e["last_researched"] = date
for r in shortlist.get("resolved", []):
    rid = r.get("id")
    if rid in entries and entries[rid].get("status") != "corrigee":
        entries[rid]["status"] = "corrigee"
        entries[rid]["resolved_on"] = date
for it in items.values():  # garde la gravité KEV à jour de façon déterministe
    if it.get("kev") and it["id"] in entries:
        entries[it["id"]]["kev"] = True
cutoff = (dt.date.fromisoformat(date) - dt.timedelta(days=60)).isoformat()
for k in [k for k, e in entries.items() if e.get("status") == "corrigee" and e.get("resolved_on", "9999") < cutoff]:
    del entries[k]
if len(entries) > 3000:
    for k in sorted(entries, key=lambda k: entries[k].get("last_researched", ""))[: len(entries) - 3000]:
        del entries[k]
os.makedirs(STATE, exist_ok=True)
if os.path.exists(STATE + "/cache.json"):
    os.replace(STATE + "/cache.json", STATE + "/cache.json.bak")
with open(STATE + "/cache.json.tmp", "w", encoding="utf-8") as f:
    json.dump(cache, f, ensure_ascii=False, indent=1)
os.replace(STATE + "/cache.json.tmp", STATE + "/cache.json")

# ------------------------------------------------------------------ texte commun
def stats_line():
    c = cve_stats
    line = ("CVE ouvertes : **%s** · avec correctif : **%s** · nouvelles : **%s** · corrigées depuis hier : **%s** · KEV : **%s**\n"
            "MàJ de sécurité en attente : **%s** · correctifs bloqués : **%s** · redémarrage requis : **%s**") % (
        c.get("cve_total", "?"), c.get("fixable", "?"), c.get("new", "?"), c.get("resolved", "?"), c.get("kev", "?"),
        ioc.get("upgradable_security", "?"), ioc.get("fix_blocked", 0), "oui" if ioc.get("reboot_required") else "non")
    if c.get("old_ids"):
        line += "\nAnciennes versions inutilisées : **%s** CVE ignorées dans **%s** paquets (à purger)" % (c["old_ids"], c.get("old_pkgs", "?"))
    return line


def old_versions_text(full=False):
    """Résumé déterministe des anciennes versions (vieux noyaux, bibliothèques remplacées…)."""
    ov = shortlist.get("old_versions") or {}
    if not ov.get("packages"):
        return ""
    t = "%d CVE ne concernent que %d paquets d'anciennes versions inutilisés%s." % (
        ov.get("cve_ignored", 0), ov["packages"],
        (" (dont KEV : %s)" % ", ".join(ov["kev_ignored"][:6])) if ov.get("kev_ignored") else "")
    if ov.get("purge_kernels"):
        t += "\nAnciens noyaux : `%s`" % ov["purge_kernels"]
    if ov.get("purge_others"):
        others = [p for p, _ in ov.get("others", [])]
        t += "\nAutres (%d) : %s" % (ov.get("others_count", len(others)), ", ".join(others if full else others[:8]) + ("…" if not full and len(others) > 8 else ""))
        if full:
            t += "\nVérifier puis purger : `%s` (retirer --simulate une fois la liste validée)" % ov["purge_others"]
    if ov.get("in_use_kept"):
        t += "\nEncore chargés par un processus (gardés dans l'analyse) : %s" % ", ".join(ov["in_use_kept"][:10])
    return t


def reminder_lines():
    """Vulnérabilités encore ouvertes, déjà analysées un autre jour (non détaillées aujourd'hui)."""
    shown = {f["id"] for f in findings} | {a for f in findings for a in f["aliases"]}
    out = []
    for it in sorted(items.values(), key=lambda x: -x.get("score", 0)):
        c = it.get("cache") or {}
        if it["id"] in shown or not c.get("summary_fr"):
            continue
        out.append("`%s` %s %s%s" % (it["id"], SEV_EMOJI.get(c.get("severity"), "⚪"), ", ".join(it["packages"][:2]),
                                      " · KEV" if it.get("kev") else ""))
    return out


def integrity_text():
    if integ.get("ok"):
        t = "✅ Empreintes conformes (%s fichiers)." % integ.get("checked_files", "?")
    else:
        t = "❌ **Échec** : " + "; ".join(clean(p, 160) for p in integ.get("problems", [])[:5])
    if integ.get("warnings"):
        t += "\nAvertissements : " + "; ".join(clean(w, 120) for w in integ["warnings"][:3])
    if paudit.get("performed"):
        t += "\nAudit du prompt par Claude : **%s** — %s" % (clean(paudit.get("verdict"), 20), clean(paudit.get("details"), 500))
    if integ.get("prompt_sha256"):
        t += "\nSHA-256 prompt.md : `%s…`" % integ["prompt_sha256"][:16]
    return t


def cost_footer():
    if not isinstance(raw, dict):
        return "Analyse Claude indisponible"
    models = ", ".join((raw.get("modelUsage") or {}).keys()) or meta.get("model", "?")
    cost = raw.get("total_cost_usd")
    return "%s · %s tours · %s · %ss" % (
        models, raw.get("num_turns", "?"), ("~%.3f $" % cost) if isinstance(cost, (int, float)) else "coût ?",
        meta.get("seconds", "?"))


# ------------------------------------------------------------------ embeds
def field(name, value, inline=False):
    value = (value or "—")
    return {"name": clean(name, 250), "value": clean(value, 1024), "inline": inline}


def embed_len(e):
    n = len(e.get("title", "")) + len(e.get("description", "")) + len((e.get("footer") or {}).get("text", ""))
    return n + sum(len(f["name"]) + len(f["value"]) for f in e.get("fields", []))


title = "🛡️ VulnWatch · %s · %s%s" % (host, date, " · récapitulatif du dimanche" if sunday else "")
embeds = []
if report:
    head = {
        "title": clean(title, 256),
        "color": STATUS_COLOR[status],
        "description": clean(report.get("summary"), 1800) + "\n\n" + stats_line(),
        "fields": [field("Exploitation sur la machine",
                         "%s\n%s" % (EXPLOIT_LABEL.get(expl.get("verdict"), "❔"), clean(expl.get("details"), 800)))],
        "footer": {"text": clean(cost_footer() + (" · intégrité OK" if integ.get("ok") else " · INTÉGRITÉ EN ÉCHEC"), 2000)},
    }
    if sunday or not integ.get("ok", False):
        head["fields"].append(field("Intégrité du prompt et de l'installation", integrity_text()))
    rem = reminder_lines()
    if rem:
        txt = "\n".join(rem[:12]) + ("\n+%d autres (voir pièce jointe)" % (len(rem) - 12) if len(rem) > 12 else "")
        head["fields"].append(field("Toujours ouvertes (déjà signalées)", txt))
    if old_versions_text():
        head["fields"].append(field("🧹 Anciennes versions à purger", old_versions_text()))
    q = report.get("queued") or shortlist.get("queued") or []
    if q:
        head["fields"].append(field("Non analysées aujourd'hui (file d'attente)",
                                    "%d : %s" % (len(q), ", ".join(clean(x, 30) for x in q[:10]))))
    if len(findings) > MAX_EMBED_FINDINGS:
        head["fields"].append(field("Autres fiches", "%d vulnérabilités supplémentaires détaillées dans la pièce jointe."
                                    % (len(findings) - MAX_EMBED_FINDINGS)))
    embeds.append(head)
    for f in findings[:MAX_EMBED_FINDINGS]:
        badges = ["**Gravité** %s" % f["severity"]]
        if f["kev"]:
            badges.append("**KEV** ⚠️ exploitée dans la nature")
        if isinstance(f["epss"], (int, float)):
            badges.append("**EPSS** %.1f %%" % (f["epss"] * 100))
        if f["is_new"]:
            badges.append("🆕 nouvelle")
        if f["aliases"]:
            badges.append("**Réf.** " + ", ".join(f["aliases"]))
        desc = " · ".join(badges)
        if f["installed_version"] or f["fixed_version"]:
            desc += "\nVersion installée → corrigée : `%s` → `%s`" % (f["installed_version"] or "?", f["fixed_version"] or "?")
        if f["exposure"]:
            desc += "\nExposition : " + f["exposure"]
        url = ("https://security-tracker.debian.org/tracker/" + f["id"])
        embeds.append({
            "title": clean("%s %s · %s" % (SEV_EMOJI[f["severity"]], f["id"], f["package"]), 256),
            "url": url,
            "color": {"critique": 0xE74C3C, "haute": 0xE67E22, "moyenne": 0xF1C40F, "faible": 0x3498DB, "info": 0x95A5A6}[f["severity"]],
            "description": clean(desc, 1500),
            "fields": [
                field("Comment elle fonctionne", f["how_it_works"]),
                field("Comment corriger", f["fix"]),
                field("Exploitée sur cette machine ?", "%s\n%s" % (EXPLOIT_LABEL[f["exploited_here"]], f["evidence"])),
            ],
        })
    if others:
        lines = ["%s **%s** — %s%s" % (SEV_EMOJI[o["severity"]], o["title"], o["detail"], (" → " + o["fix"]) if o["fix"] else "")
                 for o in others]
        embeds.append({"title": "⚙️ Autres points", "color": 0x95A5A6, "description": clean("\n".join(lines), 3500)})
else:
    # Échec de l'analyse : on envoie au moins les alertes déterministes
    reason = []
    if not triage:
        reason.append("La collecte n'a pas produit triage.json (voir `journalctl -u vulnwatch`).")
    reason.append("Résultat systemd : %s / code %s" % (os.environ.get("SERVICE_RESULT", "?"), os.environ.get("EXIT_STATUS", "?")))
    if isinstance(raw, dict):
        reason.append("Claude : %s — %s" % (raw.get("subtype", "?"), clean(raw.get("result"), 500)))
    try:
        with open(OUT + "/claude-stderr.log", encoding="utf-8", errors="replace") as fh:
            tail = fh.read()[-600:]
        if tail.strip() and same_run:
            reason.append("stderr :\n```\n%s\n```" % clean(tail.replace("```", "'''"), 600))
    except OSError:
        pass
    kev_hits = [it for it in items.values() if it.get("kev")]
    alerts = ["`%s` %s%s" % (it["id"], ", ".join(it["packages"][:2]), " (correctif dispo)" if it.get("fix_available") else "")
              for it in kev_hits[:10]]
    flagged = ["%s=%s" % (k, v) for k, v in ioc.items() if v and k not in ("upgradable", "upgradable_security", "reboot_required")]
    e = {
        "title": clean("⚠️ VulnWatch · %s · %s · analyse Claude en échec" % (host, date), 256),
        "color": STATUS_COLOR["erreur"],
        "description": clean("\n".join(reason), 2500) + ("\n\n" + stats_line() if triage else ""),
        "fields": [],
        "footer": {"text": clean(cost_footer(), 2000)},
    }
    if alerts:
        e["fields"].append(field("CVE présentes dans le catalogue KEV (exploitées dans la nature)", "\n".join(alerts)))
    if flagged:
        e["fields"].append(field("Indicateurs relevés par le collecteur", ", ".join(flagged)))
    e["fields"].append(field("Intégrité", integrity_text()))
    embeds.append(e)

# ------------------------------------------------------------------ services exposés (dimanche)
import hashlib

services = load(RUN + "/services.json", None)
smeta = load(OUT + "/services-meta.json", {}) or {}
sraw = load(OUT + "/services-output.json", None) if smeta.get("run_id") == triage.get("run_id") else None
sreport = sraw.get("structured_output") if isinstance(sraw, dict) else None
if not isinstance(sreport, dict):
    sreport = None
sstate = load("%s/snap/%s/services-state.json" % (BASE, date), {}) or {}
scache = load(STATE + "/services-cache.json", None) or {"projects": {}}
sproj = scache.setdefault("projects", {})
CATS = {"injection", "exécution_de_code", "fichiers", "authentification", "autorisation", "csrf_xss", "configuration",
        "secret", "dépendance", "téléversement", "ssrf", "autre"}
VERDICT_EMOJI = {"sain": "✅", "à_corriger": "🟠", "critique": "🔴"}
md_extra = []


def days_ago(iso):
    try:
        return (dt.date.fromisoformat(date) - dt.date.fromisoformat(iso[:10])).days
    except (TypeError, ValueError):
        return None


if services:
    for p in services.get("projects", []):
        e = sproj.setdefault(p["id"], {"first_seen": date, "issues": {}})
        e.update({"path": p["path"], "last_seen": date, "exposure": p.get("exposure")})
    reviewed = {}
    if sreport:
        for pr in (sreport.get("projects") or [])[:10]:
            if isinstance(pr, dict) and pr.get("project_id") in services.get("review_today", []):
                reviewed[pr["project_id"]] = pr
    for pid, pr in reviewed.items():
        e = sproj[pid]
        issues = e.setdefault("issues", {})
        for rid in pr.get("resolved_previous_ids") or []:
            if rid in issues and issues[rid].get("status") == "ouvert":
                issues[rid].update({"status": "corrigé", "resolved_on": date})
        for iss in (pr.get("issues") or [])[:40]:
            if not isinstance(iss, dict) or not iss.get("title"):
                continue
            item = {"title": clean(iss.get("title"), 140), "severity": enum(iss.get("severity"), SEV, "moyenne"),
                    "category": enum(iss.get("category"), CATS, "autre"), "location": clean(iss.get("location"), 160),
                    "detail": clean(iss.get("detail"), 400), "attack": clean(iss.get("attack_scenario"), 300),
                    "fix": clean(iss.get("fix"), 400), "status": "ouvert", "last_confirmed": date}
            iid = iss.get("previous_id") if iss.get("previous_id") in issues else hashlib.sha1(
                ("%s|%s|%s|%s" % (pid, item["category"], item["location"], item["title"])).encode()).hexdigest()[:10]
            item["new"] = iid not in issues or issues[iid].get("status") != "ouvert"
            item["first_seen"] = issues.get(iid, {}).get("first_seen", date) if not item["new"] else date
            issues[iid] = {**issues.get(iid, {}), **item}
        st = (sstate.get("projects") or {}).get(pid)
        if st:
            e["file_hashes"] = st.get("file_hashes", {})
            e["last_review"] = date
            if st.get("review_type") == "complète":
                e["last_full_review"] = date
        e["verdict"] = enum(pr.get("verdict"), VERDICT_EMOJI, "à_corriger")
    for pid in [k for k, v in sproj.items() if (days_ago(v.get("last_seen")) or 0) > 60]:
        del sproj[pid]
    with open(STATE + "/services-cache.json.tmp", "w", encoding="utf-8") as fh:
        json.dump(scache, fh, ensure_ascii=False, indent=1)
    os.replace(STATE + "/services-cache.json.tmp", STATE + "/services-cache.json")

    # --- embeds
    sfind = services.get("findings", [])
    notes = {n.get("ref"): clean(n.get("note"), 200) for n in ((sreport or {}).get("deterministic_notes") or []) if isinstance(n, dict)}
    worst = min([SEV.index(f["severity"]) for f in sfind] + [SEV.index(i["severity"]) for pid in reviewed
                for i in sproj[pid]["issues"].values() if i.get("status") == "ouvert"] + [4])
    exp_lines = ["`%s/%d` %s · **%s**%s" % (s["proto"], s["port"], clean(s["process"], 30), s["exposure"],
                                            (" · " + clean(s["via"], 60)) if s["via"] else "")
                 for s in services.get("services", []) if s["exposure"] not in ("locale", "filtré")]
    proj_lines = []
    for p in services.get("projects", []):
        r = p.get("review", {})
        if r.get("today"):
            status = "relu aujourd'hui (%s, %d fichiers)" % (r.get("type"), len(r.get("staged", [])))
            if p["id"] in reviewed:
                status = "%s %s" % (VERDICT_EMOJI.get(sproj[p["id"]].get("verdict"), "❔"), status)
            elif sreport is None:
                status += " — ⚠ relecture Claude en échec"
        elif r.get("queued"):
            status = "en attente (quota hebdo)"
        else:
            status = clean(r.get("reason"), 80)
        proj_lines.append("`%s` %s · %s" % (clean(p["id"], 40), clean(p["path"], 60), status))
    det_lines = ["%s %s — %s%s" % (SEV_EMOJI[f["severity"]], clean(f["title"], 80), clean(f["service"], 70),
                                   (" · _%s_" % notes["D%d" % i]) if "D%d" % i in notes else "")
                 for i, f in enumerate(sfind)]
    sh_embed = {
        "title": clean("🌐 Services exposés · %s · %s" % (host, date), 256),
        "color": [0xE74C3C, 0xE67E22, 0xF1C40F, 0x3498DB, 0x2ECC71][worst],
        "description": clean(((sreport or {}).get("summary") or "") + "\n\n**Exposés :**\n" + ("\n".join(exp_lines[:15]) or "aucun"), 3000),
        "fields": [field("Constats automatiques (%d)" % len(sfind), "\n".join(det_lines[:12]) + (
                       "\n+%d autres (pièce jointe)" % (len(det_lines) - 12) if len(det_lines) > 12 else "") or "aucun"),
                   field("Projets", "\n".join(proj_lines[:12]) or "aucun projet détecté")],
        "footer": {"text": clean("Pare-feu : %s, filtrage effectif : %s · public = joignable depuis le LAN ou Internet · estimation locale, à confirmer par un scan externe" % (
                                     services["firewall"]["kind"], "oui" if services["firewall"].get("effective") else "NON")
                                 + (" · %s ~%.3f $" % (", ".join((sraw.get("modelUsage") or {}).keys()), sraw.get("total_cost_usd", 0))
                                    if isinstance(sraw, dict) and isinstance(sraw.get("total_cost_usd"), (int, float)) else ""), 2000)},
    }
    embeds.append(sh_embed)
    for pid in reviewed:
        open_issues = sorted([(k, i) for k, i in sproj[pid]["issues"].items() if i.get("status") == "ouvert"],
                             key=lambda kv: SEV.index(kv[1]["severity"]))
        if not open_issues:
            continue
        lines = ["%s %s**%s** — `%s`\n↳ %s" % (SEV_EMOJI[i["severity"]], "🆕 " if i.get("new") else "", i["title"], i["location"], i["fix"])
                 for _, i in open_issues]
        embeds.append({"title": clean("🧩 %s · %s" % (os.path.basename(sproj[pid]["path"]), sproj[pid].get("verdict", "?")), 256),
                       "color": 0xE74C3C if open_issues[0][1]["severity"] == "critique" else 0xE67E22,
                       "description": clean("\n".join(lines), 3800)})
    md_extra += ["## Services exposés", clean((sreport or {}).get("summary"), 3000), "", "### Exposition"] + \
        ["- " + l.replace("**", "") for l in exp_lines] + ["", "### Constats automatiques"] + \
        ["- [%s] %s — %s : %s Correction : %s" % (f["severity"], f["title"], f["service"], f["detail"], f["fix"]) for f in sfind] + \
        ["", "### Projets"] + ["- " + l for l in proj_lines] + [""]
    for pid, e in sproj.items():
        op = [i for i in e.get("issues", {}).values() if i.get("status") == "ouvert"]
        if op:
            md_extra.append("### %s (%s)" % (e.get("path"), pid))
            for i in sorted(op, key=lambda i: SEV.index(i["severity"])):
                md_extra += ["- **[%s] %s** — %s (%s)" % (i["severity"], i["title"], i["location"], i["category"]),
                             "  - %s" % i["detail"], "  - Scénario : %s" % (i.get("attack") or "—"), "  - Correction : %s" % i["fix"],
                             "  - Signalé depuis le %s" % i.get("first_seen", "?")]
            md_extra.append("")

# ------------------------------------------------------------------ rappel hebdomadaire (dimanche)
if sunday:
    oc = shortlist.get("open_cached", [])
    cnt = {s: sum(1 for x in oc if x.get("severity") == s) for s in SEV}
    cve_lines = ["%s `%s` %s · depuis %s j · %s%s" % (
        SEV_EMOJI.get(x.get("severity"), "⚪"), x["id"], clean(", ".join(x.get("packages", [])[:2]), 40),
        x.get("days_open") if x.get("days_open") is not None else "?",
        "correctif dispo ✅" if x.get("fix_available") else "pas de correctif ❌", " · KEV ⚠️" if x.get("kev") else "") for x in oc]
    code_open = sorted([(e, i) for e in sproj.values() for i in e.get("issues", {}).values() if i.get("status") == "ouvert"],
                       key=lambda ei: (SEV.index(ei[1]["severity"]), -(days_ago(ei[1].get("first_seen")) or 0)))
    code_lines = ["%s %s — %s:%s · depuis %s j" % (SEV_EMOJI[i["severity"]], clean(i["title"], 70), os.path.basename(e.get("path", "?")),
                                                  clean(i["location"], 50), days_ago(i.get("first_seen")) or 0) for e, i in code_open]
    fixed_cve = [k for k, v in entries.items() if v.get("status") == "corrigee" and (days_ago(v.get("resolved_on")) or 99) <= 7]
    fixed_code = [i for e in sproj.values() for i in e.get("issues", {}).values()
                  if i.get("status") == "corrigé" and (days_ago(i.get("resolved_on")) or 99) <= 7]
    det_serious = [f for f in (services or {}).get("findings", []) if f["severity"] in ("critique", "haute")]
    rem = {
        "title": clean("📌 Rappel hebdomadaire · non corrigé · %s" % host, 256),
        "color": 0xE67E22 if (oc or code_open or det_serious) else 0x2ECC71,
        "description": clean("**Vulnérabilités de paquets encore ouvertes : %d** (%s)\n%s" % (
            len(oc), " · ".join("%s %d" % (SEV_EMOJI[s], cnt[s]) for s in SEV if cnt[s]) or "aucune",
            "\n".join(cve_lines[:12]) + ("\n+%d autres (pièce jointe)" % (len(cve_lines) - 12) if len(cve_lines) > 12 else "")), 3000),
        "fields": [],
    }
    if code_open:
        rem["fields"].append(field("Problèmes de code encore ouverts : %d" % len(code_open), "\n".join(code_lines[:10]) + (
            "\n+%d autres" % (len(code_lines) - 10) if len(code_lines) > 10 else "")))
    if det_serious:
        rem["fields"].append(field("Services : constats graves cette semaine", "\n".join(
            "%s %s — %s" % (SEV_EMOJI[f["severity"]], clean(f["title"], 70), clean(f["service"], 60)) for f in det_serious[:8])))
    rem["fields"].append(field("Corrigé ces 7 derniers jours", "%d vulnérabilité(s) de paquets%s · %d problème(s) de code" % (
        len(fixed_cve), (" : " + ", ".join(fixed_cve[:8])) if fixed_cve else "", len(fixed_code))))
    embeds.append(rem)
    md_extra += ["## Rappel hebdomadaire — non corrigé", "### Paquets (%d)" % len(oc)] + [
        "- %s (%s, %s) — ouverte depuis %s j — %s Correctif : %s" % (x["id"], ", ".join(x.get("packages", [])), x.get("severity"),
                                                                  x.get("days_open"), x.get("summary_fr", ""), x.get("fix", "?")) for x in oc] + [
        "", "### Code (%d)" % len(code_open)] + ["- " + l for l in code_lines] + [""]

# ------------------------------------------------------------------ rapport complet (.md)
md = ["# VulnWatch — %s — %s" % (host, date), "", "Statut : **%s**" % status, ""]
if report:
    md += ["## Résumé", clean(report.get("summary"), 5000), "", stats_line().replace("**", ""), "",
           "## Exploitation sur la machine", EXPLOIT_LABEL.get(expl.get("verdict"), "?"), clean(expl.get("details"), 3000), ""]
    for f in findings:
        md += ["## %s %s — %s (%s)" % (SEV_EMOJI[f["severity"]], f["id"], f["package"], f["severity"]),
               "- Références : %s" % (", ".join(f["aliases"]) or "—"),
               "- KEV : %s · EPSS : %s · nouvelle : %s" % ("oui" if f["kev"] else "non",
                                                          ("%.3f" % f["epss"]) if isinstance(f["epss"], (int, float)) else "?",
                                                          "oui" if f["is_new"] else "non"),
               "- Versions : %s → %s" % (f["installed_version"] or "?", f["fixed_version"] or "?"),
               "- Exposition : %s" % (f["exposure"] or "—"), "", "**Fonctionnement.** " + f["how_it_works"], "",
               "**Correction.** " + f["fix"], "", "**Exploitée ici ?** %s — %s" % (EXPLOIT_LABEL[f["exploited_here"]], f["evidence"]),
               "", "Sources : " + (" ".join(f["sources"]) or "https://security-tracker.debian.org/tracker/" + f["id"]), ""]
    if others:
        md += ["## Autres points"] + ["- [%s] %s : %s %s" % (o["severity"], o["title"], o["detail"], ("→ " + o["fix"]) if o["fix"] else "") for o in others] + [""]
    rem = reminder_lines()
    if rem:
        md += ["## Toujours ouvertes (déjà signalées)"]
        for it in sorted(items.values(), key=lambda x: -x.get("score", 0)):
            c = it.get("cache") or {}
            if c.get("summary_fr") and it["id"] not in {f["id"] for f in findings}:
                md.append("- %s (%s, %s) : %s Correctif : %s" % (it["id"], ", ".join(it["packages"][:3]), c.get("severity", "?"),
                                                              c.get("summary_fr", ""), c.get("fix", "?")))
        md.append("")
    if report.get("queued"):
        md += ["## File d'attente", ", ".join(clean(x, 40) for x in report["queued"][:100]), ""]
if old_versions_text():
    md += ["## Anciennes versions (CVE non analysées une par une)", old_versions_text(full=True), ""]
md += md_extra
md += ["## Intégrité", integrity_text().replace("**", ""), "", "## Exécution", cost_footer(),
       "Raisons du mode approfondi : " + (meta.get("reasons") or "aucune"), ""]
md_text = "\n".join(md)
os.makedirs(REPORTS, exist_ok=True)
with open("%s/%s.md" % (REPORTS, date), "w", encoding="utf-8") as fh:
    fh.write(md_text)
for old in sorted(os.listdir(REPORTS))[:-60]:
    try:
        os.remove(os.path.join(REPORTS, old))
    except OSError:
        pass

# ------------------------------------------------------------------ envoi Discord
def read_webhook():
    try:
        with open(DISCORD_ENV, encoding="utf-8") as fh:
            for line in fh:
                k, _, v = line.strip().partition("=")
                if k == "DISCORD_WEBHOOK_URL":
                    return v.strip().strip('"').strip("'")
    except OSError:
        pass
    return ""


def post(url, payload, attachment=None):
    body_json = json.dumps(payload).encode()
    if attachment:
        boundary = uuid.uuid4().hex
        name, content = attachment
        parts = [
            ("--%s\r\nContent-Disposition: form-data; name=\"payload_json\"\r\nContent-Type: application/json\r\n\r\n" % boundary).encode(),
            body_json, b"\r\n",
            ("--%s\r\nContent-Disposition: form-data; name=\"files[0]\"; filename=\"%s\"\r\nContent-Type: text/markdown; charset=utf-8\r\n\r\n" % (boundary, name)).encode(),
            content.encode(), ("\r\n--%s--\r\n" % boundary).encode(),
        ]
        data, ctype = b"".join(parts), "multipart/form-data; boundary=" + boundary
    else:
        data, ctype = body_json, "application/json"
    for attempt in range(5):
        req = urllib.request.Request(url + "?wait=true", data=data, method="POST",
                                     headers={"Content-Type": ctype, "User-Agent": "vulnwatch/1.0"})
        try:
            with urllib.request.urlopen(req, timeout=30):
                return True
        except urllib.error.HTTPError as err:
            if err.code == 429:
                try:
                    wait = float(json.load(err).get("retry_after", 2))
                except Exception:
                    wait = 2
                time.sleep(min(wait, 30) + 0.5)
                continue
            if err.code >= 500:
                time.sleep(2 * (attempt + 1))
                continue
            print("Discord a refusé le message (%s) : %s" % (err.code, err.read()[:500]), file=sys.stderr)
            return False
        except (urllib.error.URLError, TimeoutError) as err:
            print("Discord injoignable :", err, file=sys.stderr)
            time.sleep(3)
    return False


def pack(embeds_list):
    """Regroupe les embeds en messages (≤ 10 embeds et ≤ 5800 caractères par message)."""
    msgs, cur, size = [], [], 0
    for e in embeds_list:
        n = embed_len(e)
        if cur and (len(cur) == 10 or size + n > 5800):
            msgs.append(cur)
            cur, size = [], 0
        cur.append(e)
        size += n
    if cur:
        msgs.append(cur)
    return msgs


webhook = read_webhook()
if not WEBHOOK_RE.match(webhook):
    print("DISCORD_WEBHOOK_URL absent ou invalide dans %s ; rapport écrit dans %s" % (DISCORD_ENV, REPORTS), file=sys.stderr)
    sys.exit(0)
messages = pack(embeds)
ok = True
for i, group in enumerate(messages):
    payload = {"username": "VulnWatch", "embeds": group, "allowed_mentions": {"parse": []}}
    last = i == len(messages) - 1
    ok &= post(webhook, payload, ("vulnwatch-%s-%s.md" % (re.sub(r"[^\w.-]", "_", host), date), md_text) if last else None)
    time.sleep(1)
sys.exit(0 if ok else 1)
