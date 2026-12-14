"""Plain-language report: top five risks and a three-step fix plan, in English or Marathi.

Every line is built from tool results only. Each fact claim carries the ids of
the tool calls it came from and the exact values it states, so trace.py can
check it mechanically.
"""
from __future__ import annotations

from typing import Optional

from .models import PackageRisk

SEV_MR = {"CRITICAL": "अतिगंभीर", "HIGH": "गंभीर", "MEDIUM": "मध्यम", "LOW": "कमी", "UNKNOWN": "अज्ञात"}
VERDICT = {"en": {"clean": "clean", "vulnerable": "vulnerable", "abandoned": "abandoned"},
           "mr": {"clean": "स्वच्छ", "vulnerable": "असुरक्षित", "abandoned": "देखभाल बंद"}}

T = {
    "en": {
        "summary": "{repo}: risk score {score}/100, verdict {verdict}. {n} dependencies scanned, {v} with known vulnerabilities.",
        "repo_archived": "The repository {repo} itself is archived on GitHub.",
        "repo_stale": "The repository {repo} has had no commit for {days} days.",
        "vuln": "{name} {version} has {n} known vulnerabilities; the worst is {vid} ({label}). {fix}",
        "vuln_one": "{name} {version} has 1 known vulnerability, {vid} ({label}). {fix}",
        "vuln_fix": "Upgrade to {fixed}.",
        "vuln_nofix": "No fixed version is published yet.",
        "malicious": "{name} {version} is listed as a malicious package ({vid}). Remove it now.",
        "archived": "{name} comes from {slug}, which is archived, so it will get no more fixes.",
        "notice": "{name} {version} is marked unmaintained by advisory {vid}.",
        "repo_deprecated": "{package}, the package this repository publishes, is marked deprecated on its registry.",
        "repo_release": "{package}, the package this repository publishes, has had no release for {days} days.",
        "stale": "{name} comes from {slug}, which has had no commit for {days} days.",
        "scorecard": "{name}'s source repository scores {score}/10 on OpenSSF Scorecard.",
        "unresolved": "The installed version of {name} could not be worked out from {manifest}.",
        "unpinned": "{name} is not pinned in {manifest} (range {spec}), so installs can change without notice.",
        "plan_upgrade": "Upgrade {items}.",
        "plan_none": "No known vulnerabilities were found at the resolved versions; keep dependencies current.",
        "plan_replace": "Replace or fork {items}, whose source repositories are archived or inactive.",
        "plan_pin": "Pin exact versions or commit a lockfile for the {n} unpinned or unresolved dependencies.",
        "plan_ci": "Run Repo Radar in CI on every pull request so new advisories are caught before merge.",
        "plan_remove": "Remove {items} now; they are listed as malicious packages.",
        "plan_bot": "Turn on automated dependency update pull requests so fixed versions arrive as they are published.",
        "arrow": "{name} to {fixed}",
        "and": " and ",
    },
    "mr": {
        "summary": "{repo}: धोका गुण {score}/100, निष्कर्ष: {verdict}. {n} अवलंबने तपासली, त्यापैकी {v} मध्ये ज्ञात सुरक्षा त्रुटी आहेत.",
        "repo_archived": "{repo} हे रिपॉझिटरी GitHub वर संग्रहित (archived) आहे.",
        "repo_stale": "{repo} या रिपॉझिटरीमध्ये {days} दिवसांपासून एकही कमिट झालेला नाही.",
        "vuln": "{name} {version} मध्ये {n} ज्ञात सुरक्षा त्रुटी आहेत; सर्वात गंभीर {vid} ({label}) आहे. {fix}",
        "vuln_one": "{name} {version} मध्ये 1 ज्ञात सुरक्षा त्रुटी आहे: {vid} ({label}). {fix}",
        "vuln_fix": "{fixed} आवृत्तीवर अपग्रेड करा.",
        "vuln_nofix": "अद्याप दुरुस्त केलेली आवृत्ती प्रकाशित झालेली नाही.",
        "malicious": "{name} {version} हे दुर्भावनापूर्ण पॅकेज म्हणून नोंदलेले आहे ({vid}). ते लगेच काढून टाका.",
        "archived": "{name} हे {slug} मधून येते, जे संग्रहित आहे; त्यामुळे त्याला पुढे दुरुस्त्या मिळणार नाहीत.",
        "notice": "{name} {version} ला {vid} या सूचनेनुसार देखभाल नसलेले (unmaintained) म्हणून चिन्हांकित केले आहे.",
        "repo_deprecated": "हे रिपॉझिटरी प्रकाशित करत असलेले {package} पॅकेज त्याच्या registry वर कालबाह्य (deprecated) म्हणून चिन्हांकित आहे.",
        "repo_release": "हे रिपॉझिटरी प्रकाशित करत असलेल्या {package} पॅकेजची {days} दिवसांपासून एकही नवीन आवृत्ती आलेली नाही.",
        "stale": "{name} हे {slug} मधून येते, जिथे {days} दिवसांपासून एकही कमिट झालेला नाही.",
        "scorecard": "{name} च्या मूळ रिपॉझिटरीचा OpenSSF Scorecard {score}/10 आहे.",
        "unresolved": "{manifest} मधून {name} ची इन्स्टॉल होणारी आवृत्ती ठरवता आली नाही.",
        "unpinned": "{manifest} मध्ये {name} ची आवृत्ती निश्चित केलेली नाही (श्रेणी {spec}); त्यामुळे इन्स्टॉल होणारी आवृत्ती न कळत बदलू शकते.",
        "plan_upgrade": "{items} अशी अपग्रेड करा.",
        "plan_none": "निश्चित केलेल्या आवृत्त्यांमध्ये कोणतीही ज्ञात त्रुटी सापडली नाही; अवलंबने अद्ययावत ठेवा.",
        "plan_replace": "{items} यांची मूळ रिपॉझिटरी संग्रहित किंवा निष्क्रिय आहेत; त्यांना पर्याय शोधा किंवा फोर्क करा.",
        "plan_pin": "आवृत्ती निश्चित नसलेल्या {n} अवलंबनांसाठी नेमक्या आवृत्त्या निश्चित करा किंवा lockfile कमिट करा.",
        "plan_ci": "प्रत्येक pull request वर CI मध्ये Repo Radar चालवा, म्हणजे नवीन त्रुटी merge होण्यापूर्वीच सापडतील.",
        "plan_remove": "{items} लगेच काढून टाका; ही दुर्भावनापूर्ण पॅकेजेस म्हणून नोंदलेली आहेत.",
        "plan_bot": "अवलंबनांच्या स्वयंचलित अपडेट pull requests सुरू करा, म्हणजे दुरुस्त आवृत्त्या प्रकाशित होताच मिळतील.",
        "arrow": "{name} ला {fixed} वर",
        "and": " आणि ",
    },
}


def _claim(text: str, kind: str, evidence: list[str], facts: dict) -> dict:
    return {"text": text, "kind": kind, "evidence": [e for e in evidence if e], "facts": facts}


def _uniq(xs: list) -> list:
    out = []
    for x in xs:
        if x and x not in out:
            out.append(x)
    return out


def _join(items: list[str], lang: str) -> str:
    if len(items) <= 1:
        return "".join(items)
    return ", ".join(items[:-1]) + T[lang]["and"] + items[-1]


def package_line(p: PackageRisk, lang: str) -> Optional[dict]:
    """The single most important fact about one package, or None if nothing is wrong with it."""
    t = T[lang]
    d = p.dep
    ev_dep = list(d.evidence)
    mal = [v for v in p.vulns if v.malicious]
    if mal:
        v = mal[0]
        return _claim(t["malicious"].format(name=d.name, version=d.version, vid=v.id), "fact",
                      ev_dep + [v.evidence], {"package": d.name, "ecosystem": d.ecosystem, "version": d.version, "vuln_id": v.id})
    if p.vulns:
        worst = max(p.vulns, key=lambda v: (v.severity, v.id))
        fixes = [v.fixed for v in p.vulns if v.fixed]
        target = _max_fix(d.ecosystem, fixes)
        label = SEV_MR.get(worst.severity_label, worst.severity_label) if lang == "mr" else worst.severity_label
        fix = t["vuln_fix"].format(fixed=target) if target else t["vuln_nofix"]
        facts = {"package": d.name, "ecosystem": d.ecosystem, "version": d.version, "vuln_id": worst.id, "count": len(p.vulns)}
        if target:
            facts["fixed"] = target
        tmpl = t["vuln_one"] if len(p.vulns) == 1 else t["vuln"]
        return _claim(tmpl.format(name=d.name, version=d.version, n=len(p.vulns), vid=worst.id,
                                       label=label, fix=fix), "fact", ev_dep + [worst.evidence], facts)
    if p.notices:
        v = p.notices[0]
        return _claim(t["notice"].format(name=d.name, version=d.version, vid=v.id), "fact", ev_dep + [v.evidence],
                      {"package": d.name, "ecosystem": d.ecosystem, "version": d.version, "notice_id": v.id})
    if p.meta is not None and p.meta.archived:
        return _claim(t["archived"].format(name=d.name, slug=p.meta.full_name), "fact", [p.meta.evidence],
                      {"package": d.name, "repo": p.meta.full_name, "archived": True})
    if p.meta is not None and (p.meta.days_since_push or 0) > 365:
        return _claim(t["stale"].format(name=d.name, slug=p.meta.full_name, days=p.meta.days_since_push), "fact",
                      [p.meta.evidence], {"package": d.name, "repo": p.meta.full_name,
                                          "days_since_commit": p.meta.days_since_push})
    if p.scorecard is not None and p.scorecard < 5:
        return _claim(t["scorecard"].format(name=d.name, score=p.scorecard), "fact",
                      [p.scorecard_evidence], {"package": d.name, "score": p.scorecard})
    if d.version is None:
        return _claim(t["unresolved"].format(name=d.name, manifest=d.manifest), "fact", ev_dep,
                      {"package": d.name, "manifest": d.manifest})
    if not d.pinned and d.resolution != "lockfile":
        return _claim(t["unpinned"].format(name=d.name, manifest=d.manifest, spec=d.spec), "fact", ev_dep,
                      {"package": d.name, "manifest": d.manifest, "spec": d.spec})
    return None


def _max_fix(ecosystem: str, fixes: list[str]) -> Optional[str]:
    from .versions import parse_version
    best = best_v = None
    for f in fixes:
        pv = parse_version(ecosystem, f)
        if pv is not None and (best_v is None or best_v < pv):
            best, best_v = f, pv
    return best


def build_report(repo: str, repo_meta: Optional[dict], repo_ev: Optional[str], packages: list[PackageRisk],
                 repo_score: dict, lang: str = "en") -> dict:
    if lang not in T:
        raise ValueError(f"unsupported language {lang}")
    t = T[lang]
    ranked = sorted(packages, key=lambda p: (-p.score, p.dep.name))
    n_v = sum(1 for p in packages if p.vulns)
    summary = [_claim(t["summary"].format(repo=repo, score=repo_score["score"], verdict=VERDICT[lang][repo_score["verdict"]],
                                          n=len(packages), v=n_v), "summary", [], {})]
    if repo_meta and repo_meta.get("archived"):
        summary.append(_claim(t["repo_archived"].format(repo=repo), "fact", [repo_ev], {"repo": repo, "archived": True}))
    elif repo_meta and (repo_meta.get("days_since_commit") or 0) > 730:
        summary.append(_claim(t["repo_stale"].format(repo=repo, days=repo_meta["days_since_commit"]), "fact", [repo_ev],
                              {"repo": repo, "days_since_commit": repo_meta["days_since_commit"]}))
    if repo_meta and repo_meta.get("source") == "registry":
        pkg = repo_meta.get("package")
        if repo_meta.get("deprecated"):
            summary.append(_claim(t["repo_deprecated"].format(package=pkg), "fact", [repo_ev],
                                  {"package": pkg, "deprecated": True}))
        elif (repo_meta.get("days_since_release") or 0) > 730:
            summary.append(_claim(t["repo_release"].format(package=pkg, days=repo_meta["days_since_release"]), "fact",
                                  [repo_ev], {"package": pkg, "days_since_release": repo_meta["days_since_release"]}))
    risks = []
    for p in ranked:
        if p.score <= 0:
            break
        line = package_line(p, lang)
        if line:
            line["package"] = p.dep.name
            line["score"] = round(p.score, 1)
            risks.append(line)
        if len(risks) == 5:
            break
    # ---- three-step fix plan: the first three applicable steps, in priority order
    plan = []
    bad = [p for p in ranked if any(v.malicious for v in p.vulns)][:3]
    if bad:
        ev = [v.evidence for p in bad for v in p.vulns if v.malicious]
        plan.append(_claim(t["plan_remove"].format(items=_join([p.dep.name for p in bad], lang)), "fact",
                           _uniq(ev), {"packages": [p.dep.name for p in bad]}))
    vulnerable = [p for p in ranked if p.vulns and p not in bad]
    upg = []
    for p in vulnerable:
        target = _max_fix(p.dep.ecosystem, [v.fixed for v in p.vulns if v.fixed])
        if target:
            upg.append((p, target))
        if len(upg) == 3:
            break
    if upg:
        items = [t["arrow"].format(name=p.dep.name, fixed=f) for p, f in upg]
        ev = [e for p, _ in upg for e in p.dep.evidence + [v.evidence for v in p.vulns[:1]]]
        plan.append(_claim(t["plan_upgrade"].format(items=_join(items, lang)), "fact", _uniq(ev),
                           {"upgrades": {p.dep.name: f for p, f in upg}}))
    elif not bad:
        plan.append(_claim(t["plan_none"] if not vulnerable else t["vuln_nofix"], "advice", [], {}))
    dead = [p for p in ranked if p.meta and (p.meta.archived or (p.meta.days_since_push or 0) > 730)][:3]
    loose = [p for p in packages if p.dep.version is None or (not p.dep.pinned and p.dep.resolution != "lockfile")]
    if dead:
        plan.append(_claim(t["plan_replace"].format(items=_join([p.dep.name for p in dead], lang)), "fact",
                           _uniq([p.meta.evidence for p in dead]), {"packages": [p.dep.name for p in dead]}))
    if loose:
        plan.append(_claim(t["plan_pin"].format(n=len(loose)), "fact",
                           sorted({e for p in loose for e in p.dep.evidence}), {"count": len(loose)}))
    plan.append(_claim(t["plan_ci"], "advice", [], {}))
    plan.append(_claim(t["plan_bot"], "advice", [], {}))
    return {"lang": lang, "summary": summary, "top_risks": risks, "fix_plan": plan[:3]}
