#!/usr/bin/env python3
"""XLT-1 standalone verifier (record-level; imports no CAIN code).

Recomputes every arm cell from the exported held-out rows, every hypothesis from those cells,
the paired decidability statistics, the derived headroom aggregates, and the manifest.
"""
from __future__ import annotations

import hashlib, json, math, sys
from pathlib import Path

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

STATUS = "AGI: NOT ESTABLISHED · RSI: EXPERIMENTAL"
ARMS = ("fixed", "tuned", "verified", "random", "oracle")


def canon(o):
    return json.dumps(o, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode()


def sha(b):
    return hashlib.sha256(b).hexdigest()


def merkle(fs):
    l = sorted(sha(p.read_bytes()) for p in fs)
    while len(l) > 1:
        if len(l) % 2:
            l.append(l[-1])
        l = [sha((l[i] + l[i + 1]).encode()) for i in range(0, len(l), 2)]
    return l[0] if l else sha(b"")


def mean(xs):
    return sum(xs) / len(xs) if xs else 0.0


def main() -> int:
    root = Path(sys.argv[1] if len(sys.argv) > 1 else ".").resolve()
    ck, fail = [], []

    def check(n, ok, d=""):
        ck.append({"check": n, "ok": bool(ok), "detail": str(d)[:240]})
        if not ok:
            fail.append(n)

    rd = json.loads((root / "XLT1_ROWS.json").read_text())
    rep = json.loads((root / "XLT1_RUN_REPORT.json").read_text())
    pre = json.loads((root / "XLT1_PREREGISTRATION.json").read_text())
    frz = json.loads((root / "XLT1_ENGINE_FREEZE.json").read_text())
    rev = json.loads((root / "SALTS.revealed.json").read_text())
    hr = json.loads((root / "XLT1_HEADROOM.json").read_text())
    man = json.loads((root / "MANIFEST.json").read_text())

    body = {k: v for k, v in pre.items() if k != "prereg_sha256"}
    check("prereg hash", sha(canon(body)) == pre["prereg_sha256"])
    check("freeze binds prereg", frz["prereg_sha256"] == pre["prereg_sha256"])
    check("report binds prereg", rep["prereg_sha256"] == pre["prereg_sha256"] == rd["prereg_sha256"])
    check("engine freeze", frz["files"] == pre["engine_files"])
    salts = rev["salts"]
    check("salt commitment", sha(json.dumps(salts).encode()) == pre["salt_commitment"])
    check("salts used", rd["design"]["salts"] == salts == rep["design"]["salts"])
    check("sealed", rep.get("sealed") is True and rd.get("sealed") is True and not rep.get("pilot"))
    if fail:
        print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail}, indent=1))
        return 1

    regs = rd["design"]["regimes"]
    hold = rd["hold_rows"]
    ho_regs = [r for r in rd["design"]["heldout_regimes"] if not r.startswith("ho|null")]
    src_regs = list(rd["design"]["source_regimes"])
    s1, s2 = salts

    def cell(salt, phase, rg, arm):
        rs = [r for r in hold if r["salt"] == salt and r["phase"] == phase and r["regime"] == rg and r["arm"] == arm]
        return {"n": len(rs), "mean_true": mean([r["true_found"] for r in rs]),
                "mean_false": mean([r["false_found"] for r in rs]),
                "mean_selected": mean([r["selected_n"] for r in rs]),
                "max_budget": max((r["budget_used"] for r in rs), default=0)}

    cells = {}
    for salt in salts:
        for rg in regs:
            phase = "heldout" if rg.startswith("ho|") else "source" if rg.startswith("src|") else "tune"
            for arm in ARMS:
                if phase in ("heldout", "source"):
                    cells[f"{salt}|{rg}|{arm}"] = cell(salt, phase, rg, arm)
    check("world count", all(c["n"] == rd["design"]["heldout_worlds"] for k, c in cells.items() if "|ho|" in k))
    mism = [k for k, v in cells.items() if k not in rep["cells"] or
            any(abs(v[f] - rep["cells"][k][f]) > 1e-9 for f in ("n", "mean_true", "mean_false", "max_budget"))]
    check("every cell recomputes", not mism, mism[:4])

    # every arm row must equal the configuration matrix entry it names
    mat_all = {(r["salt"], r["regime"], r["world"], r["cfg"]): r["true_found"]
               for r in hold if r["arm"] == "all"}
    arm_bad = [f"{r['salt'][:6]}/{r['regime']}/{r['world']}/{r['arm']}"
               for r in hold if r["arm"] in ARMS and r["phase"] == "heldout"
               and mat_all.get((r["salt"], r["regime"], r["world"], r["cfg"])) != r["true_found"]]
    check("arm rows match the configuration matrix", not arm_bad, arm_bad[:4])

    avg = lambda s, arm, rs: mean([cells[f"{s}|{r}|{arm}"]["mean_true"] for r in rs])

    # headroom aggregates recomputed from the stored split draws and the row matrix
    hok, happ = True, {}
    for s in salts:
        H = hr["per_salt"][s]
        mat = {(r["regime"], r["world"], r["cfg"]): r["true_found"]
               for r in hold if r["salt"] == s and r["arm"] == "all" and r["regime"] in ho_regs}
        worlds = sorted({(rg, w) for (rg, w, _) in mat})
        fixed_i = rd["design"]["default_index"]
        apparent = mean([max(mat[(rg, w, i)] for i in range(len(rd["design"]["configs"]))) - mat[(rg, w, fixed_i)]
                         for rg, w in worlds])
        happ[s] = apparent
        gains = [x["gain"] for x in H["splits"]]
        rhos = sorted(x["rho"] for x in H["splits"])
        gm = mean(gains)
        sd = math.sqrt(sum((x - gm) ** 2 for x in gains) / (len(gains) - 1))
        se = sd / math.sqrt(len(gains))
        ok = (abs(apparent - H["apparent_headroom"]) < 1e-9 and abs(gm - H["cv_gain_mean"]) < 1e-9
              and abs(H["cv_gain_ci95"][0] - (gm - 1.959964 * se)) < 1e-9
              and abs(H["cv_gain_ci95"][1] - (gm + 1.959964 * se)) < 1e-9
              and abs(rhos[len(rhos) // 2] - H["spearman_median"]) < 1e-9)
        hok = hok and ok
        repH = rep["headline"]["headroom"][s]
        hok = hok and abs(repH["apparent_headroom"] - apparent) < 1e-9
    check("headroom recomputes", hok, happ)

    def paired(a, b, regs_):
        idx = {(r["regime"], r["world"], r["arm"]): r["true_found"] for r in hold if r["salt"] == s1}
        d = [idx[(rg, w, a)] - idx[(rg, w, b)] for (rg, w, p) in list(idx) if p == a and rg in regs_]
        n = len(d); m = mean(d)
        sd = math.sqrt(sum((x - m) ** 2 for x in d) / (n - 1)); se = sd / math.sqrt(n)
        lo, hi = m - 1.959964 * se, m + 1.959964 * se
        mde = 2.801585 * se
        out = ("CONFIRMED" if lo > 0 and m >= 0.10 else "NEGATIVE" if hi < 0 else
               "INFORMATIVE_NULL" if hi < 0.10 else "UNDERPOWERED" if mde > 0.10 else "SIGNIFICANT_BELOW_SESOI")
        return {"n": n, "mean": m, "sd": sd, "ci95": [lo, hi], "mde80": mde, "outcome": out}

    dres = {}
    for s in salts:
        for a, b in (("verified", "fixed"), ("verified", "tuned"), ("verified", "random")):
            idx = {(r["regime"], r["world"], r["arm"]): r["true_found"] for r in hold if r["salt"] == s}
            d = [idx[(rg, w, a)] - idx[(rg, w, b)] for (rg, w, p) in list(idx) if p == a and rg in ho_regs]
            n = len(d); m = mean(d)
            sd = math.sqrt(sum((x - m) ** 2 for x in d) / (n - 1)); se = sd / math.sqrt(n)
            lo, hi = m - 1.959964 * se, m + 1.959964 * se
            mde = 2.801585 * se
            out = ("CONFIRMED" if lo > 0 and m >= 0.10 else "NEGATIVE" if hi < 0 else
                   "INFORMATIVE_NULL" if hi < 0.10 else "UNDERPOWERED" if mde > 0.10 else "SIGNIFICANT_BELOW_SESOI")
            dres[(s, a, b)] = {"n": n, "mean": m, "ci95": [lo, hi], "mde80": mde, "outcome": out}

    mism_d = []
    for s in salts:
        for a, b in (("verified", "fixed"), ("verified", "tuned"), ("verified", "random")):
            key = None
            for k in rep["hypotheses"]:
                h = rep["hypotheses"][k]
                if (isinstance(h.get("decidability"), dict)
                        and abs(h["decidability"]["mean"] - dres[(s, a, b)]["mean"]) < 1e-9
                        and abs(h["decidability"]["mde80"] - dres[(s, a, b)]["mde80"]) < 1e-9
                        and h["decidability"]["outcome"] == dres[(s, a, b)]["outcome"]):
                    key = k
            if key is None:
                mism_d.append(f"{a}-{b}")
    check("decidability recomputes", not mism_d, mism_d)

    def hyps_for(s, tag):
        H = hr["per_salt"][s]
        g = lambda a, b: dres[(s, a, b)]
        h = {
            f"H1_apparent_headroom_exists{tag}": (H["apparent_headroom"] >= 0.15),
            f"H2_headroom_not_transferable{tag}": (H["cv_gain_ci95"][1] < 0.10),
            f"H3_config_ranking_unreliable{tag}": (H["spearman_median"] <= 0.50),
            f"H4_gated_transfer_not_confirmed{tag}": (g("verified", "fixed")["outcome"] != "CONFIRMED"),
            f"H5_gate_does_not_hurt{tag}": (g("verified", "tuned")["mean"] >= -0.05),
            f"H6_verified_beats_random{tag}": (g("verified", "random")["mean"] >= -0.10),
            f"H7_source_regimes_no_harm{tag}": (avg(s, "verified", src_regs) >= avg(s, "fixed", src_regs) - 0.05),
            f"H8_false_discoveries_and_budget{tag}": (
                (cells[f"{s}|ho|null|0.00|4800|verified"]["mean_false"] <= 0.10) and
                all(c["max_budget"] <= regs[k.split("|", 1)[1].rsplit("|", 1)[0]][4]
                    for k, c in cells.items() if "|oracle" not in k)),
            f"H9_no_shock_no_harm{tag}": (cells[f"{s}|ho|noshock|0.20|4800|verified"]["mean_true"]
                                          >= cells[f"{s}|ho|noshock|0.20|4800|fixed"]["mean_true"] - 0.05),
        }
        return h

    hy = {**hyps_for(s1, ""), **hyps_for(s2, " (salt 2)")}
    hm = [k for k in hy if rep["hypotheses"].get(k, {}).get("supported") != hy[k]]
    check("every hypothesis recomputes", not hm, hm[:3])
    check("hypothesis count", rep["hypotheses_supported"] == sum(hy.values()) and
          rep["hypotheses_total"] == len(hy))
    check("verdict", rep["verdict"] == ("FLAT_DESIGN_HEADROOM_AUDIT_SUPPORTED" if all(hy.values()) else "NOT_SUPPORTED"))
    base = ["H1_apparent_headroom_exists", "H2_headroom_not_transferable", "H3_config_ranking_unreliable",
            "H4_gated_transfer_not_confirmed", "H6_verified_beats_random", "H8_false_discoveries_and_budget"]
    h10 = all(hy[b] and hy[b + " (salt 2)"] for b in base)
    check("prereg H10 replication (derived, not in the 18)", hr["H10_supported"] == h10, h10)
    check("sparse headline", all(abs(rep["headline"]["sparse_avg"][a] - round(avg(s1, a, ho_regs), 4)) < 1e-9
                                 for a in ARMS))
    check("status", rep["status"] == STATUS == pre["status"])
    check("no model calls", rep.get("model_calls") == 0 and man.get("model_calls") == 0)
    check("external review not claimed", rep.get("external_review") == "NOT_OBTAINED")

    files = sorted(p for p in root.rglob("*") if p.is_file() and "__pycache__" not in p.parts and
                   p.name not in ("MANIFEST.json", "MERKLE_ROOT.txt", "VERIFICATION_RESULTS.json", "TAMPER_RESULTS.json"))
    mb = {k: man[k] for k in ("schema", "study", "status", "name", "created_at", "verifier", "pubkey_ed25519",
                              "files", "merkle_root", "engine_withheld", "external_review", "model_calls")}
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(man["pubkey_ed25519"])).verify(
            bytes.fromhex(man["signature"]), canon(mb))
        check("manifest signature", True)
    except Exception:
        check("manifest signature", False)
    check("file hashes", all(man["files"].get(str(p.relative_to(root))) == sha(p.read_bytes()) for p in files))
    check("manifest set", sorted(man["files"]) == sorted(str(p.relative_to(root)) for p in files))
    check("merkle", man["merkle_root"] == merkle(files))
    check("source withheld", man.get("engine_withheld") is True and
          not any(p.suffix == ".py" and "verify" not in p.name for p in files))
    print(json.dumps({"checks": len(ck), "passed": sum(x["ok"] for x in ck), "failed": fail,
                      "verdict": rep["verdict"], "H10": h10}, indent=1))
    return 0 if not fail else 1


if __name__ == "__main__":
    raise SystemExit(main())
