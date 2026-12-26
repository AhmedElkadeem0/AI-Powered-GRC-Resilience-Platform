"""Risk scoring methods. Each is one function and one entry in METHODS; to add a method, add both.

Every method gets the same facts on a scale from 1 (very low) to 5 (very high): how likely it is that someone tries, how
likely the attempt succeeds, and the impact on confidentiality, integrity, availability and legal duties. Each returns a
level from 1 to 5, the method's own number, its likelihood, and its steps in words, so that a person can redo it by hand.

Most methods have their own scales. Where one of ours had to be converted, or a method leaves a choice open, the step or the
list of weights says so. Tables marked "published" were copied from the source named beside them.
"""
LEVELS = ("Very low", "Low", "Moderate", "High", "Very high")
AREAS = {"confidentiality": "Secrecy", "integrity": "Correctness", "availability": "Availability", "legal": "Legal duties"}
VL, L, M, H, VH = 1, 2, 3, 4, 5
# NIST SP 800-30 Rev. 1, table G-5: rows are the chance that it is tried, columns the chance that it then does harm.
G5 = {VH: (L, M, H, VH, VH), H: (L, M, M, H, VH), M: (L, L, M, M, H), L: (VL, L, L, M, M), VL: (VL, VL, L, L, L)}
# Table I-2: rows are the overall likelihood, columns the impact.
I2 = {VH: (VL, L, M, H, VH), H: (VL, L, M, H, VH), M: (VL, L, M, M, H), L: (VL, L, L, L, M), VL: (VL, VL, VL, L, L)}
# Our own choices, which the CISO may change on the screen: shares in percent, and the order of the impact areas in OCTAVE (4 counts most).
START = {"likelihood": {"tried": 40, "succeeds": 60}, "impact": {"confidentiality": 30, "integrity": 30, "availability": 20, "legal": 20},
         "ranks": {"confidentiality": 4, "integrity": 3, "legal": 2, "availability": 1}}
BANDS = (0, 3, 6, 12, 18)      # the lowest score of each level, out of 25


# OCTAVE Allegro (CMU/SEI-2007-TR-012), steps 7 and 8. The organisation ranks its impact areas.
OCTAVE_POOLS = {"High": (1, 2, 2), "Medium": (2, 2, 3), "Low": (3, 3, 4)}      # published example; columns: high, middle, low score
OCTAVE_ANSWER = {1: ("mitigate", H), 2: ("mitigate or defer", M), 3: ("defer or accept", L), 4: ("accept", VL)}
# CRAMM risk matrix, published in I. El Fray, CISIM 2012, table 1. Rows: asset value 1 to 10. Columns: threat very low to
# very high, each with vulnerability low, medium, high.
CRAMM = [[int(x) for x in row.split()] for row in """1 1 1 1 1 1 1 1 2 1 2 2 2 2 3
1 1 2 1 2 2 2 2 3 2 3 3 3 3 4
1 2 2 2 2 2 2 3 3 3 3 4 3 4 4
2 2 3 2 3 3 3 3 4 3 4 4 3 4 4
2 3 3 3 3 4 3 4 4 4 4 4 4 4 5
3 3 4 3 4 4 4 4 5 4 5 5 5 5 6
3 4 4 4 4 5 4 5 5 5 5 6 5 6 6
4 4 5 4 5 5 5 5 6 5 6 6 6 6 7
4 5 5 5 5 6 5 6 6 6 6 7 6 7 7
5 5 6 5 6 6 6 6 6 6 7 7 7 7 7""".splitlines()]
CRAMM_MEANS = {1: ("negligible", VL), 2: ("negligible", L), 3: ("tolerable", M), 4: ("tolerable", M), 5: ("inadmissible", H), 6: ("inadmissible", H), 7: ("intolerable", VH)}
# MEHARI 2010 (CLUSIF), fundamental concepts, appendix F1: a deliberate act without deterrence. Rows: exposure 1 to 4, columns: prevention 1 to 4.
MEHARI_LIKELIHOOD = ((1, 1, 1, 1), (2, 2, 2, 1), (3, 3, 2, 1), (4, 4, 3, 2))
MEHARI_SERIOUSNESS = ((1, 1, 1, 2), (1, 2, 2, 3), (2, 3, 3, 4), (2, 3, 4, 4))      # rows: impact 1 to 4, columns: likelihood 1 to 4
MEHARI_MEANS = {1: ("accepted", VL), 2: ("accepted", L), 3: ("inadmissible", H), 4: ("intolerable", VH)}
# EBIOS Risk Manager (ANSSI) gives four severities and four likelihoods, and leaves this grid to each organisation. It is our own.
EBIOS_GRID = ((VL, VL, L, L), (L, L, M, M), (L, M, H, H), (M, H, VH, VH))
FOUR = {VL: 1, L: 1, M: 2, H: 3, VH: 4}      # our conversion to the four steps of MEHARI and EBIOS


def name(level):
    return LEVELS[level - 1]


def nist_800_30(tried, succeeds, impact):
    likelihood, worst = G5[tried][succeeds - 1], max(impact.values())
    level = I2[likelihood][worst - 1]
    areas = " and ".join(AREAS[k].lower() for k in AREAS if impact[k] == worst)
    return {"level": level, "score": level, "likelihood": name(likelihood), "steps": [
        f"Likelihood (table G-5): tried {name(tried)}, succeeds {name(succeeds)}, together {name(likelihood)}.",
        f"Impact: the worst area counts, {areas}: {name(worst)}.",
        f"Risk (table I-2): likelihood {name(likelihood)} and impact {name(worst)} give {name(level)}."]}


def iso_27005(tried, succeeds, impact, weights):
    chance, share = weights["likelihood"], weights["impact"]
    likelihood = chance["tried"] * tried + chance["succeeds"] * succeeds      # in hundredths
    average, worst = sum(share[k] * impact[k] for k in AREAS), max(impact.values())
    consequence = average + 100 * worst                     # in two-hundredths: half the average, half the worst area
    product = likelihood * consequence                      # in twenty-thousandths
    level = sum(product >= least * 20_000 for least in BANDS)
    return {"level": level, "score": round(product / 20_000, 1), "likelihood": f"{likelihood / 100:g} of 5", "steps": [
        f"Likelihood: {chance['tried']}% × {tried} + {chance['succeeds']}% × {succeeds} = {likelihood / 100:g}.",
        "Average impact: " + " + ".join(f"{share[k]}% × {impact[k]} ({AREAS[k].lower()})" for k in AREAS) + f" = {average / 100:g}.",
        f"Consequence: half the average and half the worst area, so that one disaster is not averaged away: ({average / 100:g} + {worst}) / 2 = {consequence / 200:g}.",
        f"Risk: {likelihood / 100:g} × {consequence / 200:g} = {product / 20_000:.1f} of 25, which is {name(level)}."]}


def octave_allegro(tried, succeeds, impact, weights):
    ranks = weights["ranks"]
    value = {k: 3 if v >= H else 2 if v == M else 1 for k, v in impact.items()}
    total, both = sum(ranks[k] * value[k] for k in AREAS), tried + succeeds
    chance = "High" if both >= 8 else "Medium" if both >= 5 else "Low"
    pool = OCTAVE_POOLS[chance][0 if total >= 20 else 1 if total > 10 else 2]
    answer, level = OCTAVE_ANSWER[pool]
    return {"level": level, "score": total, "likelihood": chance, "steps": [
        "Relative risk score: " + " + ".join(f"{ranks[k]} × {value[k]} ({AREAS[k].lower()})" for k in sorted(ranks, key=lambda k: -ranks[k])) + f" = {total} of 30. Each area is its rank times low 1, medium 2 or high 3.",
        f"Probability: the average of tried {tried} and succeeds {succeeds} is {both / 2:g}, which is {chance}.",
        f"Pool {pool}: {answer}. We show this as {name(level)}."]}


def cramm(tried, succeeds, impact):
    value, weak = 2 * max(impact.values()), 0 if succeeds <= L else 1 if succeeds == M else 2
    risk = CRAMM[value - 1][3 * (tried - 1) + weak]
    means, level = CRAMM_MEANS[risk]
    weakness = ("low", "medium", "high")[weak]
    return {"level": level, "score": risk, "likelihood": f"threat {name(tried).lower()}, vulnerability {weakness}", "steps": [
        f"Asset value: twice the worst impact area = {value} of 10.", f"Threat: {name(tried)}. Vulnerability: succeeds {name(succeeds)} counts as {weakness}.",
        f"Risk (CRAMM matrix): {risk} of 7, {means}. We show this as {name(level)}."]}


def mehari(tried, succeeds, impact):
    exposure, prevention, worst = FOUR[tried], 5 - FOUR[succeeds], FOUR[max(impact.values())]
    likelihood = MEHARI_LIKELIHOOD[exposure - 1][prevention - 1]
    serious = MEHARI_SERIOUSNESS[worst - 1][likelihood - 1]
    means, level = MEHARI_MEANS[serious]
    return {"level": level, "score": serious, "likelihood": f"{likelihood} of 4", "steps": [
        f"Exposure {exposure} of 4 (tried {name(tried)}), prevention {prevention} of 4 (succeeds {name(succeeds)}), no deterrence assumed: likelihood {likelihood} of 4 (appendix F1).",
        f"Impact: the worst area, {worst} of 4.", f"Seriousness (MEHARI grid): {serious} of 4, {means}. We show this as {name(level)}."]}


def ebios_rm(tried, succeeds, impact):
    severity, likelihood = FOUR[max(impact.values())], FOUR[succeeds]
    determined = tried == VH and likelihood < 4
    likelihood += determined
    level = EBIOS_GRID[severity - 1][likelihood - 1]
    return {"level": level, "score": severity * likelihood, "likelihood": f"V{likelihood}", "steps": [
        f"Severity: the worst impact area, G{severity} of G4.",
        f"Likelihood: succeeds {name(succeeds)} gives V{likelihood - determined} of V4." + (" The attacker is very determined, so it goes up one step." if determined else ""),
        f"Risk (our own grid): G{severity} and V{likelihood} give {name(level)}."]}


METHODS = {
    "nist-800-30": {"name": "NIST SP 800-30", "run": nist_800_30, "about": "Looks the level up in tables G-5 and I-2 of NIST SP 800-30 Rev. 1. The worst impact area counts.",
                    "weights": ["Tables G-5 and I-2 as published", "Impact: the highest of the four areas (our choice)"]},
    "iso-27005": {"name": "ISO/IEC 27005", "run": iso_27005, "about": "Follows the likelihood and consequence approach of ISO/IEC 27005. The standard leaves scales and formulas to each organisation, so these weights and bands are our own and need approval.",
                  "own": lambda w: [f"Likelihood: {w['likelihood']['tried']}% tried, {w['likelihood']['succeeds']}% succeeds", "Consequence: half the worst area, half the average of " + ", ".join(f"{v}% {AREAS[k].lower()}" for k, v in w["impact"].items())],
                  "weights": ["Score out of 25: " + ", ".join(f"{LEVELS[i]} from {BANDS[i]}" for i in range(1, 5))]},
    "octave-allegro": {"name": "OCTAVE Allegro", "run": octave_allegro, "about": "Ranks the impact areas, adds rank times impact, and puts the risk in one of four pools by score and probability. It weighs all areas together, so a disaster in one low-ranked area scores lower than with other methods.",
                       "own": lambda w: ["Ranks, our own: " + ", ".join(f"{AREAS[k].lower()} {v}" for k, v in sorted(w["ranks"].items(), key=lambda x: -x[1]))],
                       "weights": ["Pools: the example matrix of the guide. Its score limits (16 and 30 of 45) are scaled to our four areas (11 and 20 of 30)",
                                   "Probability, our conversion: the average of tried and succeeds. High from 4, Medium from 2.5", "Shown as: mitigate High, mitigate or defer Moderate, defer or accept Low, accept Very low"]},
    "cramm": {"name": "CRAMM", "run": cramm, "about": "Looks the risk up from asset value, threat and vulnerability. The matrix comes from a published paper, not from the tool itself. It is strict: a serious impact is High even before an attack, so a proven attack often does not change the level.",
              "weights": ["Matrix as published by El Fray (2012), table 1", "Asset value, our conversion: twice the worst impact area", "Vulnerability, our conversion: succeeds 1 or 2 is low, 3 is medium, 4 or 5 is high", "Shown as: 1 Very low, 2 Low, 3 and 4 Moderate, 5 and 6 High, 7 Very high"]},
    "mehari": {"name": "MEHARI 2010", "run": mehari, "about": "Uses CLUSIF's standard grids for a deliberate act. It has only four steps, so a proven attack can raise the likelihood without changing the final level.",
               "weights": ["Grids as published by CLUSIF: likelihood (appendix F1) and seriousness", "Our conversion to four steps: Very low and Low 1, Moderate 2, High 3, Very high 4", "Deterrence is not recorded, so none is assumed", "Shown as: 1 Very low, 2 Low, 3 High, 4 Very high"]},
    "ebios-rm": {"name": "EBIOS Risk Manager", "run": ebios_rm, "about": "Uses ANSSI's severity G1 to G4 and likelihood V1 to V4, judged directly for the whole scenario. The full method has five workshops; only its scoring is used here.",
                 "weights": ["Our conversion to four steps: Very low and Low 1, Moderate 2, High 3, Very high 4", "A very determined attacker raises the likelihood by one step, as the guide allows. Other values of tried do not count",
                             "Grid, our own: " + "; ".join(f"G{i + 1}: " + ", ".join(name(x) for x in row) for i, row in enumerate(EBIOS_GRID))]},
}


def score(method, tried, succeeds, impact, weights=START):
    m = METHODS[method]
    return m["run"](tried, succeeds, impact, weights) if "own" in m else m["run"](tried, succeeds, impact)


def described(weights):
    """Every method with its weights in words, as the screen shows them."""
    return {k: {"name": m["name"], "about": m["about"], "weights": (m["own"](weights) if "own" in m else []) + m["weights"], "own": "own" in m} for k, m in METHODS.items()}
