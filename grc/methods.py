"""Risk scoring methods. Each is one function and one entry in METHODS; to add a method, add both.

Every method gets the same facts on a scale from 1 (very low) to 5 (very high): how likely it is that someone tries, how
likely the attempt succeeds, and the impact on confidentiality, integrity, availability and legal duties. Each returns a
level from 1 to 5, a number to sort by, and its steps in words, so that a person can redo it by hand.
"""
LEVELS = ("Very low", "Low", "Moderate", "High", "Very high")
AREAS = {"confidentiality": "Secrecy", "integrity": "Correctness", "availability": "Availability", "legal": "Legal duties"}
VL, L, M, H, VH = 1, 2, 3, 4, 5
# NIST SP 800-30 Rev. 1, table G-5: rows are the chance that it is tried, columns the chance that it then does harm.
G5 = {VH: (L, M, H, VH, VH), H: (L, M, M, H, VH), M: (L, L, M, M, H), L: (VL, L, L, M, M), VL: (VL, VL, L, L, L)}
# Table I-2: rows are the overall likelihood, columns the impact.
I2 = {VH: (VL, L, M, H, VH), H: (VL, L, M, H, VH), M: (VL, L, M, M, H), L: (VL, L, L, L, M), VL: (VL, VL, VL, L, L)}
LIKELIHOOD_WEIGHTS = {"tried": 40, "succeeds": 60}
IMPACT_WEIGHTS = {"confidentiality": 30, "integrity": 30, "availability": 20, "legal": 20}
BANDS = (0, 3, 6, 12, 18)      # the lowest score of each level, out of 25


def name(level):
    return LEVELS[level - 1]


def nist_800_30(tried, succeeds, impact):
    likelihood, worst = G5[tried][succeeds - 1], max(impact.values())
    level = I2[likelihood][worst - 1]
    areas = " and ".join(AREAS[k].lower() for k in AREAS if impact[k] == worst)
    return {"level": level, "score": level, "steps": [
        f"Likelihood (table G-5): tried {name(tried)}, succeeds {name(succeeds)}, together {name(likelihood)}.",
        f"Impact: the worst area counts, {areas}: {name(worst)}.",
        f"Risk (table I-2): likelihood {name(likelihood)} and impact {name(worst)} give {name(level)}."]}


def iso_27005(tried, succeeds, impact):
    likelihood = LIKELIHOOD_WEIGHTS["tried"] * tried + LIKELIHOOD_WEIGHTS["succeeds"] * succeeds      # in hundredths
    average, worst = sum(IMPACT_WEIGHTS[k] * impact[k] for k in AREAS), max(impact.values())
    consequence = average + 100 * worst                     # in two-hundredths: half the average, half the worst area
    product = likelihood * consequence                      # in twenty-thousandths
    level = sum(product >= least * 20_000 for least in BANDS)
    return {"level": level, "score": round(product / 20_000, 1), "steps": [
        f"Likelihood: {LIKELIHOOD_WEIGHTS['tried']}% × {tried} + {LIKELIHOOD_WEIGHTS['succeeds']}% × {succeeds} = {likelihood / 100:g}.",
        "Average impact: " + " + ".join(f"{IMPACT_WEIGHTS[k]}% × {impact[k]} ({AREAS[k].lower()})" for k in AREAS) + f" = {average / 100:g}.",
        f"Consequence: half the average and half the worst area, so that one disaster is not averaged away: ({average / 100:g} + {worst}) / 2 = {consequence / 200:g}.",
        f"Risk: {likelihood / 100:g} × {consequence / 200:g} = {product / 20_000:.1f} of 25, which is {name(level)}."]}


METHODS = {
    "nist-800-30": {"name": "NIST SP 800-30", "run": nist_800_30, "about": "Looks the level up in tables G-5 and I-2 of NIST SP 800-30 Rev. 1. The worst impact area counts.",
                    "weights": ["Tables G-5 and I-2 as published", "Impact: the highest of the four areas (our choice)"]},
    "iso-27005": {"name": "ISO/IEC 27005", "run": iso_27005, "about": "Follows the likelihood and consequence approach of ISO/IEC 27005. The standard leaves scales and formulas to each organisation, so these weights and bands are our own and need approval.",
                  "weights": [f"Likelihood: {LIKELIHOOD_WEIGHTS['tried']}% tried, {LIKELIHOOD_WEIGHTS['succeeds']}% succeeds", "Consequence: half the worst area, half the average of " + ", ".join(f"{v}% {AREAS[k].lower()}" for k, v in IMPACT_WEIGHTS.items()),
                              "Score out of 25: " + ", ".join(f"{LEVELS[i]} from {BANDS[i]}" for i in range(1, 5))]},
}


def score(method, tried, succeeds, impact):
    return METHODS[method]["run"](tried, succeeds, impact)
