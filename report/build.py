"""Builds report/CNC419_Report.pdf from report/report.html. Run demo/run.sh first for the pictures, then: .venv/bin/python report/build.py

The measured mapping figures come from the platform itself, so the report cannot drift from them. Needs Chromium.
"""
import json
import subprocess
import sys
from pathlib import Path

HERE = Path(__file__).parent
sys.path.insert(0, str(HERE.parent))
from grc.regulations import quality  # noqa: E402

q = quality()["real"]
rules, second = q["duties"], q["with_second_reader"]
row = lambda name, x: f"<tr><td>{name}</td><td class=n>{x['right']} of {rules['expected']}</td><td class=n>{x['right']} of {x['proposed']}</td></tr>"      # noqa: E731
values = {"MAPPING": row("Fixed rules alone", rules) + row("Both readers agree", second["both_agree"]) + row("Either reader", second["either"]), "ARCHITECTURE": (HERE.parent / "docs/architecture.svg").read_text(encoding="utf-8")}
from grc.continuity import START  # noqa: E402

company = {a["asset_id"]: a for a in json.loads((HERE.parent / "data/assets.json").read_text(encoding="utf-8"))}
minutes, verdict = (lambda n: f"{n:,} min"), lambda good: "Passed" if good else "<b>Failed</b>"      # noqa: E731
values["BIA"] = "".join(f"<tr><td>{company[a]['name']}</td><td class=n>{minutes(t['rto_minutes'] + t['wrt_minutes'])}</td><td class=n>{minutes(company[a]['mtd_minutes'])}</td><td>{verdict(t['rto_minutes'] + t['wrt_minutes'] <= company[a]['mtd_minutes'])}</td>"
                        f"<td class=n>{minutes(t['data_loss_minutes'])}</td><td class=n>{minutes(company[a]['rpo_minutes'])}</td><td>{verdict(t['data_loss_minutes'] <= company[a]['rpo_minutes'])}</td></tr>" for a, t in START["assets"].items())
html = (HERE / "report.html").read_text(encoding="utf-8")
for key, value in values.items():
    assert "{{" + key + "}}" in html, key
    html = html.replace("{{" + key + "}}", value)
built = HERE / "built.html"
try:
    built.write_text(html, encoding="utf-8")
    subprocess.run(["chromium", "--headless=new", "--no-pdf-header-footer", f"--print-to-pdf={HERE / 'CNC419_Report.pdf'}", built.as_uri()], check=True, capture_output=True, timeout=60)
finally:
    built.unlink(missing_ok=True)
