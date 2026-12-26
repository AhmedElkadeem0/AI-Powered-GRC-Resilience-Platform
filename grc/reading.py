"""Turns an uploaded PDF or text file into requirements with page numbers. Nothing leaves this machine.

It runs as its own process with little memory and time, because an uploaded file can be built to hang or crash a reader:
  python3 -m grc.reading FILE [every]    prints JSON. "every" also keeps sentences without a duty, for contracts
"""
import json
import re
import resource
import subprocess
import sys

from .team import ROOT

import regulatory_ingestion as team  # noqa: E402  (found through grc.team)

MOST_PAGES, MOST_PARTS, SECONDS = 300, 600, 40
HEADING = re.compile(r"^(article|art\.|section|clause|rule|regulation|requirement)\s+\(?(\d+(?:\.\d+)*|[IVXLC]+)\)?\s*[.:)–—-]*\s*(.*)$", re.I)
PARAGRAPH = re.compile(r"^\(?(\d{1,2})[.)]\s+(\S.*)$")
DUTY = re.compile(r"\b(?:shall|must|required to|may not|prohibited|has the right|have the right)\b", re.I)
ARABIC = re.compile(r"[\u0600-\u06ff]")


class Unreadable(ValueError):
    """The file cannot be used. The message says why, for the person who uploaded it."""


def roman(text):
    total = 0
    values = [dict(I=1, V=5, X=10, L=50, C=100)[c] for c in text.upper()]
    for value, after in zip(values, values[1:] + [0]):
        total += -value if value < after else value
    return total


def pages_of(path):
    with open(path, "rb") as f:
        data = f.read()
    if data[:1024].lstrip().startswith(b"%PDF-"):
        try:
            return team.page_lines(path)
        except team.IngestionError as error:
            raise Unreadable(str(error).removeprefix(f"{path}: ")) from None
    try:
        text = data.decode("utf-8-sig")
    except UnicodeDecodeError:
        raise Unreadable("this is neither a PDF nor a plain text file") from None
    if "\0" in text:
        raise Unreadable("this is neither a PDF nor a plain text file")
    pages = [[" ".join(line.split()) for line in page.splitlines() if line.strip()] for page in text.split("\f")]
    if not any(pages):
        raise Unreadable("the file has no text")
    return pages


def clean(pages):
    """Drop page numbers, and headers or footers that stand on most pages."""
    shape = lambda line: re.sub(r"\d+", "#", line)
    seen = {}
    for page in pages:
        for line in {shape(x) for x in page[:3] + page[-3:]}:
            seen[line] = seen.get(line, 0) + 1
    repeated = {line for line, n in seen.items() if len(pages) >= 3 and n > len(pages) * 0.6}
    out = []
    for number, page in enumerate(pages, 1):
        for at, line in enumerate(page):
            edge = at < 3 or at >= len(page) - 3
            if not (edge and (shape(line) in repeated or team.is_page_number(line, number, len(pages)) or re.fullmatch(r"[-–\s]*\d{1,4}[-–\s]*", line))):
                out.append((number, line))
    return out


def by_heading(lines):
    """Split at "Article 1", "Section 2" and so on. The numbers must run on, so a wrapped line that only mentions an article is not a heading."""
    parts, last, word = [], None, None
    for page, line in lines:
        m = HEADING.match(line)
        if m and (word is None or m[1].lower() == word) and not re.match(r"[a-z(,]", m[3]):
            number = tuple(int(n) for n in m[2].split(".")) if m[2][0].isdigit() else (roman(m[2]),)
            if last is None and number[-1] in (0, 1) or last is not None and team.follows(last, number):
                last, word = number, m[1].lower()
                label = "Art." if word.startswith("art") else word.capitalize()
                parts.append({"number": f"{label} {'.'.join(map(str, number))}", "title": "", "lines": [(page, m[3])] if m[3] else []})
                continue
        if parts:
            parts[-1]["lines"].append((page, line))
    return parts if len(parts) >= 2 else []


def by_number(lines):
    parts, last = [], None
    for page, line in lines:
        m = team.CLAUSE.match(line)
        number = tuple(map(int, m[1].split("."))) if m else None
        if number and team.follows(last, number):
            last = number
            parts.append({"number": m[1], "title": "", "lines": [(page, m[2])]})
        elif parts:
            parts[-1]["lines"].append((page, line))
    return parts if len(parts) >= 2 else []


def by_letter(lines):
    """Split at (a), (1), (i) and deeper, the way United States and many other laws number their paragraphs."""
    first, parts, path = ("a", "1", "i"), [], []

    def after(level, mark, now):
        if level == 0:
            return len(mark) == 1 and mark.isalpha() and ord(mark) == ord(now) + 1
        return mark.isdigit() and int(mark) == int(now) + 1 if level == 1 else bool(re.fullmatch("[ivx]+", mark)) and roman(mark) == roman(now) + 1
    for page, line in lines:
        m = re.match(r"((?:\([a-z0-9]{1,4}\)\s?)+)\s*(\S.*)$", line)
        new = path[:] if m else None
        for mark in re.findall(r"\(([a-z0-9]+)\)", m[1]) if m else ():
            opens = not parts or new != path or re.search(r"[:.]$|\b(?:and|or)$", parts[-1]["lines"][-1][1])
            level = next((n for n in range(len(new) - 1, -1, -1) if after(n, mark, new[n])), None)
            if level is not None and not (new != path and level < len(new) - 1):
                new = new[:level] + [mark]
            elif len(new) < 3 and mark == first[len(new)] and opens:
                new = new + [mark]
            else:
                new = None
                break
        if new:
            path = new
            parts.append({"number": "".join(f"({x})" for x in path), "title": "", "lines": [(page, m[2])]})
        elif parts:
            parts[-1]["lines"].append((page, line))
    return parts if len(parts) >= 3 else []


def by_sentence(lines, every=False):
    """For a text without numbers: every sentence that states a duty, or every sentence."""
    parts, text, starts = [], "", []
    for page, line in lines:
        starts.append((len(text), page))
        text = f"{text}{line} "
    for m in re.finditer(r"\S.*?(?:[.;](?=\s)|$)", text):
        if every or DUTY.search(m[0]):
            pages = sorted({p for at, p in starts if m.start() <= at < m.end()} | {[p for at, p in starts if at <= m.start()][-1]})
            parts.append({"number": f"Sentence {len(parts) + 1}", "title": "", "lines": [(p, m[0] if n == 0 else "") for n, p in enumerate(pages)]})
    return parts


def titled(part):
    """Take a short first line without a duty as the title."""
    if len(part["lines"]) > 1:
        first, second = part["lines"][0][1], part["lines"][1][1]
        if len(first.split()) <= 12 and not DUTY.search(first) and first[-1:] not in ".;:," and (second[:1].isupper() or PARAGRAPH.match(second)):
            part["title"], part["lines"] = first, part["lines"][1:]
    return part


def paragraphs(part):
    """Split an article into its numbered paragraphs, so that each can be mapped and cited alone."""
    out, last = [], 0
    for page, line in part["lines"]:
        m = PARAGRAPH.match(line)
        if m and int(m[1]) == last + 1:
            last += 1
            out.append({"number": f"{part['number']}({last})", "title": part["title"], "lines": [(page, m[2])]})
        elif out:
            out[-1]["lines"].append((page, line))
        elif not m:
            out.append({"number": part["number"], "title": part["title"], "lines": [(page, line)]})
    return out if last >= 2 else [part]


def read(path, every=False):
    pages = pages_of(path)
    if len(pages) > MOST_PAGES:
        raise Unreadable(f"it has {len(pages)} pages, and the limit is {MOST_PAGES}")
    everything = " ".join(line for page in pages for line in page)
    letters = sum(c.isalpha() for c in everything) or 1
    if len(ARABIC.findall(everything)) > letters * 0.3:
        raise Unreadable("it is mostly in Arabic. The comparison rules only know English, so upload an English translation")
    lines = clean(pages)
    if parts := by_heading(lines):
        parts, how = [p for part in parts for p in paragraphs(titled(part))], "headings"
    elif parts := by_number(lines):
        parts, how = [titled(p) for p in parts], "numbers"
    elif parts := by_letter(lines):
        how = "letters"
    else:
        parts, how = by_sentence(lines, every), "sentences"
    out = []
    for p in parts:
        text = team.join([line for _, line in p["lines"] if line])
        if text:
            out.append({"number": p["number"], "title": p["title"], "text": text[:6000], "pages": sorted({n for n, _ in p["lines"]})})
    if not out:
        raise Unreadable("no numbered parts and no sentence with a duty, such as “shall” or “must”, were found")
    if len(out) > MOST_PARTS:
        raise Unreadable(f"it has {len(out)} parts, and the limit is {MOST_PARTS}. Upload the chapters you need")
    return {"pages": len(pages), "how": how, "parts": out}


def read_safely(path, every=False):
    """read() in a separate process that is stopped when it takes too long."""
    try:
        done = subprocess.run([sys.executable, "-m", "grc.reading", str(path), *(["every"] if every else [])], cwd=ROOT, capture_output=True, timeout=SECONDS + 5)
    except subprocess.TimeoutExpired:
        raise Unreadable("reading it took too long") from None
    try:
        answer = json.loads(done.stdout)
    except ValueError:
        raise Unreadable("the reader stopped. The file may be damaged or too complex") from None
    if "error" in answer:
        raise Unreadable(answer["error"])
    return answer


if __name__ == "__main__":
    resource.setrlimit(resource.RLIMIT_AS, (1_500_000_000,) * 2)
    resource.setrlimit(resource.RLIMIT_CPU, (SECONDS,) * 2)
    try:
        result = read(sys.argv[1], sys.argv[2:] == ["every"])
    except Unreadable as problem:
        result = {"error": str(problem)}
    print(json.dumps(result))
