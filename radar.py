import json
import os
import re
import smtplib
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN", "")
GMAIL_USER = os.environ.get("GMAIL_USER", "")
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "")
STATE_FILE = "state.json"

EXCLUDED_PLATFORMS = (
    "immunefi", "cantina", "sherlock", "hackenproof", "codehawks",
    "bugrap", "guardian", "auditone", "remedy", "certik", "hackerone",
    "bugcrowd", "intigriti", "yeswehack", "code4rena", "hats.finance",
    "hatsfinance",
)

IGNORED_ORGS = {
    "ethereum", "solana-labs", "bitcoin", "coinbase", "binance",
    "openzeppelin", "foundry-rs", "paradigmxyz", "ethers-io", "wevm",
}

REWARD_RE = re.compile(
    r"(bug\s*bounty|bounty\s*program|monetary\s*reward|financial\s*reward|"
    r"rewards?\s*(up\s*to|of|:)|\$\s?\d[\d,\.]*[kKmM]?|\d[\d,\.]*\s?(usd|usdc|usdt|eth)\b)",
    re.I,
)
EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
FORM_RE = re.compile(r"https?://[^\s\)\]>\"']+(?:bounty|security|report|disclosure|form|tally\.so|typeform|forms\.gle)[^\s\)\]>\"']*", re.I)

BAD_EMAIL_DOMAINS = (
    "noreply.github.com", "users.noreply.github.com", "example.com",
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "proton.me",
)

CODE_EXTS = (
    ".sol", ".vy", ".clar", ".move", ".cairo", ".func", ".tact",
    ".circom", ".nr", ".sway", ".fe", ".rs", ".go", ".cpp", ".c",
)

EXCLUDED_PATHS = (
    "/test/", "/tests/", "/mock/", "/mocks/", "/script/", "/scripts/",
    "/deploy/", "/docs/", "/doc/", "/frontend/", "/ui/", "/sdk/",
    "/cli/", "/bench/", "/fuzz/", "readme", ".lock", ".md",
)

def req(url, accept="application/vnd.github+json", timeout=15):
    headers = {"User-Agent": "web3-ozel-radar/1.0", "Accept": accept}
    if GITHUB_TOKEN and "api.github.com" in url:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    r = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(r, timeout=timeout) as resp:
        return resp.read().decode("utf-8", errors="ignore")

def gh_json(url):
    try:
        return json.loads(req(url))
    except Exception:
        return None

def load_state():
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                return json.load(f)
        except Exception:
            pass
    return {"initialized": False, "seen_commits": {}, "watched": {}, "pvr_cache": {}}

def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp, STATE_FILE)

def check_pvr(full_name, state):
    now = datetime.now(timezone.utc)
    cached = state["pvr_cache"].get(full_name)
    if cached:
        try:
            exp = datetime.fromisoformat(cached["exp"])
            if now < exp:
                return cached["open"]
        except Exception:
            pass
    is_open = False
    try:
        html = req(f"https://github.com/{full_name}/security/advisories/new", accept="text/html")
        low = html.lower()
        is_open = ("report a vulnerability" in low or "private vulnerability reporting" in low) and "not enabled" not in low
        ttl = timedelta(hours=24 if is_open else 72)
    except urllib.error.HTTPError as e:
        is_open = False
        ttl = timedelta(hours=72 if e.code in (403, 404) else 0.2)
    except Exception:
        is_open = False
        ttl = timedelta(minutes=15)
    state["pvr_cache"][full_name] = {"open": is_open, "exp": (now + ttl).isoformat()}
    return is_open

def get_security_text(full_name, branch):
    texts = []
    for path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "README.md"):
        try:
            raw = req(f"https://raw.githubusercontent.com/{full_name}/{branch}/{path}", accept="text/plain")
            if raw:
                texts.append(raw[:12000])
                if "SECURITY" in path:
                    break
        except Exception:
            continue
    return "\n".join(texts)

def analyze_channel_and_reward(full_name, branch, state):
    text = get_security_text(full_name, branch)
    if not text:
        return None
    low = text.lower()
    if any(p in low for p in EXCLUDED_PLATFORMS):
        return None
    if not REWARD_RE.search(text):
        return None
    pvr = check_pvr(full_name, state)
    emails = [
        e for e in set(EMAIL_RE.findall(text))
        if not any(e.lower().endswith("@" + d) for d in BAD_EMAIL_DOMAINS)
        and any(k in e.lower() for k in ("security", "bounty", "audit", "sec", "vuln", "disclosure"))
    ]
    forms = [
        u for u in set(FORM_RE.findall(text))
        if not any(p in u.lower() for p in EXCLUDED_PLATFORMS)
    ]
    if not pvr and not emails and not forms:
        return None
    channels = []
    if pvr:
        channels.append(f"GitHub PVR (https://github.com/{full_name}/security/advisories/new)")
    if emails:
        channels.append("E-posta: " + ", ".join(sorted(emails)[:3]))
    if forms:
        channels.append("Site/Form: " + ", ".join(sorted(forms)[:2]))
    reward_hits = re.findall(r"[^\n]{0,80}(?:bounty|reward|\$\s?\d[\d,\.]*[kKmM]?)[^\n]{0,80}", text, re.I)
    return {
        "channels": channels,
        "pvr": pvr,
        "reward_snippet": " | ".join(h.strip() for h in reward_hits[:2])[:280],
    }

def get_fresh_diff_summary(full_name, sha):
    data = gh_json(f"https://api.github.com/repos/{full_name}/commits/{sha}")
    if not data or "files" not in data:
        return [], ""
    files_kept = []
    patches = []
    for f in data.get("files", []):
        fn = f.get("filename", "")
        low = "/" + fn.lower()
        if not fn.lower().endswith(CODE_EXTS):
            continue
        if any(p in low for p in EXCLUDED_PATHS):
            continue
        patch = f.get("patch", "")
        if not patch:
            continue
        added = [line for line in patch.splitlines() if line.startswith("+") and not line.startswith("+++")]
        meaningful = [l for l in added if l[1:].strip() and not l[1:].strip().startswith(("//", "/*", "*", "#", "import ", "pragma ", "event ", "error "))]
        if len(meaningful) < 2:
            continue
        files_kept.append(fn)
        patches.append(f"--- {fn} ---\n" + "\n".join(patch.splitlines()[:60]))
    return files_kept[:10], "\n\n".join(patches)[:6000]

def send_mail(subject, body):
    if not (GMAIL_USER and GMAIL_APP_PASSWORD):
        print("Gmail bilgileri eksik:", subject)
        return
    msg = EmailMessage()
    msg["From"] = GMAIL_USER
    msg["To"] = GMAIL_USER
    msg["Subject"] = subject
    msg.set_content(body)
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, timeout=20) as smtp:
        smtp.login(GMAIL_USER, GMAIL_APP_PASSWORD)
        smtp.send_message(msg)
    print("Mail gonderildi:", subject)

def main():
    state = load_state()
    first_run = not state.get("initialized", False)
    since = (datetime.now(timezone.utc) - timedelta(days=2)).strftime("%Y-%m-%d")

    queries = [
        f'solidity "bug bounty" pushed:>{since}',
        f'smart contract "bug bounty" reward pushed:>{since}',
        f'defi "bug bounty" security.md pushed:>{since}',
        f'solidity "private vulnerability" pushed:>{since}',
    ]

    candidates = {}
    for q in queries:
        url = "https://api.github.com/search/repositories?q=" + urllib.parse.quote(q) + "&sort=updated&order=desc&per_page=15"
        res = gh_json(url)
        if not res:
            continue
        for repo in res.get("items", []):
            fn = repo.get("full_name", "")
            owner = fn.split("/")[0].lower() if "/" in fn else ""
            if not fn or owner in IGNORED_ORGS or repo.get("fork") or repo.get("archived"):
                continue
            if repo.get("size", 0) > 400000:
                continue
            candidates[fn] = repo

    alerts = 0
    for fn, repo in candidates.items():
        if alerts >= 5:
            break
        branch = repo.get("default_branch", "main")
        commits = gh_json(f"https://api.github.com/repos/{fn}/commits?sha={branch}&per_page=1")
        if not commits or not isinstance(commits, list):
            continue
        head = commits[0]
        sha = head.get("sha", "")
        if not sha:
            continue
        key = f"{fn}@{sha}"
        if key in state["seen_commits"]:
            continue

        info = analyze_channel_and_reward(fn, branch, state)
        if not info:
            state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
            continue

        is_new_repo = fn not in state["watched"]
        state["watched"][fn] = branch

        if first_run:
            state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
            continue

        files_kept, diff_text = get_fresh_diff_summary(fn, sha)
        event_type = "newrepo" if is_new_repo else "commit"
        if event_type == "commit" and not files_kept:
            state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
            continue

        commit_date = head.get("commit", {}).get("committer", {}).get("date", "")
        body = (
            f"Olay Tipi: {event_type}\n"
            f"Proje / Repo: https://github.com/{fn}\n"
            f"Dal: {branch}\n"
            f"Commit: {sha}\n"
            f"Commit Tarihi: {commit_date}\n"
            f"Bildirim Kanali: {' | '.join(info['channels'])}\n"
            f"Odul Ozeti: {info['reward_snippet']}\n"
            f"Degisen Dosyalar: {', '.join(files_kept) if files_kept else '(yeni repo - cekirdek kontratlari tara)'}\n\n"
            f"=== TAZE DIFF OZETI ===\n{diff_text or '(Yeni repo lansmani - dogrudan cekirdek kontratlara odaklan)'}\n"
        )
        send_mail(f"[RADAR-HEDEF] {event_type.upper()} | {fn} ({sha[:7]})", body)
        state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
        alerts += 1

    # Watchlist'teki bilinen repolarda yeni commit kontrolu
    for fn, branch in list(state["watched"].items())[:40]:
        if alerts >= 5:
            break
        if fn in candidates:
            continue
        commits = gh_json(f"https://api.github.com/repos/{fn}/commits?sha={branch}&per_page=1")
        if not commits or not isinstance(commits, list):
            continue
        head = commits[0]
        sha = head.get("sha", "")
        key = f"{fn}@{sha}"
        if not sha or key in state["seen_commits"]:
            continue
        if first_run:
            state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
            continue
        files_kept, diff_text = get_fresh_diff_summary(fn, sha)
        if not files_kept:
            state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
            continue
        info = analyze_channel_and_reward(fn, branch, state)
        if not info:
            state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
            continue
        commit_date = head.get("commit", {}).get("committer", {}).get("date", "")
        body = (
            f"Olay Tipi: commit\n"
            f"Proje / Repo: https://github.com/{fn}\n"
            f"Dal: {branch}\n"
            f"Commit: {sha}\n"
            f"Commit Tarihi: {commit_date}\n"
            f"Bildirim Kanali: {' | '.join(info['channels'])}\n"
            f"Odul Ozeti: {info['reward_snippet']}\n"
            f"Degisen Dosyalar: {', '.join(files_kept)}\n\n"
            f"=== TAZE DIFF OZETI ===\n{diff_text}\n"
        )
        send_mail(f"[RADAR-HEDEF] COMMIT | {fn} ({sha[:7]})", body)
        state["seen_commits"][key] = datetime.now(timezone.utc).isoformat()
        alerts += 1

    # Eski kayitlari temizle (hafif tutmak icin son 400 kayit)
    if len(state["seen_commits"]) > 400:
        keys = sorted(state["seen_commits"].items(), key=lambda x: x[1])[-400:]
        state["seen_commits"] = dict(keys)

    state["initialized"] = True
    save_state(state)
    print(f"Tarama bitti. Gonderilen bildirim: {alerts}, izlenen repo: {len(state['watched'])}")

if __name__ == "__main__":
    main()
