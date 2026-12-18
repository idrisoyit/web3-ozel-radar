import concurrent.futures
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
    "hatsfinance", "skynet.certik", "r.xyz",
    "make.fun", "gitcoin", "bountycaster", "algora.io", "superteam",
    "dorahacks", "devpost", "ethglobal", "taikai", "dework", "layer3",
    "galxe", "zealy", "questn", "onlydust", "issuehunt", "polar.sh",
    "bounty0x", "farcaster", "warpcast",
)

IGNORED_ORGS = {
    "ethereum", "solana-labs", "anza-xyz", "bitcoin", "coinbase", "binance",
    "openzeppelin", "foundry-rs", "paradigmxyz", "ethers-io", "wevm",
    "trufflesuite", "nomicfoundation", "consensys", "web3", "rust-lang",
    "golang", "torvalds", "microsoft", "google", "meta", "facebook",
    "apple", "aws", "apache", "kubernetes",
}

ALLOWED_REPO_LANGUAGES = {
    "solidity", "vyper", "move", "cairo", "clarity", "rust", "go",
    "c", "c++", "c#", "java", "kotlin", "zig", "nim", "elixir",
    "ocaml", "circom", "noir", "sway", "tact", "func", "yul", "leo",
}

SECURITY_CONTEXT_RE = re.compile(
    r"(vulnerabilit|exploit|critical\s+(bug|severity|impact)|responsible\s+disclosure|"
    r"security\s+advisory|private\s+vulnerability|smart\s+contract\s+(bug|security)|"
    r"zero[- ]?day|fund[s]?\s+at\s+risk|loss\s+of\s+funds|bug\s+bounty\s+program)",
    re.I,
)

MONEY_RE = re.compile(
    r"(\$\s?[1-9]\d{2,}(?:,\d{3})*(?:\.\d+)?\s?[kKmM]?|"
    r"\$\s?[1-9]\d*(?:\.\d+)?\s?[kKmM]\b|"
    r"\b[1-9]\d{2,}(?:,\d{3})*\s?(?:usd|usdc|usdt|dai)\b|"
    r"\b[1-9]\d*(?:\.\d+)?\s?(?:eth|btc|sol)\b)",
    re.I,
)

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
SECURITY_FORM_RE = re.compile(
    r"https?://[^\s\)\]>\"']+(?:security|bug-bounty|bugbounty|vulnerability|disclosure)[^\s\)\]>\"']*",
    re.I,
)

BAD_EMAIL_DOMAINS = (
    "noreply.github.com", "users.noreply.github.com", "example.com",
    "domain.com", "email.com", "gmail.com", "yahoo.com", "hotmail.com",
    "outlook.com", "proton.me", "protonmail.com", "icloud.com",
)

SECURITY_EMAIL_HINTS = (
    "security", "bounty", "audit", "sec", "vuln", "disclosure",
    "psirt", "csirt",
)

SMART_CONTRACT_EXTS = (
    ".sol", ".vy", ".yul", ".clar", ".move", ".cairo", ".daml",
    ".fc", ".func", ".tact", ".oscript", ".circom", ".nr", ".sw",
    ".sway", ".fe", ".leo", ".compact", ".mligo", ".jsligo", ".ligo",
)

CORE_PROTOCOL_EXTS = (
    ".rs", ".go", ".c", ".cc", ".cpp", ".h", ".hpp",
    ".cs", ".java", ".kt", ".zig", ".nim", ".ex", ".ml",
)

ALL_CODE_EXTS = SMART_CONTRACT_EXTS + CORE_PROTOCOL_EXTS

CONTRACT_PATH_HINTS = (
    "/contract", "/contracts", "/program", "/programs", "/pallet",
    "/pallets", "/circuit", "/circuits", "/zk", "/defi", "/vault",
    "/bridge", "/pool", "/amm", "/lending", "/staking", "/module",
    "/modules", "/sources", "/src", "/core", "/protocol",
)

EXCLUDED_PATHS = (
    "/test/", "/tests/", "/__tests__/", "/spec/", "/mock/", "/mocks/",
    "/script/", "/scripts/", "/deploy/", "/deployments/", "/docs/",
    "/doc/", "/frontend/", "/web/", "/ui/", "/app/", "/sdk/", "/cli/",
    "/bench/", "/benchmark/", "/fuzz/", "/cuda/", "/gpu/", "/ffi/",
    "/mobile/", "/ios/", "/android/", "/telemetry/", "/proto/",
    "/example/", "/examples/", "/demo/", "/prototype/", "/hackathon/",
    "/node_modules/", "/vendor/", "/lib/forge-std/", "/lib/openzeppelin",
    "readme", ".lock", ".md", ".json", ".toml", ".yaml", ".yml",
)

PROD_BRANCH_RE = re.compile(r"^(main|master|production|prod|mainnet|release/.+|v\d+(\.\d+)*)$", re.I)

SECURITY_KEYWORDS = (
    "withdraw", "deposit", "liquidat", "borrow", "repay", "collateral",
    "oracle", "price", "twap", "bridge", "relay", "merkle", "proof",
    "verify", "mint", "burn", "swap", "flash", "delegatecall", "upgrade",
    "proxy", "signature", "ecrecover", "permit", "nonce", "zk", "prover",
    "verifier", "consensus", "validator", "slash", "stake", "unstake",
    "governance", "timelock", "fee", "reward", "slippage", "reentran",
    "owner", "admin", "role", "pause", "transfer", "approve", "vault",
    "share", "convertto", "preview", "redeem", "claim", "escrow",
)

CORE_REMAINING = 1000
SEARCH_REMAINING = 30


def http_get(url, accept="application/vnd.github+json", etag=None, timeout=15):
    global CORE_REMAINING, SEARCH_REMAINING
    headers = {"User-Agent": "web3-ozel-radar/3.0", "Accept": accept}
    is_gh_api = "api.github.com" in url
    is_search = "api.github.com/search/" in url
    if GITHUB_TOKEN and is_gh_api:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    if etag:
        headers["If-None-Match"] = etag
    r = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(r, timeout=timeout) as resp:
            rem = resp.headers.get("X-RateLimit-Remaining")
            if is_gh_api and rem and rem.isdigit():
                if is_search:
                    SEARCH_REMAINING = int(rem)
                else:
                    CORE_REMAINING = int(rem)
            new_etag = resp.headers.get("ETag")
            return resp.status, resp.read().decode("utf-8", errors="ignore"), new_etag
    except urllib.error.HTTPError as e:
        rem = e.headers.get("X-RateLimit-Remaining") if e.headers else None
        if is_gh_api and rem and rem.isdigit():
            if is_search:
                SEARCH_REMAINING = int(rem)
            else:
                CORE_REMAINING = int(rem)
        if e.code == 304:
            return 304, "", etag
        return e.code, "", None
    except Exception:
        return 0, "", None


def gh_json(url, etag=None):
    code, body, new_etag = http_get(url, etag=etag)
    if code == 304:
        return 304, None, new_etag
    if code == 200 and body:
        try:
            return 200, json.loads(body), new_etag
        except Exception:
            return code, None, None
    return code, None, None


def load_state():
    default = {
        "initialized": False,
        "seen_events": {},
        "watched": {},
        "pvr_cache": {},
        "etags": {},
        "org_checked": {},
        "last_defillama_sync": "",
        "cycle": 0,
    }
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            for k, v in default.items():
                data.setdefault(k, v)
            return data
        except Exception:
            pass
    return default


def save_state(state):
    tmp = STATE_FILE + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(state, f, indent=2, ensure_ascii=False)
    os.replace(tmp, STATE_FILE)


def parse_iso(ts):
    if not ts:
        return None
    try:
        return datetime.fromisoformat(ts.replace("Z", "+00:00"))
    except Exception:
        return None


def check_pvr(full_name, state):
    now = datetime.now(timezone.utc)
    cached = state["pvr_cache"].get(full_name)
    if cached:
        exp = parse_iso(cached.get("exp"))
        if exp and now < exp:
            return bool(cached.get("open", False))
    code, html, _ = http_get(
        f"https://github.com/{full_name}/security/advisories/new",
        accept="text/html",
        timeout=12,
    )
    if code == 200:
        low = html.lower()
        is_open = (
            ("report a vulnerability" in low or "private vulnerability reporting" in low)
            and "not enabled" not in low
        )
        ttl = timedelta(hours=24 if is_open else 72)
    elif code in (403, 404):
        is_open = False
        ttl = timedelta(hours=72)
    else:
        is_open = False
        ttl = timedelta(minutes=15)
    state["pvr_cache"][full_name] = {"open": is_open, "exp": (now + ttl).isoformat()}
    return is_open


def get_security_text(full_name, branch):
    for path in ("SECURITY.md", ".github/SECURITY.md", "docs/SECURITY.md", "security.md"):
        code, raw, _ = http_get(
            f"https://raw.githubusercontent.com/{full_name}/{branch}/{path}",
            accept="text/plain",
            timeout=10,
        )
        if code == 200 and raw:
            return raw[:14000], True
    code, raw, _ = http_get(
        f"https://raw.githubusercontent.com/{full_name}/{branch}/README.md",
        accept="text/plain",
        timeout=10,
    )
    if code == 200 and raw:
        return raw[:14000], False
    return "", False


def analyze_channel_and_reward(full_name, branch, homepage, state):
    text, has_security_md = get_security_text(full_name, branch)
    if not text:
        return None
    low = text.lower()
    if any(p in low for p in EXCLUDED_PLATFORMS):
        return None
    if not SECURITY_CONTEXT_RE.search(text) or not MONEY_RE.search(text):
        return None

    pvr = check_pvr(full_name, state)
    emails = [
        e for e in set(EMAIL_RE.findall(text))
        if not any(e.lower().endswith("@" + d) for d in BAD_EMAIL_DOMAINS)
        and any(k in e.lower() for k in SECURITY_EMAIL_HINTS)
    ]
    forms = []
    if has_security_md:
        forms = [
            u.rstrip(".,;:") for u in set(SECURITY_FORM_RE.findall(text))
            if not any(p in u.lower() for p in EXCLUDED_PLATFORMS)
            and "github.com" not in u.lower()
            and not u.lower().endswith((".svg", ".png", ".jpg", ".pdf"))
        ]
    if homepage and homepage.startswith("http"):
        hp_low = homepage.lower()
        if not any(p in hp_low for p in EXCLUDED_PLATFORMS) and any(
            k in hp_low for k in ("bug-bounty", "bugbounty", "security")
        ):
            forms.append(homepage)

    if not has_security_md and not pvr and not emails:
        return None
    if not pvr and not emails and not forms:
        return None

    channels = []
    if pvr:
        channels.append(f"GitHub PVR (https://github.com/{full_name}/security/advisories/new)")
    if emails:
        channels.append("E-posta: " + ", ".join(sorted(emails)[:3]))
    if forms:
        channels.append("Site/Form: " + ", ".join(sorted(set(forms))[:2]))

    reward_hits = re.findall(
        r"[^\n]{0,80}(?:\$\s?[1-9]\d[\d,\.]*\s?[kKmM]?|\b[1-9]\d[\d,\.]*\s?(?:usd|usdc|usdt|eth|btc|sol)\b)[^\n]{0,80}",
        text,
        re.I,
    )
    return {
        "channels": channels,
        "pvr": pvr,
        "has_email": bool(emails),
        "has_form": bool(forms),
        "has_security_md": has_security_md,
        "reward_snippet": " | ".join(h.strip() for h in reward_hits[:2])[:300],
    }


def is_contract_file(fn):
    low = "/" + fn.lower()
    if fn.lower().endswith(SMART_CONTRACT_EXTS):
        return True
    if fn.lower().endswith(".rs") and any(h in low for h in CONTRACT_PATH_HINTS):
        return True
    return False


def filter_meaningful_lines(patch):
    added = []
    removed = set()
    for line in patch.splitlines():
        if line.startswith("---") or line.startswith("+++") or line.startswith("@@"):
            continue
        if line.startswith("-"):
            s = line[1:].strip()
            if s:
                removed.add(s)
        elif line.startswith("+"):
            s = line[1:].strip()
            if not s:
                continue
            if s.startswith(("//", "/*", "*", "#", "import ", "use ", "pragma ", "package ", "event ", "error ", "log")):
                continue
            if re.fullmatch(r"[\{\}\(\)\[\];,\.]+", s):
                continue
            added.append(s)
    return [s for s in added if s not in removed]


def get_fresh_diff_summary(full_name, sha):
    code, data, _ = gh_json(f"https://api.github.com/repos/{full_name}/commits/{sha}")
    if code != 200 or not data or "files" not in data:
        return [], "", []
    files_kept = []
    patches = []
    kw_hits = set()
    for f in data.get("files", []):
        fn = f.get("filename", "")
        low = "/" + fn.lower()
        if not fn.lower().endswith(ALL_CODE_EXTS):
            continue
        if any(p in low for p in EXCLUDED_PATHS):
            continue
        patch = f.get("patch", "")
        if not patch:
            continue
        meaningful = filter_meaningful_lines(patch)
        joined = " ".join(meaningful).lower()
        file_kws = [k for k in SECURITY_KEYWORDS if k in joined]
        status = f.get("status", "modified")
        contract = is_contract_file(fn)

        if contract:
            min_lines = 4 if status == "added" else (1 if file_kws else 2)
            if len(meaningful) < min_lines:
                continue
        else:
            min_lines = 15 if status == "added" else 10
            if len(meaningful) < min_lines or not file_kws:
                continue

        kw_hits.update(file_kws)
        files_kept.append(fn)
        patches.append(f"--- {fn} ({status}, +{len(meaningful)} mantik) ---\n" + "\n".join(patch.splitlines()[:65]))
    return files_kept[:12], "\n\n".join(patches)[:7000], sorted(kw_hits)[:12]


def compute_ev(event_type, info, kw_hits, repo_size_kb):
    score = 0
    if event_type == "newrepo":
        score += 30
    elif event_type == "release":
        score += 28
    else:
        score += 18

    if info.get("pvr"):
        score += 22
    elif info.get("has_email"):
        score += 14
    elif info.get("has_form"):
        score += 10

    if info.get("has_security_md"):
        score += 8

    score += min(20, len(kw_hits) * 4)

    if repo_size_kb <= 50000:
        score += 12
    elif repo_size_kb <= 150000:
        score += 8
    else:
        score += 4

    if re.search(r"\$\s?(?:[1-9]\d{4,}|[1-9]\d+k|[1-9]m)", info.get("reward_snippet", ""), re.I):
        score += 10

    score = min(100, score)
    tier = "S" if score >= 80 else "A" if score >= 60 else "B" if score >= 45 else "C"
    return score, tier


def sync_defillama_zero_tvl(state):
    now = datetime.now(timezone.utc)
    last = parse_iso(state.get("last_defillama_sync"))
    if last and (now - last) < timedelta(hours=6):
        return []
    code, body, _ = http_get("https://api.llama.fi/protocols", accept="application/json", timeout=20)
    if code != 200 or not body:
        return []
    try:
        protocols = json.loads(body)
    except Exception:
        return []
    state["last_defillama_sync"] = now.isoformat()
    protocols.sort(key=lambda p: p.get("listedAt") or 0, reverse=True)
    orgs = []
    for p in protocols[:80]:
        if (p.get("category") or "").lower() == "cex":
            continue
        gh = p.get("github") or []
        if isinstance(gh, str):
            gh = [gh]
        for org in gh:
            org = org.strip().strip("/")
            if org and "/" not in org and org.lower() not in IGNORED_ORGS:
                orgs.append(org)
    return list(dict.fromkeys(orgs))[:25]


def is_allowed_repo(repo):
    fn = repo.get("full_name", "")
    owner = fn.split("/")[0].lower() if "/" in fn else ""
    if not fn or owner in IGNORED_ORGS or repo.get("fork") or repo.get("archived"):
        return False
    if repo.get("size", 0) > 400000:
        return False
    lang = (repo.get("language") or "").lower()
    if lang and lang not in ALLOWED_REPO_LANGUAGES:
        return False
    return True


def discover_candidates(state):
    now = datetime.now(timezone.utc)
    since_2d = (now - timedelta(days=2)).strftime("%Y-%m-%d")
    since_7d = (now - timedelta(days=7)).strftime("%Y-%m-%d")
    cycle = state.get("cycle", 0)

    query_buckets = [
        [
            f'language:Solidity "bug bounty" pushed:>{since_2d}',
            f'language:Solidity "vulnerability" "bounty" created:>{since_7d}',
            f'language:Rust "bug bounty" (blockchain OR defi OR solana OR cosmwasm) pushed:>{since_7d}',
            f'language:Move "bug bounty" pushed:>{since_7d}',
        ],
        [
            f'language:Cairo "bug bounty" pushed:>{since_7d}',
            f'language:Go "bug bounty" (blockchain OR consensus OR rollup OR bridge) pushed:>{since_7d}',
            f'language:Vyper "bug bounty" pushed:>{since_7d}',
            f'language:Solidity created:>{since_2d} "SECURITY.md" OR "bounty"',
        ],
        [
            f'(circom OR noir OR tact OR func OR clarity OR sway) "bug bounty" pushed:>{since_7d}',
            f'"private vulnerability reporting" (solidity OR defi OR smart contract) pushed:>{since_7d}',
            f'language:Rust created:>{since_7d} (defi OR vault OR bridge OR zk) bounty',
            f'language:C++ "bug bounty" (blockchain OR node OR zk) pushed:>{since_7d}',
        ],
    ]
    queries = query_buckets[cycle % len(query_buckets)]
    candidates = {}

    for q in queries:
        if SEARCH_REMAINING < 3:
            break
        url = (
            "https://api.github.com/search/repositories?q="
            + urllib.parse.quote(q)
            + "&sort=updated&order=desc&per_page=15"
        )
        code, res, _ = gh_json(url)
        if code != 200 or not res:
            continue
        for repo in res.get("items", []):
            if not is_allowed_repo(repo):
                continue
            fn = repo["full_name"]
            candidates[fn] = {
                "branch": repo.get("default_branch", "main"),
                "size": repo.get("size", 0),
                "homepage": repo.get("homepage") or "",
                "lang": (repo.get("language") or "").lower(),
            }

    for org in sync_defillama_zero_tvl(state):
        if CORE_REMAINING < 150:
            break
        checked_at = parse_iso(state["org_checked"].get(org))
        if checked_at and (now - checked_at) < timedelta(days=3):
            continue
        code, repos, _ = gh_json(f"https://api.github.com/orgs/{org}/repos?sort=pushed&per_page=5")
        state["org_checked"][org] = now.isoformat()
        if code != 200 or not isinstance(repos, list):
            continue
        for repo in repos:
            if not is_allowed_repo(repo):
                continue
            fn = repo["full_name"]
            candidates[fn] = {
                "branch": repo.get("default_branch", "main"),
                "size": repo.get("size", 0),
                "homepage": repo.get("homepage") or "",
                "lang": (repo.get("language") or "").lower(),
            }

    return candidates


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


def check_repo_activity(fn, meta, state, first_run):
    now = datetime.now(timezone.utc)
    branch = meta.get("branch", "main")
    if not PROD_BRANCH_RE.match(branch):
        return None
    lang = (meta.get("lang") or "").lower()
    if lang and lang not in ALLOWED_REPO_LANGUAGES:
        return None

    etag_key = f"commit:{fn}:{branch}"
    code, commits, new_etag = gh_json(
        f"https://api.github.com/repos/{fn}/commits?sha={branch}&per_page=1",
        etag=state["etags"].get(etag_key),
    )
    if code == 304:
        return None
    if new_etag:
        state["etags"][etag_key] = new_etag
    if code != 200 or not commits or not isinstance(commits, list):
        return None

    head = commits[0]
    sha = head.get("sha", "")
    commit_date_str = head.get("commit", {}).get("committer", {}).get("date", "")
    commit_dt = parse_iso(commit_date_str)
    if not sha:
        return None

    is_new_repo = fn not in state["watched"]
    event_key = f"{fn}@{sha}"
    if event_key in state["seen_events"]:
        return None

    if not is_new_repo and (not commit_dt or (now - commit_dt) > timedelta(hours=6)):
        state["seen_events"][event_key] = now.isoformat()
        return None

    info = analyze_channel_and_reward(fn, branch, meta.get("homepage", ""), state)
    if not info:
        state["seen_events"][event_key] = now.isoformat()
        return None

    state["watched"][fn] = {
        "branch": branch,
        "size": meta.get("size", 0),
        "homepage": meta.get("homepage", ""),
        "lang": lang,
    }

    if first_run:
        state["seen_events"][event_key] = now.isoformat()
        return None

    files_kept, diff_text, kw_hits = get_fresh_diff_summary(fn, sha)
    event_type = "newrepo" if is_new_repo else "commit"

    rel_code, rel_data, _ = gh_json(f"https://api.github.com/repos/{fn}/releases/latest")
    rel_tag = ""
    if rel_code == 200 and isinstance(rel_data, dict):
        rel_dt = parse_iso(rel_data.get("published_at"))
        tag = rel_data.get("tag_name", "")
        rel_key = f"{fn}@rel:{tag}"
        if tag and rel_dt and (now - rel_dt) <= timedelta(hours=6) and rel_key not in state["seen_events"]:
            event_type = "release"
            rel_tag = tag
            state["seen_events"][rel_key] = now.isoformat()

    if event_type == "commit" and not files_kept:
        state["seen_events"][event_key] = now.isoformat()
        return None

    ev_score, tier = compute_ev(event_type, info, kw_hits, meta.get("size", 0))
    state["seen_events"][event_key] = now.isoformat()
    if ev_score < 45:
        return None

    return {
        "ev": ev_score,
        "tier": tier,
        "event_type": event_type,
        "fn": fn,
        "branch": branch,
        "sha": sha,
        "rel_tag": rel_tag,
        "commit_date": commit_date_str,
        "info": info,
        "files_kept": files_kept,
        "diff_text": diff_text,
        "kw_hits": kw_hits,
    }


def main():
    state = load_state()
    first_run = not state.get("initialized", False)
    state["cycle"] = state.get("cycle", 0) + 1

    targets = {}
    for fn, meta in list(state["watched"].items()):
        if isinstance(meta, str):
            meta = {"branch": meta, "size": 0, "homepage": "", "lang": ""}
        targets[fn] = meta

    discovered = discover_candidates(state)
    for fn, meta in discovered.items():
        targets.setdefault(fn, meta)

    alerts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=6) as ex:
        futs = []
        for fn, meta in list(targets.items())[:120]:
            if CORE_REMAINING < 80:
                break
            futs.append(ex.submit(check_repo_activity, fn, meta, state, first_run))
        for fut in concurrent.futures.as_completed(futs):
            try:
                res = fut.result()
                if res:
                    alerts.append(res)
            except Exception:
                continue

    alerts.sort(key=lambda x: x["ev"], reverse=True)
    sent = 0
    for a in alerts[:2]:
        rel_line = f"Release Tag: {a['rel_tag']}\n" if a["rel_tag"] else ""
        body = (
            f"Sinif / EV Puani: {a['tier']} ({a['ev']}/100)\n"
            f"Olay Tipi: {a['event_type']}\n"
            f"Proje / Repo: https://github.com/{a['fn']}\n"
            f"Dal: {a['branch']}\n"
            f"Commit: {a['sha']}\n"
            f"{rel_line}"
            f"Commit Tarihi: {a['commit_date']}\n"
            f"Bildirim Kanali: {' | '.join(a['info']['channels'])}\n"
            f"Odul Ozeti: {a['info']['reward_snippet']}\n"
            f"Saldiri Yuzeyi Sinyalleri: {', '.join(a['kw_hits']) or 'genel'}\n"
            f"Degisen Dosyalar: {', '.join(a['files_kept']) if a['files_kept'] else '(yeni repo - cekirdek kontratlari tara)'}\n\n"
            f"=== TAZE DIFF OZETI ===\n{a['diff_text'] or '(Yeni proje lansmani - dogrudan cekirdek kontratlara odaklan)'}\n"
        )
        subj = f"[RADAR-HEDEF] [{a['tier']}-{a['ev']}] {a['event_type'].upper()} | {a['fn']} ({a['sha'][:7]})"
        send_mail(subj, body)
        sent += 1

    if len(state["seen_events"]) > 1500:
        items = sorted(state["seen_events"].items(), key=lambda x: x[1])[-1500:]
        state["seen_events"] = dict(items)

    state["initialized"] = True
    save_state(state)
    print(
        f"Tarama tamamlandi | Aday: {len(targets)} | Gonderilen: {sent} | "
        f"Izlenen: {len(state['watched'])} | Core kota: {CORE_REMAINING} | Search kota: {SEARCH_REMAINING}"
    )


if __name__ == "__main__":
    main()
