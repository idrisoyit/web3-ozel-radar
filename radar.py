#!/usr/bin/env python3
"""
Web3 Ozel Radar v6 (Maksimum Kapsam, Esnek Odul Filtresi, Coklu Commit Compare, Sifir Kacirma)
Her 5 dakikalik turda tum Web3 dillerini (Solidity, Rust, Go, Move, Cairo, Vyper,
Circom/Noir/Tact/Clarity/Sway/Leo) + DeFiLlama yeni protokollerini eszamanli tarar.
Sabit dolar/seviye/varlik sarti aramaz; odul programi beyani + dogrudan bildirim kanali
(GitHub PVR, e-posta veya proje sitesi/formu) yeterlidir.
Sifir harici bagimlilik (Python 3.10+ stdlib).
"""

import concurrent.futures
import json
import os
import re
import smtplib
import ssl
import sys
import threading
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

SCHEMA_VERSION = 6

GITHUB_TOKEN = os.environ.get("GITHUB_TOKEN") or os.environ.get("GH_RADAR_TOKEN") or ""
GMAIL_USER = os.environ.get("GMAIL_USER", "").strip()
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "").strip()
NOTIFY_EMAIL = os.environ.get("NOTIFY_EMAIL", "").strip() or GMAIL_USER
STATE_FILE = os.environ.get("STATE_FILE", "state.json")
MAX_EMAILS_PER_RUN = int(os.environ.get("MAX_EMAILS_PER_RUN", "10"))
MAX_REPOS_PER_RUN = int(os.environ.get("MAX_REPOS_PER_RUN", "400"))
DRY_RUN = "--dry-run" in sys.argv or os.environ.get("DRY_RUN", "").lower() == "true"

# Ucuncu taraf bug bounty / yarisma platformlari (URL bazli kesin eslesme)
EXCLUDED_PLATFORM_URL_RE = re.compile(
    r"https?://(?:www\.)?(?:immunefi\.com|sherlock\.xyz|cantina\.xyz|hackenproof\.com|"
    r"codehawks\.com|bugrap\.io|auditone\.io|r\.xyz|remedy\.xyz|skynet\.certik\.com|"
    r"hackerone\.com|bugcrowd\.com|intigriti\.com|yeswehack\.com|code4rena\.com|hats\.finance|"
    r"make\.fun|gitcoin\.co|dorahacks\.io|bountycaster\.xyz|algora\.io|devpost\.com|ethglobal\.com|"
    r"taikai\.network|dework\.xyz|layer3\.xyz|galxe\.com|zealy\.io|questn\.com|onlydust\.com|"
    r"issuehunt\.io|polar\.sh|bounty0x\.io|guardianaudits\.com)",
    re.I,
)

# Platform isimleri: yalnizca bounty/bildirim baglaminda geciyorsa ele
EXCLUDED_PLATFORM_NAME_RE = re.compile(
    r"(?<![a-z0-9.])(?:immunefi|sherlock|cantina|hackenproof|codehawks|bugrap|"
    r"auditone|remedy|certik|hackerone|bugcrowd|intigriti|yeswehack|code4rena|"
    r"hats\.finance|hatsfinance|make\.fun|gitcoin|dorahacks|bountycaster|"
    r"algora|onlydust|guardianaudits)(?![a-z0-9.])",
    re.I,
)

BOUNTY_PLATFORM_CTX_RE = re.compile(
    r"\b(bounty|bounties|report|submit|submission|program|disclosure|hosted|managed|"
    r"platform|via|through|reward|scope|triage|eligible|advisory)\b",
    re.I,
)

AUDIT_ONLY_LINE_RE = re.compile(
    r"\b(audit(?:ed|s)?\s+by|audit\s+report|security\s+audit|completed\s+an?\s+audit|"
    r"grant\s+from|funded\s+by)\b",
    re.I,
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

SMART_CONTRACT_LANGUAGES = {
    "solidity", "vyper", "move", "cairo", "clarity", "circom",
    "noir", "sway", "tact", "func", "yul", "leo",
}

WEB3_SIGNAL_RE = re.compile(
    r"\b(solidity|vyper|smart[\s_-]?contract|defi|evm|erc20|erc721|erc4626|erc1155|"
    r"uniswap|amm|lending|vault|staking|restaking|bridge|rollup|zkvm|zk[\s_-]?proof|"
    r"snark|stark|merkle|keccak|blockchain|layer[\s_-]?[12]|sequencer|consensus|"
    r"solana|anchor|cosmwasm|soroban|starknet|cairo|move|sui|aptos|cosmos|tendermint|"
    r"cometbft|foundry|hardhat|web3|protocol|oracle|liquidation|perpetual|orderbook|"
    r"mev|mempool|flashloan|multisig|timelock|governor|dao|dex|yield|stablecoin|ton)\b",
    re.I,
)

NO_BOUNTY_RE = re.compile(
    r"\b(no\s+(?:active\s+)?(?:bug\s+)?bounty|do(?:es)?\s+not\s+(?:currently\s+)?offer\s+a?\s*(?:bug\s+)?bounty|"
    r"not\s+currently\s+(?:offering|running)\s+a?\s*(?:bug\s+)?bounty|"
    r"no\s+monetary\s+(?:reward|bounty|compensation)|leaderboard\s+only|"
    r"hall\s+of\s+fame\s+only|swag\s+only|no\s+financial\s+reward|without\s+monetary\s+reward)\b",
    re.I,
)

MONEY_RE = re.compile(
    r"((?:US\$|\$|€|£)\s?[1-9]\d{2,}(?:,\d{3})*(?:\.\d+)?\s?[kKmM]?\b|"
    r"(?:US\$|\$|€|£)\s?[1-9]\d*(?:\.\d+)?\s?(?:[kKmM]|thousand|million)\b|"
    r"\b[1-9]\d{2,}(?:,\d{3})*\s?(?:usd|usdc|usdt|dai|eur|gbp)\b|"
    r"\b[1-9]\d*(?:\.\d+)?\s?(?:eth|weth|btc|sol)\b)",
    re.I,
)

# Sabit rakam, seviye veya odeme varligi sarti yok: odul programi beyani yeterli
BOUNTY_PROGRAM_RE = re.compile(
    r"\b(bug\s+bounty|bounty\s+program|bug\s+bounties|security\s+bounty|"
    r"security\s+rewards?|vulnerability\s+rewards?|reward\s+program|"
    r"monetary\s+rewards?|financial\s+rewards?|paid\s+bounty|bounty\s+payout|"
    r"bounty\s+scope|bounty\s+tiers?|bounty\s+pool|whitehat\s+(?:bounty|reward|fee)|"
    r"responsible\s+disclosure\s+(?:bounty|reward|program)|"
    r"eligible\s+for\s+(?:a\s+)?(?:reward|bounty)|"
    r"offer(?:s|ing)?\s+(?:a\s+)?(?:bug\s+)?(?:bounty|bounties|rewards?)|"
    r"rewards?\s+(?:for\s+valid|for\s+critical|for\s+security|for\s+vulnerabilit|based\s+on|"
    r"depending\s+on|up\s+to|in\s+usdc|in\s+usdt|in\s+eth|in\s+tokens?|paid\s+in|available|pool)|"
    r"vulnerabilit(?:y|ies).{0,60}(?:reward|bounty))\b",
    re.I,
)

SECURITY_CONTEXT_RE = re.compile(
    r"(vulnerabilit|exploit|critical\s+(?:bug|severity|impact)|responsible\s+disclosure|"
    r"security\s+advisory|private\s+vulnerability|smart\s+contract\s+(?:bug|security)|"
    r"zero[- ]?day|funds?\s+at\s+risk|loss\s+of\s+funds|bug\s+bounty|security\s+policy|"
    r"report(?:ing)?\s+a\s+(?:security|bug|vulnerability))",
    re.I,
)

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
SECURITY_FORM_RE = re.compile(
    r"https?://[^\s\)\]>\"']+(?:security|bug-bounty|bugbounty|bounty|vulnerability|disclosure|report)[^\s\)\]>\"']*",
    re.I,
)
DIRECT_FORM_PROVIDER_RE = re.compile(
    r"https?://(?:www\.)?(?:forms\.gle|docs\.google\.com/forms|tally\.so|typeform\.com|airtable\.com|jotform\.com)[^\s\)\]>\"']*",
    re.I,
)

BAD_EMAIL_DOMAINS = (
    "noreply.github.com", "users.noreply.github.com", "example.com",
    "example.org", "domain.com", "email.com", "test.com", "your-domain.com",
)
PERSONAL_EMAIL_DOMAINS = (
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com",
    "proton.me", "protonmail.com", "tutanota.com",
)
SECURITY_EMAIL_HINTS = (
    "security", "bounty", "audit", "sec", "vuln", "disclosure",
    "psirt", "csirt", "bug", "whitehat", "safe", "report",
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
    "/modules", "/sources", "/src", "/core", "/protocol", "/x/",
    "/keeper", "/app/", "/crates/", "/pkg/", "/node/", "/chain/",
)

# /app/ cikarildi (Cosmos SDK app/app.go vb. cekirdek dosyalar engellenmesin)
EXCLUDED_PATHS = (
    "/test/", "/tests/", "/__tests__/", "/spec/", "/mock/", "/mocks/",
    "/script/", "/scripts/", "/deploy/", "/deployments/", "/docs/",
    "/doc/", "/frontend/", "/web/", "/ui/", "/sdk/", "/cli/",
    "/bench/", "/benchmark/", "/fuzz/", "/cuda/", "/gpu/", "/ffi/",
    "/mobile/", "/ios/", "/android/", "/telemetry/", "/proto/",
    "/example/", "/examples/", "/demo/", "/prototype/", "/hackathon/",
    "/node_modules/", "/vendor/", "/lib/forge-std/", "/lib/openzeppelin",
    ".t.sol", ".s.sol", "_test.go", "_test.rs", "readme",
    ".lock", ".md", ".json", ".toml", ".yaml", ".yml",
)

EXCLUDED_BRANCH_RE = re.compile(r"^(gh-pages|docs|documentation|website)$", re.I)

SECURITY_KEYWORDS = (
    "withdraw", "deposit", "liquidat", "borrow", "repay", "collateral",
    "oracle", "price", "twap", "bridge", "relay", "merkle", "proof",
    "verify", "mint", "burn", "swap", "flash", "delegatecall", "upgrade",
    "proxy", "signature", "ecrecover", "permit", "nonce", "zk", "prover",
    "verifier", "consensus", "validator", "slash", "stake", "unstake",
    "governance", "timelock", "fee", "reward", "slippage", "reentran",
    "owner", "admin", "role", "pause", "transfer", "approve", "vault",
    "share", "convertto", "preview", "redeem", "claim", "escrow",
    "balance", "debt", "interest", "reserve", "pool", "router", "hook",
)

LOCK = threading.Lock()
CORE_REMAINING = 1000
SEARCH_REMAINING = 30
STATS = {
    "platform": 0,
    "no_bounty": 0,
    "no_reward_signal": 0,
    "no_channel": 0,
    "no_core_code": 0,
    "seen_or_old": 0,
}


def inc_stat(key):
    with LOCK:
        STATS[key] = STATS.get(key, 0) + 1


def http_get(url, accept="application/vnd.github+json", etag=None, timeout=12):
    global CORE_REMAINING, SEARCH_REMAINING
    headers = {"User-Agent": "web3-ozel-radar/6.0", "Accept": accept}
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
                with LOCK:
                    if is_search:
                        SEARCH_REMAINING = int(rem)
                    else:
                        CORE_REMAINING = int(rem)
            return resp.status, resp.read().decode("utf-8", errors="ignore"), resp.headers.get("ETag")
    except urllib.error.HTTPError as e:
        rem = e.headers.get("X-RateLimit-Remaining") if e.headers else None
        if is_gh_api and rem and rem.isdigit():
            with LOCK:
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
        "schema_version": SCHEMA_VERSION,
        "initialized": False,
        "seen_events": {},
        "watched": {},
        "pvr_cache": {},
        "policy_cache": {},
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
            # v5 -> v6 gecisinde eski negatif policy onbellegini ve etagleri sifirla
            if data.get("schema_version") != SCHEMA_VERSION:
                data["policy_cache"] = {}
                data["etags"] = {}
                data["schema_version"] = SCHEMA_VERSION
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


def has_excluded_platform(text):
    if not text:
        return False
    for line in text.splitlines():
        if not line.strip():
            continue
        is_audit_only = bool(AUDIT_ONLY_LINE_RE.search(line)) and not bool(
            re.search(r"\b(bounty|bounties|submit|report\s+a\s+vulnerabilit|disclosure)\b", line, re.I)
        )
        if EXCLUDED_PLATFORM_URL_RE.search(line):
            if not is_audit_only:
                return True
        for m in EXCLUDED_PLATFORM_NAME_RE.finditer(line):
            if is_audit_only:
                continue
            start = max(0, m.start() - 90)
            end = min(len(line), m.end() + 90)
            window = line[start:end]
            if BOUNTY_PLATFORM_CTX_RE.search(window):
                return True
    return False


def check_pvr(full_name, state):
    now = datetime.now(timezone.utc)
    with LOCK:
        cached = state["pvr_cache"].get(full_name)
    if cached:
        exp = parse_iso(cached.get("exp"))
        if exp and now < exp:
            return bool(cached.get("open", False))
    code, html, _ = http_get(
        f"https://github.com/{full_name}/security/advisories/new",
        accept="text/html",
        timeout=10,
    )
    if code == 200:
        low = html.lower()
        is_open = (
            ("report a vulnerability" in low or "private vulnerability reporting" in low)
            and "not enabled" not in low
        )
        ttl = timedelta(hours=24 if is_open else 48)
    elif code in (403, 404):
        is_open = False
        ttl = timedelta(hours=48)
    else:
        is_open = False
        ttl = timedelta(minutes=15)
    with LOCK:
        state["pvr_cache"][full_name] = {"open": is_open, "exp": (now + ttl).isoformat()}
    return is_open


def get_security_texts(full_name, branch):
    owner = full_name.split("/")[0]
    candidates = [
        (full_name, branch, "SECURITY.md"),
        (full_name, branch, ".github/SECURITY.md"),
        (full_name, branch, "docs/SECURITY.md"),
        (full_name, branch, "security.md"),
        (full_name, branch, "BUG_BOUNTY.md"),
        (full_name, branch, "docs/BUG_BOUNTY.md"),
        (full_name, branch, "BOUNTY.md"),
        (f"{owner}/.github", "main", "SECURITY.md"),
        (f"{owner}/.github", "master", "SECURITY.md"),
    ]
    sec_parts = []
    policy_url = ""
    for repo_slug, br, path in candidates:
        code, raw, _ = http_get(
            f"https://raw.githubusercontent.com/{repo_slug}/{br}/{path}",
            accept="text/plain",
            timeout=8,
        )
        if code == 200 and raw and len(raw.strip()) >= 20:
            if not policy_url:
                policy_url = f"https://github.com/{repo_slug}/blob/{br}/{path}"
            sec_parts.append(raw[:10000])
            if len(sec_parts) >= 2:
                break

    sec_text = "\n\n".join(sec_parts)[:16000]
    has_security_md = bool(sec_text)

    readme_text = ""
    need_readme = (not has_security_md) or (
        not MONEY_RE.search(sec_text) and not BOUNTY_PROGRAM_RE.search(sec_text)
    )
    if need_readme:
        code, raw, _ = http_get(
            f"https://raw.githubusercontent.com/{full_name}/{branch}/README.md",
            accept="text/plain",
            timeout=8,
        )
        if code == 200 and raw:
            readme_text = raw[:14000]
            if not policy_url:
                policy_url = f"https://github.com/{full_name}/blob/{branch}/README.md"

    return sec_text, readme_text, has_security_md, policy_url


def peek_website_for_bounty(url):
    if not url or not url.startswith("http"):
        return ""
    if EXCLUDED_PLATFORM_URL_RE.search(url) or "github.com" in url.lower():
        return ""
    code, html, _ = http_get(url, accept="text/html,text/plain", timeout=6)
    if code != 200 or not html:
        return ""
    text = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    text = re.sub(r"\s+", " ", text).strip()
    return text[:8000]


def extract_valid_emails(text, relax=False):
    valid = []
    for e in sorted(set(EMAIL_RE.findall(text or ""))):
        low = e.lower()
        local, _, domain = low.partition("@")
        if any(domain == d or domain.endswith("." + d) for d in BAD_EMAIL_DOMAINS):
            continue
        if EXCLUDED_PLATFORM_NAME_RE.search(domain):
            continue
        if relax:
            valid.append(e)
            continue
        if any(domain == d for d in PERSONAL_EMAIL_DOMAINS):
            if any(k in local for k in SECURITY_EMAIL_HINTS):
                valid.append(e)
        else:
            if any(k in local for k in SECURITY_EMAIL_HINTS) or "security" in domain:
                valid.append(e)
    return valid[:3]


def analyze_channel_and_reward(full_name, branch, homepage, state):
    now = datetime.now(timezone.utc)
    with LOCK:
        cached = state["policy_cache"].get(full_name)
    if cached:
        exp = parse_iso(cached.get("exp"))
        if exp and now < exp:
            if not cached.get("ok"):
                inc_stat(cached.get("reason", "no_reward_signal"))
                return None
            return cached.get("info")

    def cache_fail(reason_key):
        with LOCK:
            state["policy_cache"][full_name] = {
                "ok": False,
                "reason": reason_key,
                "exp": (now + timedelta(hours=8)).isoformat(),
            }
        inc_stat(reason_key)
        return None

    sec_text, readme_text, has_security_md, policy_url = get_security_texts(full_name, branch)
    combined_doc = (sec_text + "\n\n" + readme_text).strip()
    if not combined_doc:
        return cache_fail("no_reward_signal")

    primary_text = sec_text if sec_text else readme_text
    if has_excluded_platform(primary_text):
        return cache_fail("platform")
    if NO_BOUNTY_RE.search(primary_text):
        return cache_fail("no_bounty")

    has_money = bool(MONEY_RE.search(combined_doc))
    has_bounty_prog = bool(BOUNTY_PROGRAM_RE.search(combined_doc))
    has_sec_ctx = bool(SECURITY_CONTEXT_RE.search(combined_doc))

    raw_forms = list(SECURITY_FORM_RE.findall(combined_doc))
    if sec_text:
        raw_forms.extend(DIRECT_FORM_PROVIDER_RE.findall(sec_text))

    forms = [
        u.rstrip(".,;:)") for u in sorted(set(raw_forms))
        if not EXCLUDED_PLATFORM_URL_RE.search(u)
        and "github.com" not in u.lower()
        and not u.lower().endswith((".svg", ".png", ".jpg", ".jpeg", ".gif", ".pdf"))
    ]
    if homepage and homepage.startswith("http") and not EXCLUDED_PLATFORM_URL_RE.search(homepage):
        hp_low = homepage.lower()
        if any(k in hp_low for k in ("bug-bounty", "bugbounty", "security", "bounty")):
            forms.append(homepage)
    forms = list(dict.fromkeys(forms))[:3]

    web_snippet = ""
    if not (has_money or has_bounty_prog):
        urls_to_peek = list(forms[:1])
        if not urls_to_peek and homepage and homepage.startswith("http") and has_security_md:
            urls_to_peek.append(homepage)
        for u in urls_to_peek:
            web_text = peek_website_for_bounty(u)
            if not web_text:
                continue
            if has_excluded_platform(web_text):
                return cache_fail("platform")
            if NO_BOUNTY_RE.search(web_text):
                return cache_fail("no_bounty")
            if MONEY_RE.search(web_text):
                has_money = True
                web_snippet = web_text
                break
            if BOUNTY_PROGRAM_RE.search(web_text):
                has_bounty_prog = True
                web_snippet = web_text
                break

    if not (has_money or has_bounty_prog) or not (has_sec_ctx or has_security_md):
        return cache_fail("no_reward_signal")

    pvr = check_pvr(full_name, state)
    emails = extract_valid_emails(sec_text, relax=True)
    for e in extract_valid_emails(readme_text + " " + web_snippet, relax=False):
        if e not in emails:
            emails.append(e)
    emails = emails[:3]

    if not pvr and not emails and not forms:
        return cache_fail("no_channel")

    channels = []
    if pvr:
        channels.append(f"GitHub PVR (https://github.com/{full_name}/security/advisories/new)")
    if emails:
        channels.append("E-posta: " + ", ".join(emails))
    if forms:
        channels.append("Site/Form: " + ", ".join(forms[:2]))

    combined = combined_doc + "\n" + web_snippet
    reward_hits = re.findall(
        r"[^\n]{0,70}(?:(?:US\$|\$|€|£)\s?[1-9]\d[\d,\.]*\s?[kKmM]?|\b[1-9]\d[\d,\.]*\s?(?:usd|usdc|usdt|eth|btc|sol)\b)[^\n]{0,70}",
        combined,
        re.I,
    )
    if reward_hits:
        reward_snippet = " | ".join(h.strip() for h in reward_hits[:2])[:280]
    else:
        prog_hit = re.search(
            r"[^\n]{0,80}(?:bug\s+bounty|bounty\s+program|security\s+reward|reward\s+program|bounty)[^\n]{0,80}",
            combined,
            re.I,
        )
        reward_snippet = (
            prog_hit.group(0).strip()[:280]
            if prog_hit
            else "Odul programi mevcut (detaylar politika/web sitesinde)"
        )

    info = {
        "channels": channels,
        "pvr": pvr,
        "has_email": bool(emails),
        "has_form": bool(forms),
        "has_security_md": has_security_md,
        "has_money": has_money,
        "policy_url": policy_url,
        "homepage": homepage,
        "reward_snippet": reward_snippet,
    }
    with LOCK:
        state["policy_cache"][full_name] = {
            "ok": True,
            "info": info,
            "exp": (now + timedelta(hours=24)).isoformat(),
        }
    return info


def is_contract_file(fn):
    low = "/" + fn.lower()
    if any(p in low for p in EXCLUDED_PATHS):
        return False
    if fn.lower().endswith(SMART_CONTRACT_EXTS):
        return True
    if fn.lower().endswith(".rs") and any(h in low for h in CONTRACT_PATH_HINTS):
        return True
    return False


def repo_has_core_code(full_name, branch):
    code, data, _ = gh_json(f"https://api.github.com/repos/{full_name}/git/trees/{branch}?recursive=1")
    if code != 200 or not isinstance(data, dict):
        return True
    for item in data.get("tree", []):
        if item.get("type") != "blob":
            continue
        p = item.get("path", "")
        low = "/" + p.lower()
        if any(ex in low for ex in EXCLUDED_PATHS):
            continue
        if p.lower().endswith(SMART_CONTRACT_EXTS):
            return True
        if p.lower().endswith(CORE_PROTOCOL_EXTS) and any(h in low for h in CONTRACT_PATH_HINTS):
            return True
    return False


def filter_meaningful_lines(patch):
    added = []
    removed = set()
    for line in patch.splitlines():
        if line.startswith(("---", "+++", "@@")):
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


def get_fresh_diff_summary(full_name, sha, prev_sha=None):
    data = None
    commit_count = 1
    if prev_sha and prev_sha != sha:
        code, cmp_data, _ = gh_json(f"https://api.github.com/repos/{full_name}/compare/{prev_sha}...{sha}")
        if code == 200 and isinstance(cmp_data, dict) and cmp_data.get("files"):
            data = cmp_data
            commit_count = len(cmp_data.get("commits", [])) or 1

    if not data:
        code, c_data, _ = gh_json(f"https://api.github.com/repos/{full_name}/commits/{sha}")
        if code != 200 or not isinstance(c_data, dict) or "files" not in c_data:
            return [], "", [], 1
        data = c_data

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
            min_lines = 1 if file_kws else 2
        else:
            min_lines = 2 if file_kws else 5

        if len(meaningful) < min_lines:
            continue

        kw_hits.update(file_kws)
        files_kept.append(fn)
        patches.append(
            f"--- {fn} ({status}, +{len(meaningful)} mantik) ---\n"
            + "\n".join(patch.splitlines()[:60])
        )
    return files_kept[:15], "\n\n".join(patches)[:8000], sorted(kw_hits)[:12], commit_count


def compute_ev(event_type, info, kw_hits, repo_size_kb):
    score = 0
    if event_type in ("newrepo", "release"):
        score += 28
    else:
        score += 20

    if info.get("pvr"):
        score += 20
    elif info.get("has_email"):
        score += 14
    elif info.get("has_form"):
        score += 10

    if info.get("has_security_md"):
        score += 8
    if info.get("has_money"):
        score += 10
    else:
        score += 6

    score += min(20, len(kw_hits) * 4)

    if repo_size_kb <= 50000:
        score += 10
    elif repo_size_kb <= 150000:
        score += 6
    else:
        score += 3

    score = min(100, score)
    tier = "S" if score >= 80 else "A" if score >= 60 else "B" if score >= 40 else "C"
    return score, tier


def sync_defillama_protocols(state):
    now = datetime.now(timezone.utc)
    last = parse_iso(state.get("last_defillama_sync"))
    if last and (now - last) < timedelta(hours=3):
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
    for p in protocols[:150]:
        if (p.get("category") or "").lower() == "cex":
            continue
        gh = p.get("github") or []
        if isinstance(gh, str):
            gh = [gh]
        for org in gh:
            org = org.strip().strip("/")
            if org and "/" not in org and org.lower() not in IGNORED_ORGS:
                orgs.append(org)
    return list(dict.fromkeys(orgs))[:50]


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
    if lang not in SMART_CONTRACT_LANGUAGES:
        blob = " ".join([repo.get("name") or "", repo.get("description") or "", " ".join(repo.get("topics") or [])])
        if not WEB3_SIGNAL_RE.search(blob):
            return False
    return True


def discover_candidates(state):
    now = datetime.now(timezone.utc)
    since_1d = (now - timedelta(days=1)).strftime("%Y-%m-%d")
    since_3d = (now - timedelta(days=3)).strftime("%Y-%m-%d")
    since_5d = (now - timedelta(days=5)).strftime("%Y-%m-%d")
    since_7d = (now - timedelta(days=7)).strftime("%Y-%m-%d")

    # 14 genis sorgu (stars siniri yok, per_page=50 — yeni commit + yeni proje sifir kacirma)
    queries = [
        f'language:Solidity pushed:>={since_1d} archived:false fork:false',
        f'language:Solidity created:>={since_3d} archived:false fork:false',
        f'language:Rust defi OR solana OR ethereum OR zk OR cosmwasm OR rollup pushed:>={since_1d} archived:false fork:false',
        f'language:Rust defi OR solana OR zk OR bridge OR vault OR cosmos created:>={since_3d} archived:false fork:false',
        f'language:Go blockchain OR ethereum OR cosmos OR rollup OR evm OR consensus pushed:>={since_1d} archived:false fork:false',
        f'language:Go blockchain OR ethereum OR cosmos OR rollup OR evm created:>={since_5d} archived:false fork:false',
        f'language:Move pushed:>={since_3d} archived:false fork:false',
        f'language:Move created:>={since_7d} archived:false fork:false',
        f'language:Cairo pushed:>={since_3d} archived:false fork:false',
        f'language:Vyper pushed:>={since_7d} archived:false fork:false',
        f'circom OR noir OR tact OR clarity OR sway OR leo pushed:>={since_3d} archived:false fork:false',
        f'"bug bounty" OR "bounty program" OR "security reward" solidity OR defi OR blockchain OR web3 OR zk pushed:>={since_3d} archived:false fork:false',
        f'"bug bounty" OR "bounty program" OR "security reward" solidity OR defi OR solana OR cosmos OR zk created:>={since_7d} archived:false fork:false',
        f'defi OR bridge OR vault OR lending OR staking OR rollup created:>={since_3d} archived:false fork:false',
    ]
    candidates = {}

    for q in queries:
        if SEARCH_REMAINING < 3:
            break
        url = (
            "https://api.github.com/search/repositories?q="
            + urllib.parse.quote(q)
            + "&sort=updated&order=desc&per_page=50"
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
                "stars": repo.get("stargazers_count", 0),
            }

    for org in sync_defillama_protocols(state):
        if CORE_REMAINING < 150:
            break
        checked_at = parse_iso(state["org_checked"].get(org))
        if checked_at and (now - checked_at) < timedelta(days=2):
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
                "stars": repo.get("stargazers_count", 0),
            }

    return candidates


def send_mail(subject, body):
    if DRY_RUN:
        print("[DRY-RUN] Mail gonderilirdi:", subject)
        return
    if not (GMAIL_USER and GMAIL_APP_PASSWORD):
        print("Gmail bilgileri eksik:", subject)
        return
    msg = EmailMessage()
    msg["From"] = GMAIL_USER
    msg["To"] = NOTIFY_EMAIL
    msg["Subject"] = subject
    msg.set_content(body)
    ctx = ssl.create_default_context()
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=ctx, timeout=20) as smtp:
        smtp.login(GMAIL_USER, GMAIL_APP_PASSWORD)
        smtp.send_message(msg)
    print("Mail gonderildi:", subject)


def check_repo_activity(fn, meta, state, first_run):
    now = datetime.now(timezone.utc)
    branch = meta.get("branch", "main")
    if EXCLUDED_BRANCH_RE.match(branch):
        return None
    lang = (meta.get("lang") or "").lower()
    if lang and lang not in ALLOWED_REPO_LANGUAGES:
        return None

    etag_key = f"commit:{fn}:{branch}"
    with LOCK:
        old_etag = state["etags"].get(etag_key)
    code, commits, new_etag = gh_json(
        f"https://api.github.com/repos/{fn}/commits?sha={branch}&per_page=1",
        etag=old_etag,
    )
    if code == 304:
        inc_stat("seen_or_old")
        return None
    if new_etag:
        with LOCK:
            state["etags"][etag_key] = new_etag
    if code != 200 or not commits or not isinstance(commits, list):
        return None

    head = commits[0]
    sha = head.get("sha", "")
    commit_date_str = head.get("commit", {}).get("committer", {}).get("date", "")
    commit_dt = parse_iso(commit_date_str)
    if not sha:
        return None

    event_key = f"{fn}@{sha}"
    with LOCK:
        watched_entry = state["watched"].get(fn)
        is_new_repo = watched_entry is None
        prev_sha = watched_entry.get("last_sha") if isinstance(watched_entry, dict) else None
        already_seen = event_key in state["seen_events"]

    if already_seen:
        inc_stat("seen_or_old")
        return None

    if not is_new_repo and (not commit_dt or (now - commit_dt) > timedelta(hours=24)):
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
            if isinstance(state["watched"].get(fn), dict):
                state["watched"][fn]["last_sha"] = sha
        inc_stat("seen_or_old")
        return None

    info = analyze_channel_and_reward(fn, branch, meta.get("homepage", ""), state)
    if not info:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        return None

    if is_new_repo and not repo_has_core_code(fn, branch):
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        inc_stat("no_core_code")
        return None

    with LOCK:
        state["watched"][fn] = {
            "branch": branch,
            "size": meta.get("size", 0),
            "homepage": meta.get("homepage", ""),
            "lang": lang,
            "stars": meta.get("stars", 0),
            "last_sha": sha,
        }

    if first_run:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        return None

    files_kept, diff_text, kw_hits, commit_count = get_fresh_diff_summary(
        fn, sha, prev_sha=None if is_new_repo else prev_sha
    )
    event_type = "newrepo" if is_new_repo else "commit"

    rel_code, rel_data, _ = gh_json(f"https://api.github.com/repos/{fn}/releases/latest")
    rel_tag = ""
    if rel_code == 200 and isinstance(rel_data, dict):
        rel_dt = parse_iso(rel_data.get("published_at"))
        tag = rel_data.get("tag_name", "")
        rel_key = f"{fn}@rel:{tag}"
        with LOCK:
            rel_seen = rel_key in state["seen_events"]
        if tag and rel_dt and (now - rel_dt) <= timedelta(hours=24) and not rel_seen:
            event_type = "release"
            rel_tag = tag
            with LOCK:
                state["seen_events"][rel_key] = now.isoformat()

    if event_type == "commit" and not files_kept:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        inc_stat("no_core_code")
        return None

    ev_score, tier = compute_ev(event_type, info, kw_hits, meta.get("size", 0))
    with LOCK:
        state["seen_events"][event_key] = now.isoformat()

    return {
        "ev": ev_score,
        "tier": tier,
        "event_type": event_type,
        "fn": fn,
        "branch": branch,
        "sha": sha,
        "prev_sha": prev_sha or "",
        "commit_count": commit_count,
        "rel_tag": rel_tag,
        "commit_date": commit_date_str,
        "info": info,
        "files_kept": files_kept,
        "diff_text": diff_text,
        "kw_hits": kw_hits,
    }


def prune_state(state):
    now = datetime.now(timezone.utc)
    if len(state["seen_events"]) > 3500:
        items = sorted(state["seen_events"].items(), key=lambda x: x[1])[-3500:]
        state["seen_events"] = dict(items)
    if len(state["policy_cache"]) > 4000:
        fresh = {
            k: v for k, v in state["policy_cache"].items()
            if (parse_iso(v.get("exp")) or now) > now
        }
        state["policy_cache"] = fresh


def main():
    state = load_state()
    first_run = not state.get("initialized", False)
    state["cycle"] = state.get("cycle", 0) + 1

    targets = {}
    for fn, meta in list(state["watched"].items()):
        if isinstance(meta, str):
            meta = {"branch": meta, "size": 0, "homepage": "", "lang": "", "stars": 0}
        targets[fn] = meta

    discovered = discover_candidates(state)
    for fn, meta in discovered.items():
        targets.setdefault(fn, meta)

    alerts = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=14) as ex:
        futs = []
        for fn, meta in list(targets.items())[:MAX_REPOS_PER_RUN]:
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
    for a in alerts[:MAX_EMAILS_PER_RUN]:
        rel_line = f"Release Tag: {a['rel_tag']}\n" if a["rel_tag"] else ""
        site_line = f"Web Sitesi: {a['info']['homepage']}\n" if a["info"].get("homepage") else ""
        policy_line = f"Guvenlik Politikasi: {a['info']['policy_url']}\n" if a["info"].get("policy_url") else ""
        range_line = (
            f"Commit Araligi: {a['prev_sha'][:7]}..{a['sha'][:7]} ({a['commit_count']} commit)\n"
            if a.get("prev_sha") and a["prev_sha"] != a["sha"] and a["event_type"] == "commit"
            else ""
        )
        body = (
            f"Sinif / EV Puani: {a['tier']} ({a['ev']}/100)\n"
            f"Olay Tipi: {a['event_type']}\n"
            f"Proje / Repo: https://github.com/{a['fn']}\n"
            f"{site_line}"
            f"{policy_line}"
            f"Dal: {a['branch']}\n"
            f"Commit: {a['sha']}\n"
            f"{range_line}"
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

    prune_state(state)
    state["initialized"] = True
    save_state(state)
    print(
        f"Tarama tamamlandi | Aday: {len(targets)} | Gonderilen: {sent} | "
        f"Izlenen: {len(state['watched'])} | Core kota: {CORE_REMAINING} | Search kota: {SEARCH_REMAINING} | "
        f"Elenenler(platform:{STATS['platform']}, odul_yok:{STATS['no_bounty']}+{STATS['no_reward_signal']}, "
        f"kanal_yok:{STATS['no_channel']}, kod_yok:{STATS['no_core_code']}, eski:{STATS['seen_or_old']})"
    )


if __name__ == "__main__":
    main()
