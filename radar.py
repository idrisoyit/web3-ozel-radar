```python
#!/usr/bin/env python3
"""
Web3 Ozel Radar v8.0 (Sifir Eski Kod + Sifir Kopya Kalkani + PAT 5000/saat)
- Limitsiz dogrulanmis izleme havuzu (verified_watched) ETag/304 ile 0 kota harcar.
- Yeni proje kesfi: per_page=100 + 2. sayfa taramasi (sorgu basina 200 adaya kadar).
- Genisletilmis DeFiLlama rotasyon partisi (varsayilan 80 org/tur, org basina 15 repo).
- GH_RADAR_TOKEN (PAT, 5.000 istek/saat) oncelikli; tanimli degilse GITHUB_TOKEN yedegi.
- TypeScript/JS monorepo destegi (Foundry/Hardhat/Anchor/Move/Cairo/Circom/Noir).
- Coklu commit push'larinda compare/{old}...{new} ile ara commit kacirmaz.
- Baglamli odul/bounty + gelismis negatif filtre + web sitesi/docs kesfi + policy_hash onbellegi.
- Sifir Eski Kod Kalkani: NEWREPO yalnizca son 3 gunde olusturulan gercek yeni repolar icindir.
- Eski repolar ilk kesifte sessizce izlemeye alinir; yalnizca son 6 saatte cekirdek kontrat kodu degisen taze commit/release icin alarm uretilir.
Sifir harici bagimlilik (Python 3.10+ stdlib).
"""

import concurrent.futures
import hashlib
import json
import os
import re
import smtplib
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage

GH_RADAR_TOKEN = os.environ.get("GH_RADAR_TOKEN", "").strip()
GITHUB_TOKEN = GH_RADAR_TOKEN or os.environ.get("GITHUB_TOKEN", "").strip()
USING_PAT = bool(GH_RADAR_TOKEN)

GMAIL_USER = os.environ.get("GMAIL_USER", "").strip()
GMAIL_APP_PASSWORD = os.environ.get("GMAIL_APP_PASSWORD", "").replace(" ", "").strip()
NOTIFY_EMAIL = os.environ.get("NOTIFY_EMAIL", "").strip() or GMAIL_USER
STATE_FILE = os.environ.get("STATE_FILE", "state.json")

# Suni repo siniri YOK; yalnizca gercek API kotasi ve Actions zaman butcesi korunur.
MAX_EMAILS_PER_RUN = int(os.environ.get("MAX_EMAILS_PER_RUN", "15"))
TIME_BUDGET_SEC = int(os.environ.get("TIME_BUDGET_SEC", "230"))
MIN_CORE_REMAINING = int(os.environ.get("MIN_CORE_REMAINING", "60"))
DEFILLAMA_ORGS_PER_RUN = int(os.environ.get("DEFILLAMA_ORGS_PER_RUN", "80"))
DEFILLAMA_REPOS_PER_ORG = int(os.environ.get("DEFILLAMA_REPOS_PER_ORG", "15"))
SEARCH_PER_PAGE = max(1, min(100, int(os.environ.get("SEARCH_PER_PAGE", "100"))))
SEARCH_MAX_PAGES = max(1, min(3, int(os.environ.get("SEARCH_MAX_PAGES", "2"))))
QUERIES_PER_RUN = max(1, int(os.environ.get("QUERIES_PER_RUN", "12")))
MAX_WORKERS = int(os.environ.get("MAX_WORKERS", "16" if USING_PAT else "12"))
MAX_NEW_REPO_AGE_DAYS = int(os.environ.get("MAX_NEW_REPO_AGE_DAYS", "3"))
MAX_COMMIT_AGE_HOURS = int(os.environ.get("MAX_COMMIT_AGE_HOURS", "6"))
MAX_RELEASE_AGE_HOURS = int(os.environ.get("MAX_RELEASE_AGE_HOURS", "6"))
DRY_RUN = "--dry-run" in sys.argv or os.environ.get("DRY_RUN", "").lower() == "true"

SCHEMA_VERSION = 8
START_MONO = time.monotonic()

# Kesin kara liste (repo tam adi, kucuk harf)
BLACKLIST_REPOS = {
    "jokeez/hackme",
}

# Ucuncu taraf bug bounty / yarisma platformlari (domain/kelime sinirli)
EXCLUDED_PLATFORM_RE = re.compile(
    r"(?:https?://(?:www\.)?(?:immunefi\.com|sherlock\.xyz|cantina\.xyz|hackenproof\.com|"
    r"codehawks\.com|bugrap\.io|auditone\.io|r\.xyz|remedy\.xyz|skynet\.certik\.com|certik\.com|"
    r"hackerone\.com|bugcrowd\.com|intigriti\.com|yeswehack\.com|code4rena\.com|hats\.finance|"
    r"make\.fun|gitcoin\.co|dorahacks\.io|bountycaster\.xyz|algora\.io|devpost\.com|ethglobal\.com|"
    r"taikai\.network|dework\.xyz|layer3\.xyz|galxe\.com|zealy\.io|questn\.com|onlydust\.com|"
    r"issuehunt\.io|polar\.sh|bounty0x\.io|guardianaudits\.com)"
    r"|(?<![a-z0-9.])(?:immunefi|sherlock\.xyz|cantina\.xyz|hackenproof|codehawks|bugrap|"
    r"auditone|certik|hackerone|bugcrowd|intigriti|yeswehack|code4rena|hats\.finance|hatsfinance|"
    r"make\.fun|gitcoin|dorahacks|bountycaster|algora\.io|superteam|devpost|ethglobal|onlydust|"
    r"guardianaudits|spearbit)(?![a-z0-9.]))",
    re.I,
)

# Kopya ust akis politikalari ve jenerik yonlendirmeler
COPIED_UPSTREAM_RE = re.compile(
    r"(?:https?://(?:www\.)?(?:ethereum\.org(?:/[a-z]{2})?/bug-bounty|core\.telegram\.org/bug-bounty|"
    r"kb\.cert\.org/vuls/report|github\.com/ossf/oss-vulnerability-guide)"
    r"|default\s+policy\s+for\s+repositories\s+in\s+the\s+`?ethersphere`?\s+organization"
    r"|some\s+vendors\s+offer\s+bug\s+bounty\s+programs"
    r"|refer\s+to\s+\[?telegram\s+bug\s+bounty)",
    re.I,
)

# Bildirim kanali olarak sayilmayacak yabanci/rozet URL'leri
BAD_FORM_HOST_RE = re.compile(
    r"(?:shields\.io|github\.com|githubusercontent\.com|ethereum\.org|core\.telegram\.org|"
    r"kb\.cert\.org|cve\.org|nvd\.nist\.gov|owasp\.org|ossf\.org|twitter\.com|x\.com|"
    r"discord\.gg|discord\.com|t\.me|medium\.com|youtube\.com|linkedin\.com)",
    re.I,
)

IGNORED_ORGS = {
    "ethereum", "solana-labs", "anza-xyz", "bitcoin", "coinbase", "binance",
    "openzeppelin", "foundry-rs", "paradigmxyz", "ethers-io", "wevm",
    "trufflesuite", "nomicfoundation", "consensys", "web3", "rust-lang",
    "golang", "torvalds", "microsoft", "google", "meta", "facebook",
    "apple", "aws", "apache", "kubernetes",
}

SMART_CONTRACT_LANGUAGES = {
    "solidity", "vyper", "move", "cairo", "clarity", "circom",
    "noir", "sway", "tact", "func", "yul", "leo",
}

CORE_PROTOCOL_LANGUAGES = {
    "rust", "go", "c", "c++", "c#", "java", "kotlin", "zig", "nim", "elixir", "ocaml",
}

# Monorepo destegi: TS/JS/Python ana dilli ama icinde kontrat barindiran DeFi repolari
MONOREPO_LANGUAGES = {
    "typescript", "javascript", "python",
}

ALLOWED_REPO_LANGUAGES = SMART_CONTRACT_LANGUAGES | CORE_PROTOCOL_LANGUAGES | MONOREPO_LANGUAGES

WEB3_SIGNAL_RE = re.compile(
    r"\b(solidity|vyper|smart[\s_-]?contract|defi|evm|erc20|erc721|erc4626|erc1155|"
    r"uniswap|amm|lending|vault|staking|restaking|bridge|rollup|zkvm|zk[\s_-]?proof|"
    r"snark|stark|merkle|keccak|blockchain|layer[\s_-]?[12]|sequencer|consensus|"
    r"solana|anchor|cosmwasm|soroban|starknet|cairo|move|sui|aptos|cosmos|tendermint|"
    r"cometbft|foundry|hardhat|web3|protocol|oracle|liquidation|perpetual|orderbook|"
    r"mev|mempool|flashloan|multisig|timelock|governor|dao|dex|yield|stablecoin|ton|fhevm)\b",
    re.I,
)

# Gelismis negatif odul filtresi (no standing bounty, credit-only, VDP-only vb. kesin eler)
NO_BOUNTY_RE = re.compile(
    r"\b("
    r"no\s+(?:active\s+|paid\s+|monetary\s+|financial\s+|formal\s+|standing\s+)?(?:bug\s+)?bounty(?:\s+program)?|"
    r"do(?:es)?\s+not\s+(?:currently\s+)?(?:run|offer|have|maintain|operate|provide)\s+(?:a\s+|an\s+|any\s+)?(?:active\s+|formal\s+|paid\s+|monetary\s+|public\s+|standing\s+)?(?:bug\s+)?bounty|"
    r"not\s+currently\s+(?:offering|running|operating|maintaining)\s+(?:a\s+|an\s+)?(?:paid\s+|formal\s+|standing\s+)?(?:bug\s+)?bounty|"
    r"no\s+monetary\s+(?:reward|bounty|compensation)|"
    r"no\s+financial\s+(?:reward|bounty|compensation)|"
    r"without\s+monetary\s+(?:reward|compensation)|"
    r"not\s+eligible\s+for\s+(?:a\s+)?(?:monetary\s+)?(?:reward|bounty)|"
    r"(?:credit|recognition|acknowledg(?:e)?ment|hall\s+of\s+fame|leaderboard|swag)\s+only|"
    r"vdp\s+only|vulnerability\s+disclosure\s+only"
    r")\b",
    re.I,
)

# Takdiri / vaka bazli odul istisnasi (Multyr, gully-core gibi projeleri korur)
DISCRETIONARY_REWARD_RE = re.compile(
    r"\b("
    r"discretionary\s+reward[s]?|"
    r"case[\s-]by[\s-]case\s+(?:basis\s+)?(?:reward|bounty|payout|compensation)[s]?|"
    r"(?:reward|bounty|payout)[s]?\s+(?:on\s+a\s+)?case[\s-]by[\s-]case|"
    r"(?:may|might|will)\s+(?:offer|award|provide|grant|pay)\s+(?:discretionary\s+)?(?:a\s+)?(?:reward|bounty)[s]?\s+for\s+(?:valid|high|critical|qualified|security)"
    r")\b",
    re.I,
)

# Pozitif odul programi ifadesi
BOUNTY_PROGRAM_RE = re.compile(
    r"\b("
    r"bug\s+bounty(?:\s+program)?|"
    r"bounty\s+program|security\s+bounty|security\s+reward[s]?|"
    r"monetary\s+reward[s]?|financial\s+reward[s]?|"
    r"discretionary\s+reward[s]?|"
    r"eligible\s+for\s+(?:a\s+)?(?:reward|bounty)|"
    r"reward[s]?\s+(?:based\s+on|depending\s+on|up\s+to|for\s+valid|for\s+critical|for\s+high|in\s+usdc|in\s+usdt|in\s+eth|in\s+tokens|on\s+a\s+case[\s-]by[\s-]case)|"
    r"paid\s+bounty|bounty\s+payout|bounty\s+scope|bounty\s+tier|bounty\s+table|"
    r"critical\s+vulnerabilit(?:y|ies).{0,60}(?:reward|payout|bounty)"
    r")\b",
    re.I,
)

MONEY_RE = re.compile(
    r"((?:US\$|\$|€|£)\s?[1-9]\d{2,}(?:,\d{3})*(?:\.\d+)?\s?[kKmM]?\b|"
    r"(?:US\$|\$|€|£)\s?[1-9]\d*(?:\.\d+)?\s?(?:[kKmM]|thousand|million)\b|"
    r"\b[1-9]\d{2,}(?:,\d{3})*\s?(?:usd|usdc|usdt|dai|eur|gbp)\b|"
    r"\b[1-9]\d*(?:\.\d+)?\s?(?:eth|weth|btc|sol)\b)",
    re.I,
)

# Dolar/token tutarinin gercekten odul baglaminda oldugunu dogrulayan kelimeler
REWARD_CONTEXT_WORD_RE = re.compile(
    r"\b(bounty|bounties|reward|rewards|payout|payouts|critical|high|medium|severity|"
    r"vulnerabilit|disclosure|whitehat|compensation|discretionary|tier|prize)\b",
    re.I,
)

# Dolar/token tutarinin odul OLMADIGINI gosteren gurultu kelimeleri
NON_BOUNTY_MONEY_RE = re.compile(
    r"\b(aum|tvl|series\s+[a-d]|seed\s+round|raised|market\s+cap|circuit\s+breaker|"
    r"single[\s-]?tx|rolling\s+global|canary|price\s+at|per\s+month|/mo\b|subscription|"
    r"pricing|plan\b|fee\s+table|testnet|btc/usd|bnb/usd|eth/usd|multisend|recipients)\b",
    re.I,
)

SECURITY_CONTEXT_RE = re.compile(
    r"(vulnerabilit|exploit|critical\s+(?:bug|severity|impact)|responsible\s+disclosure|"
    r"security\s+advisory|private\s+vulnerability|smart\s+contract\s+(?:bug|security)|"
    r"zero[- ]?day|fund[s]?\s+at\s+risk|loss\s+of\s+funds|bug\s+bounty|security\s+policy|"
    r"report(?:ing)?\s+a\s+(?:security|bug|vulnerability))",
    re.I,
)

EMAIL_RE = re.compile(r"\b[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}\b")
SECURITY_FORM_RE = re.compile(
    r"https?://[^\s\)\]>\"']+(?:security|bug-bounty|bugbounty|bounty|vulnerability|disclosure|report)[^\s\)\]>\"']*",
    re.I,
)

BAD_EMAIL_DOMAINS = (
    "noreply.github.com", "users.noreply.github.com", "example.com",
    "example.org", "domain.com", "email.com", "test.com", "ethswarm.org",
)
PERSONAL_EMAIL_DOMAINS = (
    "gmail.com", "yahoo.com", "hotmail.com", "outlook.com", "icloud.com",
    "proton.me", "protonmail.com", "tutanota.com",
)
SECURITY_EMAIL_HINTS = (
    "security", "bounty", "audit", "sec", "vuln", "disclosure",
    "psirt", "csirt", "bug", "whitehat", "team", "labs",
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
    "/modules", "/sources", "/src", "/core", "/protocol", "/packages/contracts",
)

EXCLUDED_PATHS = (
    "/test/", "/tests/", "/__tests__/", "/spec/", "/mock/", "/mocks/",
    "/script/", "/scripts/", "/deploy/", "/deployments/", "/docs/",
    "/doc/", "/frontend/", "/web/", "/ui/", "/app/", "/sdk/", "/cli/",
    "/bench/", "/benchmark/", "/fuzz/", "/cuda/", "/gpu/", "/ffi/",
    "/mobile/", "/ios/", "/android/", "/telemetry/", "/proto/",
    "/example/", "/examples/", "/demo/", "/prototype/", "/hackathon/",
    "/node_modules/", "/vendor/", "/lib/forge-std/", "/lib/openzeppelin",
    "/dependencies/", ".t.sol", ".s.sol", "_test.go", "_test.rs", "readme",
    ".lock", ".md", ".json", ".toml", ".yaml", ".yml",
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

LOCK = threading.RLock()
CORE_REMAINING = 5000 if USING_PAT else 1000
SEARCH_REMAINING = 30
STATS = {
    "blacklist": 0,
    "platform": 0,
    "copied_upstream": 0,
    "no_bounty": 0,
    "no_reward_signal": 0,
    "no_channel": 0,
    "no_core_code": 0,
    "low_ev": 0,
    "seen_or_old": 0,
    "reverified_evicted": 0,
    "silent_enrolled": 0,
    "no_contract_diff": 0,
}


def inc_stat(key):
    with LOCK:
        STATS[key] = STATS.get(key, 0) + 1


def time_left():
    return TIME_BUDGET_SEC - (time.monotonic() - START_MONO)


def sha256_short(text):
    return hashlib.sha256(text.encode("utf-8", errors="ignore")).hexdigest()[:24]


def http_get(url, accept="application/vnd.github+json", etag=None, timeout=12):
    global CORE_REMAINING, SEARCH_REMAINING
    headers = {"User-Agent": "web3-ozel-radar/7.1", "Accept": accept}
    is_gh_api = "api.github.com" in url
    is_search = "api.github.com/search/" in url
    if GITHUB_TOKEN and is_gh_api:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    if etag:
        headers["If-None-Match"] = etag
    req = urllib.request.Request(url, headers=headers)
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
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
        "verified_watched": {},
        "pending_reverify": {},
        "pvr_cache": {},
        "policy_cache": {},
        "etags": {},
        "org_checked": {},
        "defillama_orgs": [],
        "defillama_offset": 0,
        "last_defillama_sync": "",
        "watch_cursor": 0,
        "query_cursor": 0,
        "cycle": 0,
    }
    if os.path.exists(STATE_FILE):
        try:
            with open(STATE_FILE, "r", encoding="utf-8") as f:
                data = json.load(f)
            # v7 -> v8 temiz gecis: mevcut verified_watched korunur, eski repolar ASLA NEWREPO diye patlamaz
            old_ver = data.get("schema_version", 0)
            if old_ver < SCHEMA_VERSION:
                migrated = dict(default)
                migrated["initialized"] = bool(data.get("initialized", False))
                migrated["seen_events"] = data.get("seen_events", {})
                migrated["etags"] = data.get("etags", {})
                migrated["cycle"] = data.get("cycle", 0)
                if old_ver >= 7:
                    migrated["verified_watched"] = data.get("verified_watched", {})
                    migrated["pending_reverify"] = data.get("pending_reverify", {})
                    migrated["pvr_cache"] = data.get("pvr_cache", {})
                    migrated["policy_cache"] = data.get("policy_cache", {})
                    migrated["org_checked"] = data.get("org_checked", {})
                    migrated["defillama_orgs"] = data.get("defillama_orgs", [])
                    migrated["defillama_offset"] = data.get("defillama_offset", 0)
                    migrated["last_defillama_sync"] = data.get("last_defillama_sync", "")
                    migrated["watch_cursor"] = data.get("watch_cursor", 0)
                    migrated["query_cursor"] = data.get("query_cursor", 0)
                else:
                    old_watched = data.get("watched") or {}
                    pending = {}
                    for fn, meta in old_watched.items():
                        if fn.lower() in BLACKLIST_REPOS:
                            continue
                        if isinstance(meta, str):
                            meta = {"branch": meta, "size": 0, "homepage": "", "lang": "", "stars": 0, "created_at": ""}
                        pending[fn] = meta
                    migrated["pending_reverify"] = pending
                return migrated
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
        ttl = timedelta(hours=24 if is_open else 72)
    elif code in (403, 404):
        is_open = False
        ttl = timedelta(hours=72)
    else:
        is_open = False
        ttl = timedelta(minutes=15)
    with LOCK:
        state["pvr_cache"][full_name] = {"open": is_open, "exp": (now + ttl).isoformat()}
    return is_open


def extract_security_section(readme):
    """README.md icinden yalnizca Security / Bug Bounty bolumunu cikarir (fiyat/TVL gurultusunu keser)."""
    if not readme:
        return ""
    sections = re.split(r"(?m)^(?=#{1,4}\s+)", readme)
    matched = []
    for sec in sections:
        first_line = sec.splitlines()[0] if sec.splitlines() else ""
        if re.search(r"\b(security|bug\s*bounty|bounty|vulnerabilit|disclosure|audit)\b", first_line, re.I):
            matched.append(sec[:4000])
    return "\n\n".join(matched)[:10000]


def get_security_text(full_name, branch):
    owner = full_name.split("/")[0]
    candidates = [
        (full_name, branch, "SECURITY.md"),
        (full_name, branch, ".github/SECURITY.md"),
        (full_name, branch, "docs/SECURITY.md"),
        (full_name, branch, "security.md"),
        (f"{owner}/.github", "main", "SECURITY.md"),
    ]
    for repo_slug, br, path in candidates:
        code, raw, _ = http_get(
            f"https://raw.githubusercontent.com/{repo_slug}/{br}/{path}",
            accept="text/plain",
            timeout=8,
        )
        if code == 200 and raw and len(raw.strip()) >= 20:
            policy_url = f"https://github.com/{repo_slug}/blob/{br}/{path}"
            return raw[:16000], True, policy_url

    code, raw, _ = http_get(
        f"https://raw.githubusercontent.com/{full_name}/{branch}/README.md",
        accept="text/plain",
        timeout=8,
    )
    if code == 200 and raw:
        sec_part = extract_security_section(raw)
        if sec_part:
            return sec_part, False, f"https://github.com/{full_name}/blob/{branch}/README.md"
    return "", False, ""


def strip_html(html):
    text = re.sub(r"<script[^>]*>.*?</script>", " ", html, flags=re.S | re.I)
    text = re.sub(r"<style[^>]*>.*?</style>", " ", text, flags=re.S | re.I)
    text = re.sub(r"<[^>]+>", " ", text)
    return re.sub(r"\s+", " ", text).strip()


def peek_website_for_bounty(url):
    if not url or not url.startswith("http"):
        return ""
    if EXCLUDED_PLATFORM_RE.search(url) or BAD_FORM_HOST_RE.search(url):
        return ""
    code, html, _ = http_get(url, accept="text/html,text/plain", timeout=6)
    if code != 200 or not html:
        return ""
    return strip_html(html)[:10000]


def build_homepage_bounty_probes(homepage):
    """Projenin homepage URL'sinden olasi /bounty ve docs.<domain>/bounty sayfalarini uretir."""
    if not homepage or not homepage.startswith("http"):
        return []
    if EXCLUDED_PLATFORM_RE.search(homepage) or BAD_FORM_HOST_RE.search(homepage):
        return []
    try:
        parsed = urllib.parse.urlparse(homepage)
        host = (parsed.netloc or "").lower().strip()
        if not host or "." not in host:
            return []
        base = f"{parsed.scheme}://{host}"
        root = host
        for prefix in ("www.", "app.", "docs.", "trade.", "portal."):
            if root.startswith(prefix):
                root = root[len(prefix):]
        probes = [
            f"{base}/bounty",
            f"{base}/bug-bounty",
            f"{base}/security",
            f"https://docs.{root}/bounty",
            f"https://docs.{root}/security",
        ]
        return list(dict.fromkeys(probes))[:4]
    except Exception:
        return []


def has_contextual_money_reward(text):
    """Dolar/token tutarinin gercekten odul baglaminda olup olmadigini kontrol eder."""
    if not text:
        return False, ""
    for m in MONEY_RE.finditer(text):
        start = max(0, m.start() - 150)
        end = min(len(text), m.end() + 150)
        window = text[start:end]
        if NON_BOUNTY_MONEY_RE.search(window):
            continue
        if REWARD_CONTEXT_WORD_RE.search(window):
            return True, window.strip()[:260]
    return False, ""


def has_valid_bounty_program(text):
    """Pozitif odul sinyali + negatif pencere + takdiri odul istisnasini birlikte degerlendirir."""
    if not text:
        return False, False, ""
    has_discretionary = bool(DISCRETIONARY_REWARD_RE.search(text))
    if NO_BOUNTY_RE.search(text):
        if not has_discretionary:
            return False, False, "no_bounty"
    has_money, money_win = has_contextual_money_reward(text)
    has_prog = bool(BOUNTY_PROGRAM_RE.search(text))
    if has_money or has_prog or has_discretionary:
        if money_win:
            return True, True, money_win
        m = DISCRETIONARY_REWARD_RE.search(text) or BOUNTY_PROGRAM_RE.search(text)
        if m:
            s = max(0, m.start() - 70)
            e = min(len(text), m.end() + 90)
            return True, False, text[s:e].replace("\n", " ").strip()[:260]
        return True, False, "Odul programi mevcut"
    return False, False, ""


def extract_valid_emails(text):
    valid = []
    for e in sorted(set(EMAIL_RE.findall(text))):
        low = e.lower()
        local, _, domain = low.partition("@")
        if any(domain == d or domain.endswith("." + d) for d in BAD_EMAIL_DOMAINS):
            continue
        if EXCLUDED_PLATFORM_RE.search(domain):
            continue
        if any(domain == d for d in PERSONAL_EMAIL_DOMAINS):
            if any(k in local for k in SECURITY_EMAIL_HINTS):
                valid.append(e)
        else:
            if any(k in local for k in SECURITY_EMAIL_HINTS) or "security" in domain:
                valid.append(e)
    return valid[:3]


def extract_valid_forms(text, homepage):
    forms = []
    for u in sorted(set(SECURITY_FORM_RE.findall(text))):
        clean = u.rstrip(".,;:)")
        low = clean.lower()
        if EXCLUDED_PLATFORM_RE.search(clean) or BAD_FORM_HOST_RE.search(clean):
            continue
        if low.endswith((".svg", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".css", ".js")):
            continue
        forms.append(clean)
    if homepage and homepage.startswith("http") and not EXCLUDED_PLATFORM_RE.search(homepage) and not BAD_FORM_HOST_RE.search(homepage):
        hp_low = homepage.lower()
        if any(k in hp_low for k in ("bug-bounty", "bugbounty", "security", "bounty")):
            forms.append(homepage)
    return list(dict.fromkeys(forms))[:3]


def analyze_channel_and_reward(full_name, branch, homepage, state):
    now = datetime.now(timezone.utc)
    if full_name.lower() in BLACKLIST_REPOS:
        inc_stat("blacklist")
        return None

    text, has_security_md, policy_url = get_security_text(full_name, branch)
    policy_hash = sha256_short(f"{text}|{homepage}")

    with LOCK:
        cached = state["policy_cache"].get(full_name)
    if cached and cached.get("hash") == policy_hash:
        exp = parse_iso(cached.get("exp"))
        if exp and now < exp:
            if not cached.get("ok"):
                inc_stat(cached.get("reason", "no_reward_signal"))
                return None
            return cached.get("info")

    def cache_fail(reason_key, days=14):
        with LOCK:
            state["policy_cache"][full_name] = {
                "ok": False,
                "reason": reason_key,
                "hash": policy_hash,
                "exp": (now + timedelta(days=days)).isoformat(),
            }
        inc_stat(reason_key)
        return None

    if not text and not homepage:
        return cache_fail("no_reward_signal", days=7)

    if text and EXCLUDED_PLATFORM_RE.search(text):
        return cache_fail("platform", days=14)
    if text and COPIED_UPSTREAM_RE.search(text):
        return cache_fail("copied_upstream", days=14)

    ok_bounty, has_money, reward_snippet = has_valid_bounty_program(text)
    if reward_snippet == "no_bounty":
        return cache_fail("no_bounty", days=14)

    forms = extract_valid_forms(text, homepage)
    web_snippet = ""
    web_source_url = ""

    # SECURITY.md sade ise explicit form linklerini + homepage /bounty & docs.<domain>/bounty yollarini yokla
    if not ok_bounty:
        probe_urls = list(forms) + build_homepage_bounty_probes(homepage)
        seen_urls = set()
        for url in probe_urls[:5]:
            if url in seen_urls:
                continue
            seen_urls.add(url)
            wt = peek_website_for_bounty(url)
            if not wt:
                continue
            if EXCLUDED_PLATFORM_RE.search(wt):
                return cache_fail("platform", days=14)
            w_ok, w_money, w_snip = has_valid_bounty_program(wt)
            if w_snip == "no_bounty":
                return cache_fail("no_bounty", days=14)
            if w_ok:
                ok_bounty = True
                has_money = w_money
                reward_snippet = w_snip
                web_snippet = wt
                web_source_url = url
                if url not in forms:
                    forms.append(url)
                break

    has_sec_ctx = bool(SECURITY_CONTEXT_RE.search(text + " " + web_snippet))
    if not ok_bounty or not (has_sec_ctx or has_security_md):
        return cache_fail("no_reward_signal", days=14)

    pvr = check_pvr(full_name, state)
    emails = extract_valid_emails(text + " " + web_snippet)

    if not pvr and not emails and not forms:
        return cache_fail("no_channel", days=14)

    channels = []
    if pvr:
        channels.append(f"GitHub PVR (https://github.com/{full_name}/security/advisories/new)")
    if emails:
        channels.append("E-posta: " + ", ".join(emails))
    if forms:
        channels.append("Site/Form: " + ", ".join(forms[:2]))

    info = {
        "channels": channels,
        "pvr": pvr,
        "has_email": bool(emails),
        "has_form": bool(forms),
        "has_security_md": has_security_md,
        "has_money": has_money,
        "policy_url": web_source_url or policy_url,
        "homepage": homepage,
        "reward_snippet": reward_snippet or "Odul programi mevcut",
    }
    with LOCK:
        state["policy_cache"][full_name] = {
            "ok": True,
            "hash": policy_hash,
            "info": info,
            "exp": (now + timedelta(hours=48)).isoformat(),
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
        return False
    contract_count = 0
    core_count = 0
    for item in data.get("tree", []):
        if item.get("type") != "blob":
            continue
        p = item.get("path", "")
        low = "/" + p.lower()
        if any(ex in low for ex in EXCLUDED_PATHS):
            continue
        if p.lower().endswith(SMART_CONTRACT_EXTS):
            contract_count += 1
            if contract_count >= 1:
                return True
        elif p.lower().endswith(CORE_PROTOCOL_EXTS) and any(h in low for h in CONTRACT_PATH_HINTS):
            core_count += 1
            if core_count >= 2:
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


def get_fresh_diff_summary(full_name, sha, prev_sha=""):
    """Birden fazla commit push'landiysa compare/{prev}...{sha} ile tum araligi tarar."""
    data = None
    commit_range_label = ""
    if prev_sha and prev_sha != sha:
        c_code, c_data, _ = gh_json(f"https://api.github.com/repos/{full_name}/compare/{prev_sha}...{sha}")
        if c_code == 200 and isinstance(c_data, dict) and "files" in c_data:
            data = c_data
            total_c = c_data.get("total_commits", 1)
            commit_range_label = f"{prev_sha[:7]}..{sha[:7]} ({total_c} commit)"
    if data is None:
        code, c_data, _ = gh_json(f"https://api.github.com/repos/{full_name}/commits/{sha}")
        if code != 200 or not c_data or "files" not in c_data:
            return [], "", [], commit_range_label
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
            min_lines = 3 if status == "added" else (1 if file_kws else 2)
            if len(meaningful) < min_lines:
                continue
        else:
            min_lines = 12 if status == "added" else 8
            if len(meaningful) < min_lines or not file_kws:
                continue

        kw_hits.update(file_kws)
        files_kept.append(fn)
        patches.append(f"--- {fn} ({status}, +{len(meaningful)} mantik) ---\n" + "\n".join(patch.splitlines()[:60]))
    return files_kept[:14], "\n\n".join(patches)[:7500], sorted(kw_hits)[:14], commit_range_label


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
        score += 5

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


def get_defillama_org_batch(state):
    """Tum aktif DeFiLlama protokollerini 12 saatte bir yeniler ve genis rotasyonla tamamini tarar."""
    now = datetime.now(timezone.utc)
    last = parse_iso(state.get("last_defillama_sync"))
    orgs_all = state.get("defillama_orgs") or []

    if not orgs_all or not last or (now - last) >= timedelta(hours=12):
        code, body, _ = http_get("https://api.llama.fi/protocols", accept="application/json", timeout=20)
        if code == 200 and body:
            try:
                protocols = json.loads(body)
                protocols.sort(key=lambda p: p.get("listedAt") or 0, reverse=True)
                orgs = []
                for p in protocols:
                    if (p.get("category") or "").lower() == "cex":
                        continue
                    gh = p.get("github") or []
                    if isinstance(gh, str):
                        gh = [gh]
                    for org in gh:
                        org = org.strip().strip("/")
                        if org and "/" not in org and org.lower() not in IGNORED_ORGS:
                            orgs.append(org)
                orgs_all = list(dict.fromkeys(orgs))
                state["defillama_orgs"] = orgs_all
                state["last_defillama_sync"] = now.isoformat()
            except Exception:
                pass

    if not orgs_all:
        return []
    offset = state.get("defillama_offset", 0) % len(orgs_all)
    batch = orgs_all[offset:offset + DEFILLAMA_ORGS_PER_RUN]
    if len(batch) < DEFILLAMA_ORGS_PER_RUN and len(orgs_all) > DEFILLAMA_ORGS_PER_RUN:
        batch += orgs_all[:DEFILLAMA_ORGS_PER_RUN - len(batch)]
    state["defillama_offset"] = (offset + DEFILLAMA_ORGS_PER_RUN) % len(orgs_all)
    return batch


def is_allowed_repo(repo):
    fn = repo.get("full_name", "")
    if not fn or fn.lower() in BLACKLIST_REPOS:
        return False
    owner = fn.split("/")[0].lower() if "/" in fn else ""
    if owner in IGNORED_ORGS or repo.get("fork") or repo.get("archived"):
        return False
    if repo.get("size", 0) > 500000:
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
    since_7d = (now - timedelta(days=7)).strftime("%Y-%m-%d")

    # 16 yuksek sinyalli sorgu: 0 yildizli taze projeler + aktif push'lar + TS/JS monorepolar + tum Web3 dilleri
    all_queries = [
        f'language:Solidity created:>={since_3d} archived:false fork:false',
        f'language:Solidity pushed:>={since_1d} archived:false fork:false',
        f'language:Rust defi OR solana OR anchor OR ethereum OR zk OR cosmwasm created:>={since_3d} archived:false fork:false',
        f'language:Rust defi OR solana OR anchor OR ethereum OR zk OR cosmwasm pushed:>={since_1d} archived:false fork:false',
        f'language:Go blockchain OR ethereum OR cosmos OR rollup OR evm pushed:>={since_1d} archived:false fork:false',
        f'language:TypeScript foundry OR hardhat OR solidity OR anchor OR defi pushed:>={since_1d} archived:false fork:false',
        f'language:TypeScript "bug bounty" OR "smart contract" OR defi OR vault created:>={since_7d} archived:false fork:false',
        f'language:Move pushed:>={since_3d} archived:false fork:false',
        f'language:Cairo pushed:>={since_3d} archived:false fork:false',
        f'language:Vyper pushed:>={since_7d} archived:false fork:false',
        f'circom OR noir OR tact OR clarity OR sway pushed:>={since_3d} archived:false fork:false',
        f'"bug bounty" solidity OR defi OR blockchain OR web3 OR zk pushed:>={since_3d} archived:false fork:false',
        f'"security reward" OR "discretionary reward" solidity OR defi OR solana OR zk pushed:>={since_7d} archived:false fork:false',
        f'topic:defi OR topic:smart-contracts OR topic:ethereum pushed:>={since_1d} archived:false fork:false',
        f'topic:solana OR topic:zk OR topic:rollup OR topic:foundry pushed:>={since_1d} archived:false fork:false',
        f'topic:bug-bounty solidity OR defi OR web3 OR crypto pushed:>={since_7d} archived:false fork:false',
    ]

    # Her turda rotasyonlu sorgu + per_page=100 ve 2. sayfa taramasi (30/dk Search kotasi icinde guvenli)
    q_per_run = min(QUERIES_PER_RUN, len(all_queries))
    q_cur = state.get("query_cursor", 0) % len(all_queries)
    selected_queries = (all_queries[q_cur:] + all_queries[:q_cur])[:q_per_run]
    state["query_cursor"] = (q_cur + q_per_run) % len(all_queries)

    candidates = {}
    for q in selected_queries:
        if SEARCH_REMAINING < 3 or time_left() < 90:
            break
        for page in range(1, SEARCH_MAX_PAGES + 1):
            if SEARCH_REMAINING < 3 or time_left() < 90:
                break
            url = (
                "https://api.github.com/search/repositories?q="
                + urllib.parse.quote(q)
                + f"&sort=updated&order=desc&per_page={SEARCH_PER_PAGE}&page={page}"
            )
            code, res, _ = gh_json(url)
            if code != 200 or not res:
                break
            items = res.get("items", [])
            for repo in items:
                if not is_allowed_repo(repo):
                    continue
                fn = repo["full_name"]
                candidates[fn] = {
                    "branch": repo.get("default_branch", "main"),
                    "size": repo.get("size", 0),
                    "homepage": repo.get("homepage") or "",
                    "lang": (repo.get("language") or "").lower(),
                    "stars": repo.get("stargazers_count", 0),
                    "created_at": repo.get("created_at") or "",
                }
            # 1. sayfa tam dolmadiysa bosuna 2. sayfa kotasi harcama
            if len(items) < SEARCH_PER_PAGE:
                break

    # Genis DeFiLlama rotasyon partisi: mevcut projeler de kademeli olarak verified_watched havuzuna eklenir
    for org in get_defillama_org_batch(state):
        if CORE_REMAINING < MIN_CORE_REMAINING + 40 or time_left() < 75:
            break
        checked_at = parse_iso(state["org_checked"].get(org))
        if checked_at and (now - checked_at) < timedelta(hours=36):
            continue
        code, repos, _ = gh_json(
            f"https://api.github.com/orgs/{org}/repos?sort=pushed&per_page={DEFILLAMA_REPOS_PER_ORG}"
        )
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
                "created_at": repo.get("created_at") or "",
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


def get_repo_created_at(fn, meta, prev_watched):
    created_at = (meta or {}).get("created_at") or ""
    if not created_at and isinstance(prev_watched, dict):
        created_at = prev_watched.get("created_at") or ""
    if not created_at:
        code, rdata, _ = gh_json(f"https://api.github.com/repos/{fn}")
        if code == 200 and isinstance(rdata, dict):
            created_at = rdata.get("created_at") or ""
    return created_at


def check_repo_activity(fn, meta, state, first_run, is_watched_pool=False, is_reverify=False):
    if time_left() < 20 or CORE_REMAINING < MIN_CORE_REMAINING:
        return None
    if fn.lower() in BLACKLIST_REPOS:
        inc_stat("blacklist")
        return None

    now = datetime.now(timezone.utc)
    branch = meta.get("branch", "main")
    if not PROD_BRANCH_RE.match(branch):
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
        prev_watched = state["verified_watched"].get(fn)
        is_unwatched = prev_watched is None
        prev_sha = (prev_watched or {}).get("last_sha", "") if isinstance(prev_watched, dict) else ""
        already_seen = event_key in state["seen_events"]
    if already_seen:
        inc_stat("seen_or_old")
        return None

    # Gercek repo yasini kontrol et: created_at yoksa API'den cek (asla yeni varsayma!)
    created_at_str = get_repo_created_at(fn, meta, prev_watched)
    created_dt = parse_iso(created_at_str)
    repo_age_days = (now - created_dt).total_seconds() / 86400.0 if created_dt else 9999.0
    is_truly_new_repo = (
        is_unwatched
        and not is_reverify
        and created_dt is not None
        and repo_age_days <= MAX_NEW_REPO_AGE_DAYS
    )

    commit_age_hours = (now - commit_dt).total_seconds() / 3600.0 if commit_dt else 9999.0
    is_fresh_commit = commit_dt is not None and commit_age_hours <= MAX_COMMIT_AGE_HOURS

    # Zaten izlenen bir repoda son MAX_COMMIT_AGE_HOURS (6 saat) icinde olmayan eski commit'i HEMEN ele
    if not is_unwatched and not is_fresh_commit:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
            if isinstance(state["verified_watched"].get(fn), dict):
                state["verified_watched"][fn]["last_sha"] = sha
                if created_at_str:
                    state["verified_watched"][fn]["created_at"] = created_at_str
        inc_stat("seen_or_old")
        return None

    info = analyze_channel_and_reward(fn, branch, meta.get("homepage", ""), state)
    if not info:
        evicted = False
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
            if is_watched_pool and fn in state["verified_watched"]:
                del state["verified_watched"][fn]
                evicted = True
        if evicted:
            inc_stat("reverified_evicted")
        return None

    # Ilk kez gorulen repo ise gercek akilli kontrat / cekirdek protokol kodu barindirdigini dogrula
    if is_unwatched and not repo_has_core_code(fn, branch):
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        inc_stat("no_core_code")
        return None

    with LOCK:
        state["verified_watched"][fn] = {
            "branch": branch,
            "size": meta.get("size", 0),
            "homepage": meta.get("homepage", ""),
            "lang": lang,
            "stars": meta.get("stars", 0),
            "created_at": created_at_str,
            "last_sha": sha,
        }

    # Ilk calistirma veya eski commit'li yeni kesif -> SESSIZCE izleme havuzuna ekle, MAIL ATMA!
    if first_run or not is_fresh_commit:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        inc_stat("silent_enrolled" if is_unwatched else "seen_or_old")
        return None

    # pending_reverify'dan gelen eski repolar sadece yeni kontrat commit'inde (prev_sha degistiginde) alarm verir
    if is_reverify and not is_fresh_commit:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        inc_stat("silent_enrolled")
        return None

    files_kept, diff_text, kw_hits, commit_range = get_fresh_diff_summary(fn, sha, prev_sha=prev_sha)

    # Sadece GERCEKTEN <= 3 gunluk yepyeni repolar "newrepo" olabilir; diger hepsi "commit"tir!
    event_type = "newrepo" if is_truly_new_repo else "commit"

    # Yeni release kontrolu (yalnizca son MAX_RELEASE_AGE_HOURS = 6 saat icinde yayinlananlar)
    rel_etag_key = f"rel:{fn}"
    with LOCK:
        rel_etag = state["etags"].get(rel_etag_key)
    rel_code, rel_data, new_rel_etag = gh_json(
        f"https://api.github.com/repos/{fn}/releases/latest",
        etag=rel_etag,
    )
    if new_rel_etag:
        with LOCK:
            state["etags"][rel_etag_key] = new_rel_etag
    rel_tag = ""
    if rel_code == 200 and isinstance(rel_data, dict):
        rel_dt = parse_iso(rel_data.get("published_at"))
        tag = rel_data.get("tag_name", "")
        rel_key = f"{fn}@rel:{tag}"
        with LOCK:
            rel_seen = rel_key in state["seen_events"]
        if tag and rel_dt and (now - rel_dt) <= timedelta(hours=MAX_RELEASE_AGE_HOURS) and not rel_seen:
            # Eski repolarda release bile olsa mutlaka taze kontrat diff'i (files_kept) olmalidir!
            if is_truly_new_repo or files_kept:
                event_type = "release"
                rel_tag = tag
            with LOCK:
                state["seen_events"][rel_key] = now.isoformat()

    # ALTIN KURAL: Gercekten <= 3 gunluk yepyeni repo DEGILSE, cekirdek kontrat diff'i (files_kept) ZORUNLUDUR!
    # Docs/README/frontend/config degisiklikleri ASLA mail atmaz; repo sessizce izlemede kalir.
    if not is_truly_new_repo and not files_kept:
        with LOCK:
            state["seen_events"][event_key] = now.isoformat()
        inc_stat("no_contract_diff")
        return None

    ev_score, tier = compute_ev(event_type, info, kw_hits, meta.get("size", 0))
    with LOCK:
        state["seen_events"][event_key] = now.isoformat()
    if ev_score < 35:
        inc_stat("low_ev")
        return None

    return {
        "ev": ev_score,
        "tier": tier,
        "event_type": event_type,
        "fn": fn,
        "branch": branch,
        "sha": sha,
        "commit_range": commit_range,
        "rel_tag": rel_tag,
        "commit_date": commit_date_str,
        "commit_age_min": max(0, int(commit_age_hours * 60)),
        "created_at": created_at_str or "bilinmiyor",
        "repo_age_days": round(repo_age_days, 1) if created_dt else -1,
        "audit_mode": "Mod B (Gercek Yeni Repo)" if is_truly_new_repo else "Mod A (Yalniz Taze Diff)",
        "info": info,
        "files_kept": files_kept,
        "diff_text": diff_text,
        "kw_hits": kw_hits,
    }


def prune_state(state):
    now = datetime.now(timezone.utc)
    if len(state["seen_events"]) > 5000:
        items = sorted(state["seen_events"].items(), key=lambda x: x[1])[-5000:]
        state["seen_events"] = dict(items)
    if len(state["policy_cache"]) > 8000:
        fresh = {
            k: v for k, v in state["policy_cache"].items()
            if (parse_iso(v.get("exp")) or now) > now
        }
        state["policy_cache"] = fresh
    if len(state["pvr_cache"]) > 8000:
        fresh = {
            k: v for k, v in state["pvr_cache"].items()
            if (parse_iso(v.get("exp")) or now) > now
        }
        state["pvr_cache"] = fresh


def main():
    state = load_state()
    first_run = not state.get("initialized", False)
    state["cycle"] = state.get("cycle", 0) + 1

    alerts = []

    # 1) HAVUZ A: LIMITSIZ DOGRULANMIS IZLEME LISTESI (ETag/304 ile 0 kota)
    watched_items = list(state["verified_watched"].items())
    if watched_items:
        cur = state.get("watch_cursor", 0) % len(watched_items)
        ordered_watched = watched_items[cur:] + watched_items[:cur]
        processed_w = 0
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS)
        try:
            futs = {}
            for fn, meta in ordered_watched:
                if time_left() < 110 or CORE_REMAINING < MIN_CORE_REMAINING:
                    break
                if isinstance(meta, str):
                    meta = {"branch": meta, "size": 0, "homepage": "", "lang": "", "stars": 0}
                futs[ex.submit(check_repo_activity, fn, meta, state, first_run, True)] = fn
                processed_w += 1
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=max(1, time_left() - 10)):
                    try:
                        res = fut.result()
                        if res:
                            alerts.append(res)
                    except Exception:
                        continue
            except concurrent.futures.TimeoutError:
                pass
        finally:
            ex.shutdown(wait=False, cancel_futures=True)
        state["watch_cursor"] = (cur + processed_w) % max(1, len(watched_items))

    # 2) HAVUZ B: YENI PROJE KESFI + ESKI REPO YENIDEN DOGRULAMA (250 SINIRI YOK)
    discovery_targets = {}
    reverify_set = set()
    pending_reverify = state.get("pending_reverify") or {}
    if pending_reverify:
        batch_keys = list(pending_reverify.keys())[:80]
        for fn in batch_keys:
            discovery_targets[fn] = pending_reverify.pop(fn)
            reverify_set.add(fn)
        state["pending_reverify"] = pending_reverify

    discovered = discover_candidates(state)
    for fn, meta in discovered.items():
        if fn not in state["verified_watched"]:
            discovery_targets.setdefault(fn, meta)

    if discovery_targets and time_left() >= 25 and CORE_REMAINING >= MIN_CORE_REMAINING:
        ex = concurrent.futures.ThreadPoolExecutor(max_workers=MAX_WORKERS)
        try:
            futs = []
            for fn, meta in discovery_targets.items():
                if time_left() < 25 or CORE_REMAINING < MIN_CORE_REMAINING:
                    break
                futs.append(ex.submit(check_repo_activity, fn, meta, state, first_run, False, fn in reverify_set))
            try:
                for fut in concurrent.futures.as_completed(futs, timeout=max(1, time_left() - 10)):
                    try:
                        res = fut.result()
                        if res:
                            alerts.append(res)
                    except Exception:
                        continue
            except concurrent.futures.TimeoutError:
                pass
        finally:
            ex.shutdown(wait=False, cancel_futures=True)

    alerts.sort(key=lambda x: x["ev"], reverse=True)
    sent = 0
    for a in alerts[:MAX_EMAILS_PER_RUN]:
        if time_left() < 15:
            break
        rel_line = f"Release Tag: {a['rel_tag']}\n" if a["rel_tag"] else ""
        range_line = f"Commit Araligi: {a['commit_range']}\n" if a["commit_range"] else ""
        site_line = f"Web Sitesi: {a['info']['homepage']}\n" if a["info"].get("homepage") else ""
        policy_line = f"Guvenlik Politikasi: {a['info']['policy_url']}\n" if a["info"].get("policy_url") else ""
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
            f"Repo Olusturma Tarihi: {a['created_at']} ({a['repo_age_days']} gun)\n"
            f"Commit Tarihi: {a['commit_date']} ({a['commit_age_min']} dk once)\n"
            f"Zorunlu Inceleme Modu: {a['audit_mode']}\n"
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
    token_mode = "PAT-5000" if USING_PAT else "GITHUB_TOKEN-1000"
    print(
        f"v8.0 Tarama tamamlandi ({token_mode}) | Izlenen: {len(state['verified_watched'])} | "
        f"Yeni Aday: {len(discovery_targets)} | Gonderilen: {sent}/{len(alerts)} | "
        f"Core kota: {CORE_REMAINING} | Search kota: {SEARCH_REMAINING} | "
        f"Sure: {int(time.monotonic() - START_MONO)}s | "
        f"Elenenler(karaliste:{STATS['blacklist']}, platform:{STATS['platform']}, kopya:{STATS['copied_upstream']}, "
        f"odul_yok:{STATS['no_bounty']}+{STATS['no_reward_signal']}, kanal_yok:{STATS['no_channel']}, "
        f"kod_yok:{STATS['no_core_code']}, kontrat_diff_yok:{STATS['no_contract_diff']}, sessiz_kayit:{STATS['silent_enrolled']}, eski:{STATS['seen_or_old']})"
    )


if __name__ == "__main__":
    main()
```
