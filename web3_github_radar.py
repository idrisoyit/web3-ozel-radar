#!/usr/bin/env python3
"""
Web3 Direct-Bounty GitHub Commit & Release Radar (5-Minute, Public-Log Safe)
Zero external dependencies (Python 3.10+ stdlib only).
"""

from __future__ import annotations

import argparse
import base64
import json
import logging
import os
import re
import smtplib
import ssl
import sys
import time
import urllib.error
import urllib.parse
import urllib.request
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from email.message import EmailMessage
from pathlib import Path
from typing import Any

USER_AGENT = "Web3-Direct-Bounty-Radar/2.1 (+https://github.com)"
GITHUB_API = "https://api.github.com"

EXCLUDED_PLATFORMS = [
    "immunefi.com", "immunefi", "sherlock.xyz", "sherlock", "cantina.xyz", "cantina",
    "hackenproof.com", "hackenproof", "codehawks.com", "codehawks", "bugrap.io", "bugrap",
    "guardian", "auditone.io", "auditone", "r.xyz", "remedy", "certik.com", "certik",
    "skynet.certik", "hackerone.com", "hackerone", "bugcrowd.com", "bugcrowd",
    "intigriti.com", "intigriti", "yeswehack.com", "yeswehack", "make.fun",
    "gitcoin.co", "gitcoin", "dorahacks.io", "dorahacks", "code4rena.com", "code4rena",
    "hats.finance", "hatsfinance", "spearbit",
]

EXCLUDED_PLATFORM_RE = re.compile(
    r"(?<![a-z0-9])(" + "|".join(re.escape(p) for p in EXCLUDED_PLATFORMS) + r")(?![a-z0-9])",
    re.IGNORECASE,
)

NO_BOUNTY_PATTERNS = [
    re.compile(r"\bno\s+(?:active\s+)?(?:bug\s+)?bounty\b", re.IGNORECASE),
    re.compile(r"\bdo(?:es)?\s+not\s+(?:currently\s+)?offer\s+a?\s*(?:bug\s+)?bounty\b", re.IGNORECASE),
    re.compile(r"\bnot\s+currently\s+(?:offering|running)\s+a?\s*(?:bug\s+)?bounty\b", re.IGNORECASE),
    re.compile(r"\bno\s+monetary\s+(?:reward|bounty|compensation)\b", re.IGNORECASE),
    re.compile(r"\bleaderboard\s+only\b", re.IGNORECASE),
    re.compile(r"\bhall\s+of\s+fame\s+only\b", re.IGNORECASE),
    re.compile(r"\bswag\s+only\b", re.IGNORECASE),
    re.compile(r"\bno\s+financial\s+reward\b", re.IGNORECASE),
    re.compile(r"\bwithout\s+monetary\s+reward\b", re.IGNORECASE),
]

MONETARY_AMOUNT_RE = re.compile(
    r"(?:(?:US\$|\$|€|£)\s?\d{1,3}(?:[,\._]\d{3})*(?:\.\d+)?\s*(?:[kKmMbB]|thousand|million)?\b"
    r"|\b\d{1,3}(?:[,\._]\d{3})*(?:\.\d+)?\s*(?:[kKmM])?\s*(?:USD|USDC|USDT|DAI|ETH|WETH|BTC|SOL|EUR|GBP)\b)",
    re.IGNORECASE,
)

BOUNTY_CONTEXT_RE = re.compile(
    r"\b(bounty|bounties|reward|rewards|payout|payouts|up\s+to|critical|high|severity|prize|compensation|paid|award)\b",
    re.IGNORECASE,
)

GITHUB_PVR_RE = re.compile(
    r"(?:github\.com/[^/\s]+/[^/\s]+/security/advisories(?:/new)?|private\s+vulnerability\s+reporting|github\s+security\s+advisori(?:es|y))",
    re.IGNORECASE,
)

EMAIL_RE = re.compile(r"\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b")

SECURITY_FORM_URL_RE = re.compile(
    r"https?://[^\s)\]>\"']*(?:security|bounty|report|disclosure|vuln|submit|form)[^\s)\]>\"']*",
    re.IGNORECASE,
)

IGNORED_EMAIL_DOMAINS = {
    "example.com", "example.org", "users.noreply.github.com", "immunefi.com",
    "hackerone.com", "bugcrowd.com", "intigriti.com", "yeswehack.com",
    "certik.com", "sherlock.xyz", "cantina.xyz",
}

CORE_EXTENSIONS = {
    ".sol", ".vy", ".rs", ".move", ".cairo", ".nr", ".go",
    ".clar", ".sw", ".fc", ".tact", ".circom", ".yul",
}

EXCLUDED_PATH_PARTS = (
    "/test/", "/tests/", "/testing/", "/mock/", "/mocks/", "/script/", "/scripts/",
    "/bench/", "/benches/", "/benchmark/", "/docs/", "/doc/", "/example/", "/examples/",
    "/fixture/", "/fixtures/", "/fuzz/", "/audit/", "/audits/", "/frontend/", "/web/",
    "/ui/", "/website/", "/sdk/", "/cli/", "/node_modules/", "/vendor/", "/target/",
    "/out/", "/build/", "/artifacts/",
)

EXCLUDED_FILE_SUFFIXES = (
    ".t.sol", ".s.sol", "_test.go", "_test.rs", "_tests.rs",
    ".spec.ts", ".test.ts", ".mock.sol", "mock.sol", "test.sol",
)

WEB3_SIGNAL_RE = re.compile(
    r"\b(solidity|vyper|smart[\s_-]?contract|defi|evm|erc20|erc721|erc4626|erc1155|"
    r"uniswap|amm|lending|vault|staking|restaking|bridge|rollup|zkvm|zk[\s_-]?proof|"
    r"snark|stark|merkle|keccak|blockchain|layer[\s_-]?[12]|sequencer|consensus|"
    r"solana|anchor|cosmwasm|soroban|starknet|cairo|move|sui|aptos|cosmos|tendermint|"
    r"cometbft|foundry|hardhat|web3|protocol|oracle|liquidation|perpetual|orderbook|"
    r"mev|mempool|flashloan|multisig|timelock|governor|dao)\b",
    re.IGNORECASE,
)

FOCUS_KEYWORDS = [
    "keccak", "merkle", "zk", "snark", "stark", "bridge", "oracle", "vault", "erc4626",
    "amm", "swap", "lending", "borrow", "liquidation", "staking", "governance",
    "signature", "ecdsa", "bls", "consensus", "sequencer", "rollup", "evm",
    "mempool", "proxy", "upgrade", "timelock", "flashloan", "fee", "mint", "burn",
]

SEARCH_QUERIES = [
    'language:Solidity pushed:>{since} archived:false fork:false stars:>5',
    'language:Rust (topic:blockchain OR topic:ethereum OR topic:solana OR topic:defi OR topic:zk OR topic:web3 OR topic:cosmos OR topic:smart-contracts) pushed:>{since} archived:false fork:false stars:>5',
    'language:Move pushed:>{since} archived:false fork:false stars:>3',
    'language:Cairo pushed:>{since} archived:false fork:false stars:>3',
    'language:Vyper pushed:>{since} archived:false fork:false stars:>3',
    'language:Go (topic:blockchain OR topic:ethereum OR topic:cosmos OR topic:rollup OR topic:defi OR topic:evm OR topic:consensus) pushed:>{since} archived:false fork:false stars:>10',
    '("bug bounty" OR "SECURITY.md") (solidity OR defi OR smart-contracts OR rollup OR zk) pushed:>{since} archived:false fork:false stars:>5',
]


@dataclass
class PolicyVerdict:
    eligible: bool
    reason: str
    policy_url: str = ""
    bounty_snippet: str = ""
    direct_channels: list[str] = field(default_factory=list)
    pvr_url: str = ""
    checked_at: str = ""


@dataclass
class CoreFileChange:
    filename: str
    status: str
    net_added: int
    net_deleted: int


@dataclass
class RadarAlert:
    full_name: str
    repo_url: str
    default_branch: str
    head_sha: str
    base_sha: str
    commit_message: str
    commit_date: str
    compare_url: str
    language: str
    stars: int
    open_issues: int
    total_net_added: int
    total_net_deleted: int
    core_files: list[CoreFileChange]
    focus_tags: list[str]
    policy: PolicyVerdict
    is_release: bool = False
    release_tag: str = ""


class GitHubClient:
    def __init__(self, token: str | None = None, timeout: int = 20):
        self.token = (token or "").strip()
        self.timeout = timeout
        self.remaining: int | None = None

    def _headers(self) -> dict[str, str]:
        headers = {
            "User-Agent": USER_AGENT,
            "Accept": "application/vnd.github+json",
            "X-GitHub-Api-Version": "2022-11-28",
        }
        if self.token:
            headers["Authorization"] = f"Bearer {self.token}"
        return headers

    def get_json(self, path_or_url: str, params: dict[str, Any] | None = None) -> Any | None:
        url = path_or_url if path_or_url.startswith("http") else f"{GITHUB_API}{path_or_url}"
        if params:
            url = f"{url}?{urllib.parse.urlencode(params)}"
        req = urllib.request.Request(url, headers=self._headers())
        try:
            with urllib.request.urlopen(req, timeout=self.timeout) as resp:
                rem = resp.headers.get("X-RateLimit-Remaining")
                if rem and rem.isdigit():
                    self.remaining = int(rem)
                return json.loads(resp.read().decode("utf-8", errors="replace"))
        except urllib.error.HTTPError as exc:
            if exc.code == 404:
                return None
            if exc.code in (403, 429):
                rem = exc.headers.get("X-RateLimit-Remaining")
                logging.warning("GitHub API limit/HTTP %s (kalan=%s)", exc.code, rem)
            return None
        except Exception:
            return None

    def fetch_file_text(self, owner_repo: str, file_path: str) -> tuple[str, str] | None:
        data = self.get_json(f"/repos/{owner_repo}/contents/{file_path}")
        if not isinstance(data, dict) or data.get("type") != "file":
            return None
        raw_content = data.get("content", "")
        encoding = data.get("encoding", "")
        html_url = data.get("html_url", f"https://github.com/{owner_repo}/blob/HEAD/{file_path}")
        if encoding == "base64" and raw_content:
            try:
                return base64.b64decode(raw_content).decode("utf-8", errors="replace"), html_url
            except Exception:
                return None
        return None


def extract_monetary_bounty(text: str) -> str | None:
    lines = text.splitlines()
    for idx, line in enumerate(lines):
        matches = list(MONETARY_AMOUNT_RE.finditer(line))
        if not matches:
            continue
        window = " ".join(lines[max(0, idx - 2) : min(len(lines), idx + 3)])
        if not BOUNTY_CONTEXT_RE.search(window):
            continue
        for m in matches:
            token = m.group(0).strip()
            digits = re.sub(r"[^0-9]", "", token)
            if not digits or int(digits) == 0:
                continue
            has_multiplier = bool(re.search(r"[kKmMbB]|thousand|million", token))
            if not has_multiplier and int(digits) < 100 and not re.search(r"\b(ETH|WETH|BTC|SOL)\b", token, re.I):
                continue
            snippet = line.strip()
            return f"{token} ({snippet[:140]}...)" if len(snippet) > 160 else snippet
    return None


def extract_direct_channels(text: str, owner_repo: str) -> tuple[list[str], str]:
    channels: list[str] = []
    pvr_url = ""

    if GITHUB_PVR_RE.search(text):
        pvr_url = f"https://github.com/{owner_repo}/security/advisories/new"
        channels.append(f"GitHub PVR: {pvr_url}")

    seen_emails: set[str] = set()
    for m in EMAIL_RE.finditer(text):
        email = m.group(1).lower()
        domain = email.split("@", 1)[-1]
        if domain in IGNORED_EMAIL_DOMAINS or EXCLUDED_PLATFORM_RE.search(domain):
            continue
        if email not in seen_emails:
            seen_emails.add(email)
            channels.append(f"E-posta: {email}")

    seen_forms: set[str] = set()
    for m in SECURITY_FORM_URL_RE.finditer(text):
        url = m.group(0).rstrip(".,;:")
        low = url.lower()
        if ("github.com" in low and "/security/advisories" in low) or EXCLUDED_PLATFORM_RE.search(low):
            continue
        if url not in seen_forms:
            seen_forms.add(url)
            channels.append(f"Form/Sayfa: {url}")

    return channels[:5], pvr_url


def evaluate_security_policy(text: str, policy_url: str, owner_repo: str) -> PolicyVerdict:
    now_iso = datetime.now(timezone.utc).isoformat()
    if not text or len(text.strip()) < 20:
        return PolicyVerdict(False, "SECURITY.md boş", policy_url=policy_url, checked_at=now_iso)

    platform_match = EXCLUDED_PLATFORM_RE.search(text)
    if platform_match:
        return PolicyVerdict(False, f"Üçüncü taraf platform ({platform_match.group(0)})", policy_url=policy_url, checked_at=now_iso)

    bounty_snippet = extract_monetary_bounty(text)
    if not bounty_snippet:
        return PolicyVerdict(False, "Açık rakamlı parasal ödül yok", policy_url=policy_url, checked_at=now_iso)

    for pat in NO_BOUNTY_PATTERNS:
        if pat.search(text):
            return PolicyVerdict(False, "Aktif ödül yok ifadesi mevcut", policy_url=policy_url, checked_at=now_iso)

    channels, pvr_url = extract_direct_channels(text, owner_repo)
    if not channels:
        return PolicyVerdict(False, "Doğrudan bildirim kanalı yok", policy_url=policy_url, bounty_snippet=bounty_snippet, checked_at=now_iso)

    return PolicyVerdict(
        eligible=True,
        reason="Uygun",
        policy_url=policy_url,
        bounty_snippet=bounty_snippet,
        direct_channels=channels,
        pvr_url=pvr_url or f"https://github.com/{owner_repo}/security/advisories/new",
        checked_at=now_iso,
    )


def fetch_and_evaluate_policy(gh: GitHubClient, owner_repo: str) -> PolicyVerdict:
    owner = owner_repo.split("/", 1)[0]
    for repo_slug, path in [
        (owner_repo, "SECURITY.md"),
        (owner_repo, ".github/SECURITY.md"),
        (owner_repo, "docs/SECURITY.md"),
        (f"{owner}/.github", "SECURITY.md"),
    ]:
        res = gh.fetch_file_text(repo_slug, path)
        if res is not None:
            return evaluate_security_policy(res[0], res[1], owner_repo)
    return PolicyVerdict(False, "SECURITY.md yok", checked_at=datetime.now(timezone.utc).isoformat())


def is_web3_repo(repo: dict[str, Any]) -> bool:
    if (repo.get("language") or "").lower() in {"solidity", "vyper", "move", "cairo", "clarity", "noir", "sway"}:
        return True
    blob = " ".join([repo.get("name") or "", repo.get("description") or "", " ".join(repo.get("topics") or [])])
    return bool(WEB3_SIGNAL_RE.search(blob))


def is_core_protocol_file(filename: str) -> bool:
    low = f"/{filename.lower().lstrip('/')}"
    if Path(low).suffix not in CORE_EXTENSIONS:
        return False
    if any(part in low for part in EXCLUDED_PATH_PARTS):
        return False
    return not any(Path(low).name.endswith(suf) for suf in EXCLUDED_FILE_SUFFIXES)


def count_net_logic_lines(patch: str) -> tuple[int, int]:
    if not patch:
        return 0, 0
    added = deleted = 0
    in_block_comment = False
    for raw in patch.splitlines():
        if raw.startswith(("+++", "---", "@@")) or not raw or raw[0] not in ("+", "-"):
            continue
        code = raw[1:].strip()
        if not code:
            continue
        if code.startswith(("//", "#", "///", "//!", "/*", "*", "*/", "--", ";")):
            if "/*" in code and "*/" not in code:
                in_block_comment = True
            if "*/" in code:
                in_block_comment = False
            continue
        if in_block_comment:
            if "*/" in code:
                in_block_comment = False
            continue
        if raw[0] == "+":
            added += 1
        else:
            deleted += 1
    return added, deleted


def extract_focus_tags(files: list[CoreFileChange], commit_msg: str) -> list[str]:
    haystack = (" ".join(f.filename for f in files) + " " + commit_msg).lower()
    return [kw for kw in FOCUS_KEYWORDS if kw in haystack][:6]


def analyze_commit_diff(gh: GitHubClient, owner_repo: str, base_sha: str | None, head_sha: str) -> tuple[list[CoreFileChange], int, int, str]:
    if base_sha and base_sha != head_sha:
        data = gh.get_json(f"/repos/{owner_repo}/compare/{base_sha}...{head_sha}")
        compare_url = f"https://github.com/{owner_repo}/compare/{base_sha}...{head_sha}"
    else:
        data = gh.get_json(f"/repos/{owner_repo}/commits/{head_sha}")
        compare_url = f"https://github.com/{owner_repo}/commit/{head_sha}"
    if not isinstance(data, dict):
        return [], 0, 0, compare_url

    core_files: list[CoreFileChange] = []
    total_add = total_del = 0
    for f in data.get("files") or []:
        fname = f.get("filename") or ""
        if not is_core_protocol_file(fname):
            continue
        patch = f.get("patch") or ""
        net_add, net_del = count_net_logic_lines(patch) if patch else (int(f.get("additions") or 0), int(f.get("deletions") or 0))
        if net_add == 0 and net_del == 0:
            continue
        core_files.append(CoreFileChange(fname, f.get("status") or "modified", net_add, net_del))
        total_add += net_add
        total_del += net_del
    return core_files, total_add, total_del, compare_url


def load_state(path: Path) -> dict[str, Any]:
    if not path.exists():
        return {"seen_commits": {}, "policy_cache": {}, "seen_releases": {}}
    try:
        data = json.loads(path.read_text(encoding="utf-8"))
        for k in ("seen_commits", "policy_cache", "seen_releases"):
            data.setdefault(k, {})
        return data
    except Exception:
        return {"seen_commits": {}, "policy_cache": {}, "seen_releases": {}}


def save_state(path: Path, state: dict[str, Any]) -> None:
    cutoff = datetime.now(timezone.utc) - timedelta(days=7)
    pruned = {}
    for k, v in state.get("policy_cache", {}).items():
        try:
            if datetime.fromisoformat(v.get("checked_at", "")) >= cutoff:
                pruned[k] = v
        except Exception:
            continue
    state["policy_cache"] = pruned
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(state, indent=2, ensure_ascii=False), encoding="utf-8")


def get_cached_policy(state: dict[str, Any], owner_repo: str) -> PolicyVerdict | None:
    entry = state.get("policy_cache", {}).get(owner_repo)
    if not entry:
        return None
    try:
        checked_at = datetime.fromisoformat(entry["checked_at"])
    except Exception:
        return None
    ttl_hours = 24 if entry.get("eligible") else 6
    if datetime.now(timezone.utc) - checked_at > timedelta(hours=ttl_hours):
        return None
    return PolicyVerdict(
        eligible=bool(entry["eligible"]),
        reason=entry.get("reason", ""),
        policy_url=entry.get("policy_url", ""),
        bounty_snippet=entry.get("bounty_snippet", ""),
        direct_channels=list(entry.get("direct_channels") or []),
        pvr_url=entry.get("pvr_url", ""),
        checked_at=entry["checked_at"],
    )


def set_cached_policy(state: dict[str, Any], owner_repo: str, verdict: PolicyVerdict) -> None:
    state.setdefault("policy_cache", {})[owner_repo] = {
        "eligible": verdict.eligible,
        "reason": verdict.reason,
        "policy_url": verdict.policy_url,
        "bounty_snippet": verdict.bounty_snippet,
        "direct_channels": verdict.direct_channels,
        "pvr_url": verdict.pvr_url,
        "checked_at": verdict.checked_at,
    }


def build_email_subject_and_body(alert: RadarAlert) -> tuple[str, str]:
    short_sha = alert.head_sha[:7]
    tag_prefix = f"RELEASE {alert.release_tag}" if alert.is_release else "COMMIT"
    subject = f"[RADAR-HEDEF] {alert.full_name} ({short_sha}) - {tag_prefix}"

    file_lines = "\n".join(
        f"• {'[YENI] ' if f.status == 'added' else ''}{f.filename} (+{f.net_added}/-{f.net_deleted} net)"
        for f in alert.core_files[:20]
    )
    channels_block = "\n".join(f"• {c}" for c in alert.policy.direct_channels)
    focus_str = ", ".join(alert.focus_tags) if alert.focus_tags else "çekirdek mantık"
    summary_files = ", ".join(f.filename for f in alert.core_files[:8])

    body = f"""⚙️ [WEB3 ÇEKİRDEK GÜNCELLEMESİ - {tag_prefix}] {alert.full_name}
Kaynak: Doğrudan Bug Bounty ({alert.language or 'Web3'}) · GitHub
💰 Doğrulanan Ödül İfadesi: {alert.policy.bounty_snippet}
🛡️ Platform Filtresi: Üçüncü taraf bounty/yarışma platformu YOK (Doğrudan kanal doğrulandı)
📊 Repo: ⭐ {alert.stars} | Açık Issue: {alert.open_issues}

Commit: {short_sha} ({alert.commit_date}) - {alert.commit_message.splitlines()[0][:140]}
Gerçek mantık farkı: +{alert.total_net_added} / -{alert.total_net_deleted} satır (yorum/test/doküman hariç)
Odak: {focus_str}

Değişen Protokol Çekirdek Dosyaları:
{file_lines}

🔗 Diff / Kod: {alert.compare_url}
🛡️ GitHub PVR: {alert.policy.pvr_url}
🎯 Güvenlik Politikası / Kapsam: {alert.policy.policy_url}
📩 Doğrudan Bildirim Kanalları:
{channels_block}

Kopyalanabilir Hedef Özeti:
Program: {alert.full_name} (Doğrudan Bug Bounty)
Repo: {alert.repo_url}
Dal: {alert.default_branch}
Commit SHA: {alert.head_sha}
Ödül Kanıtı: {alert.policy.bounty_snippet}
Değişen Dosyalar: {summary_files}
Kapsam/İletişim: {alert.policy.policy_url}
"""
    return subject, body


def send_gmail_alert(gmail_user: str, gmail_app_password: str, notify_email: str, alert: RadarAlert, dry_run: bool = False) -> None:
    subject, body = build_email_subject_and_body(alert)
    if dry_run:
        logging.info("[DRY-RUN] Eşleşen hedef bulundu (public log koruması nedeniyle detay gizlendi).")
        return

    msg = EmailMessage()
    msg["From"] = gmail_user
    msg["To"] = notify_email
    msg["Subject"] = subject
    msg.set_content(body)

    context = ssl.create_default_context()
    with smtplib.SMTP_SSL("smtp.gmail.com", 465, context=context, timeout=20) as smtp:
        smtp.login(gmail_user, gmail_app_password)
        smtp.send_message(msg)


def discover_candidate_repos(gh: GitHubClient, lookback_minutes: int, watchlist: list[str]) -> list[dict[str, Any]]:
    since_str = (datetime.now(timezone.utc) - timedelta(minutes=lookback_minutes)).strftime("%Y-%m-%dT%H:%M:%SZ")
    repos_by_name: dict[str, dict[str, Any]] = {}

    for slug in watchlist:
        slug = slug.strip()
        if "/" in slug:
            info = gh.get_json(f"/repos/{slug}")
            if isinstance(info, dict) and info.get("full_name"):
                repos_by_name[info["full_name"]] = info

    for q_tpl in SEARCH_QUERIES:
        if gh.remaining is not None and gh.remaining < 40:
            break
        res = gh.get_json("/search/repositories", params={"q": q_tpl.format(since=since_str), "sort": "updated", "order": "desc", "per_page": 25})
        if not isinstance(res, dict):
            continue
        for item in res.get("items") or []:
            full_name = item.get("full_name")
            if full_name and not item.get("archived") and not item.get("fork") and is_web3_repo(item):
                repos_by_name.setdefault(full_name, item)
        time.sleep(0.35)

    return list(repos_by_name.values())


def run_radar(dry_run: bool = False) -> int:
    token = os.getenv("GH_RADAR_TOKEN") or os.getenv("GITHUB_TOKEN") or ""
    gmail_user = os.getenv("GMAIL_USER", "").strip()
    gmail_app_password = os.getenv("GMAIL_APP_PASSWORD", "").strip()
    notify_email = os.getenv("NOTIFY_EMAIL", "").strip() or gmail_user
    lookback_minutes = int(os.getenv("LOOKBACK_MINUTES", "20"))
    min_net_lines = int(os.getenv("MIN_NET_LOGIC_LINES", "5"))
    max_emails = int(os.getenv("MAX_EMAILS_PER_RUN", "5"))
    state_path = Path(os.getenv("STATE_FILE", "radar_state.json"))
    watchlist = [r.strip() for r in os.getenv("WATCHLIST_REPOS", "").split(",") if r.strip()]

    if not dry_run and (not gmail_user or not gmail_app_password):
        logging.error("GMAIL_USER ve GMAIL_APP_PASSWORD eksik.")
        return 2

    gh = GitHubClient(token=token)
    state = load_state(state_path)
    candidates = discover_candidate_repos(gh, lookback_minutes, watchlist)

    sent_count = 0
    for repo in candidates:
        if sent_count >= max_emails or (gh.remaining is not None and gh.remaining < 20):
            break

        full_name = repo["full_name"]
        default_branch = repo.get("default_branch") or "main"

        policy = get_cached_policy(state, full_name)
        if policy is None:
            policy = fetch_and_evaluate_policy(gh, full_name)
            set_cached_policy(state, full_name, policy)
        if not policy.eligible:
            continue

        commits = gh.get_json(f"/repos/{full_name}/commits", params={"sha": default_branch, "per_page": 2})
        if not isinstance(commits, list) or not commits:
            continue

        head = commits[0]
        head_sha = head.get("sha") or ""
        if not head_sha or state["seen_commits"].get(full_name) == head_sha:
            continue

        commit_info = head.get("commit") or {}
        commit_msg = commit_info.get("message") or ""
        commit_date = (commit_info.get("committer") or {}).get("date") or ""

        if commit_date:
            try:
                cdt = datetime.fromisoformat(commit_date.replace("Z", "+00:00"))
                if datetime.now(timezone.utc) - cdt > timedelta(minutes=max(lookback_minutes, 60)):
                    state["seen_commits"][full_name] = head_sha
                    continue
            except Exception:
                pass

        base_sha = state["seen_commits"].get(full_name) or (commits[1].get("sha") if len(commits) > 1 else None)
        core_files, net_add, net_del, compare_url = analyze_commit_diff(gh, full_name, base_sha, head_sha)
        state["seen_commits"][full_name] = head_sha

        if not core_files or (net_add + net_del) < min_net_lines:
            continue

        is_release = False
        release_tag = ""
        latest_rel = gh.get_json(f"/repos/{full_name}/releases/latest")
        if isinstance(latest_rel, dict) and latest_rel.get("tag_name"):
            rel_tag = latest_rel["tag_name"]
            if state["seen_releases"].get(full_name) != rel_tag:
                try:
                    rdt = datetime.fromisoformat((latest_rel.get("published_at") or "").replace("Z", "+00:00"))
                    if datetime.now(timezone.utc) - rdt <= timedelta(minutes=max(lookback_minutes, 60)):
                        is_release = True
                        release_tag = rel_tag
                        state["seen_releases"][full_name] = rel_tag
                except Exception:
                    pass

        alert = RadarAlert(
            full_name=full_name,
            repo_url=repo.get("html_url") or f"https://github.com/{full_name}",
            default_branch=default_branch,
            head_sha=head_sha,
            base_sha=base_sha or "",
            commit_message=commit_msg,
            commit_date=commit_date,
            compare_url=compare_url,
            language=repo.get("language") or "",
            stars=int(repo.get("stargazers_count") or 0),
            open_issues=int(repo.get("open_issues_count") or 0),
            total_net_added=net_add,
            total_net_deleted=net_del,
            core_files=core_files,
            focus_tags=extract_focus_tags(core_files, commit_msg),
            policy=policy,
            is_release=is_release,
            release_tag=release_tag,
        )

        send_gmail_alert(gmail_user, gmail_app_password, notify_email, alert, dry_run=dry_run)
        sent_count += 1

    save_state(state_path, state)
    logging.info("Tarama tamamlandı. Aday: %d | Gönderilen: %d", len(candidates), sent_count)
    return 0


def main() -> int:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s")
    parser = argparse.ArgumentParser()
    parser.add_argument("--dry-run", action="store_true")
    args = parser.parse_args()
    return run_radar(dry_run=args.dry_run)


if __name__ == "__main__":
    sys.exit(main())
