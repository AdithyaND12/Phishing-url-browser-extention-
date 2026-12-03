"""URL normalization, lexical/brand/TLD feature extraction, and plain-English explanations."""

import ipaddress
import math
import re
from dataclasses import dataclass
from typing import Any
from urllib.parse import urlparse, urlsplit

SUSPICIOUS_KEYWORDS = (
    "login",
    "signin",
    "verify",
    "account",
    "update",
    "secure",
    "banking",
    "confirm",
    "password",
    "credential",
    "wallet",
    "paypal",
    "apple",
    "microsoft",
    "amazon",
    "support",
    "auth",
    "recover",
    "suspend",
    "webscr",
)

HIGH_RISK_TLDS = frozenset(
    {
        "xyz",
        "top",
        "gq",
        "tk",
        "ml",
        "cf",
        "ga",
        "ru",
        "icu",
        "buzz",
        "click",
        "work",
        "support",
        "cam",
        "loan",
        "surf",
        "quest",
        "cfd",
        "sbs",
        "rest",
        "zip",
        "mov",
    }
)

TOP_BRANDS: dict[str, set[str]] = {
    "paypal": {"paypal.com"},
    "microsoft": {"microsoft.com", "live.com", "outlook.com", "office.com", "azure.com"},
    "google": {"google.com", "gmail.com", "accounts.google.com", "youtube.com"},
    "apple": {"apple.com", "icloud.com"},
    "amazon": {"amazon.com", "amazon.co.uk", "amazon.in", "aws.amazon.com"},
    "netflix": {"netflix.com"},
    "facebook": {"facebook.com", "fb.com"},
    "instagram": {"instagram.com"},
    "linkedin": {"linkedin.com"},
    "chase": {"chase.com"},
    "wellsfargo": {"wellsfargo.com"},
    "bankofamerica": {"bankofamerica.com"},
    "citibank": {"citi.com", "citibank.com"},
    "dropbox": {"dropbox.com"},
    "adobe": {"adobe.com"},
    "docusign": {"docusign.com", "docusign.net"},
    "github": {"github.com"},
    "slack": {"slack.com"},
    "zoom": {"zoom.us"},
    "okta": {"okta.com"},
    "coinbase": {"coinbase.com"},
    "binance": {"binance.com"},
    "ebay": {"ebay.com"},
    "walmart": {"walmart.com"},
    "fedex": {"fedex.com"},
    "dhl": {"dhl.com"},
    "ups": {"ups.com"},
}

IP_HOST_RE = re.compile(r"^\d{1,3}(?:\.\d{1,3}){3}$")
DOMAIN_LABEL_RE = re.compile(r"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$")


def validate_url(raw_url: str) -> None:
    """Reject malformed or non-web URLs before they are stored or classified."""
    if not isinstance(raw_url, str):
        raise ValueError("URL must be text.")
    value = raw_url.strip()
    if not value or len(value) > 2048:
        raise ValueError("URL must contain between 1 and 2048 characters.")
    if any(ord(char) < 32 or char.isspace() for char in value):
        raise ValueError("URL cannot contain whitespace or control characters.")

    candidate = value if "://" in value else f"http://{value}"
    try:
        parsed = urlsplit(candidate)
        hostname = parsed.hostname
        _ = parsed.port
    except ValueError as exc:
        raise ValueError("URL has an invalid host or port.") from exc
    if parsed.scheme.lower() not in {"http", "https"} or not hostname:
        raise ValueError("Only absolute HTTP and HTTPS URLs are accepted.")

    host = hostname.rstrip(".").lower()
    try:
        ipaddress.ip_address(host)
        return
    except ValueError:
        pass
    try:
        ascii_host = host.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise ValueError("URL contains an invalid domain name.") from exc
    if len(ascii_host) > 253 or not all(DOMAIN_LABEL_RE.fullmatch(label) for label in ascii_host.split(".")):
        raise ValueError("URL contains an invalid domain name.")
    if "." not in ascii_host:
        raise ValueError("URL must use a fully qualified domain name or an IP address.")


def levenshtein_distance(a: str, b: str) -> int:
    """Compute Levenshtein edit distance between two strings."""
    if a == b:
        return 0
    if len(a) < len(b):
        a, b = b, a
    if not b:
        return len(a)
    prev = list(range(len(b) + 1))
    for i, ca in enumerate(a, start=1):
        curr = [i]
        for j, cb in enumerate(b, start=1):
            cost = 0 if ca == cb else 1
            curr.append(min(curr[j - 1] + 1, prev[j] + 1, prev[j - 1] + cost))
        prev = curr
    return prev[-1]


def normalize_url(raw_url: str) -> tuple[str, str]:
    """Return (normalized_url, domain) for a raw URL string."""
    validate_url(raw_url)
    url = raw_url.strip()
    if "://" not in url:
        url = f"http://{url}"
    parsed = urlparse(url)
    scheme = (parsed.scheme or "http").lower()
    raw_host = parsed.hostname or ""
    try:
        host = ipaddress.ip_address(raw_host).compressed
    except ValueError:
        host = raw_host.rstrip(".").encode("idna").decode("ascii").lower()
    if ":" in host:
        host = f"[{host}]"
    port = parsed.port
    if port == (80 if scheme == "http" else 443):
        port = None
    userinfo = f"{parsed.netloc.rsplit('@', 1)[0]}@" if "@" in parsed.netloc else ""
    netloc = f"{userinfo}{host}{f':{port}' if port is not None else ''}"
    path = parsed.path or "/"
    query = f"?{parsed.query}" if parsed.query else ""
    normalized = f"{scheme}://{netloc}{path}{query}"
    domain = host.strip("[]")
    return normalized, domain


def normalize_list_pattern(raw_pattern: str) -> str:
    """Canonicalize a list rule, accepting either a domain or a full HTTP(S) URL."""
    value = raw_pattern.strip()
    if "://" in value:
        validate_url(value)
        return normalize_url(value)[0]

    candidate = f"http://{value}"
    validate_url(candidate)
    parsed = urlsplit(candidate)
    if (
        parsed.path not in ("", "/")
        or parsed.query
        or parsed.fragment
        or parsed.username
        or parsed.password
        or parsed.port is not None
    ):
        raise ValueError("List entries must be a domain or a full HTTP(S) URL.")
    return normalize_url(candidate)[1]


def _shannon_entropy(text: str) -> float:
    """Compute character-level Shannon entropy of a string."""
    if not text:
        return 0.0
    counts: dict[str, int] = {}
    for ch in text:
        counts[ch] = counts.get(ch, 0) + 1
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _extract_tld_and_sld(domain: str) -> tuple[str, str, int]:
    """Return (tld, second_level_label, subdomain_count)."""
    parts = [p for p in domain.split(".") if p]
    if len(parts) < 2:
        return "", domain, 0
    tld = parts[-1]
    sld = parts[-2]
    subdomain_count = max(0, len(parts) - 2)
    return tld, sld, subdomain_count


def _detect_brand_lookalike(domain: str, full_url: str) -> tuple[int, float, str | None]:
    """Return (min_edit_distance, is_lookalike_flag, matched_brand)."""
    if not domain:
        return 99, 0.0, None

    _, sld, _ = _extract_tld_and_sld(domain)
    # Check full SLD as well as hyphen-separated tokens (e.g. "paypa1-security" -> "paypa1")
    sld_tokens = [sld] + [tok for tok in sld.split("-") if len(tok) >= 4]
    lowered_url = full_url.lower()

    best_dist = 99
    best_brand: str | None = None
    is_lookalike = 0.0

    for brand, official_domains in TOP_BRANDS.items():
        is_official = any(domain == od or domain.endswith(f".{od}") for od in official_domains)
        if is_official:
            continue

        # Check brand appearing inside subdomain or path on an unofficial domain
        if brand in lowered_url:
            return 0, 1.0, brand

        # Check edit distance on second-level domain and its hyphenated tokens
        for raw_tok in sld_tokens:
            tok_norm = raw_tok.replace("0", "o").replace("1", "l").replace("3", "e").replace("5", "s")
            for candidate in (raw_tok, tok_norm):
                if abs(len(candidate) - len(brand)) <= 2:
                    dist = levenshtein_distance(raw_tok, brand) if candidate == tok_norm and raw_tok != tok_norm else levenshtein_distance(candidate, brand)
                    if 0 <= dist <= 2 and dist < best_dist:
                        best_dist = dist
                        best_brand = brand
                        is_lookalike = 1.0

    return best_dist, is_lookalike, best_brand


@dataclass
class URLAnalysis:
    normalized_url: str
    domain: str
    tld: str
    features: list[float]
    matched_brand: str | None
    brand_edit_dist: int
    matched_keywords: list[str]
    is_suspicious_tld: bool
    has_ip: bool
    has_punycode: bool
    has_at: bool
    is_https: bool
    subdomain_count: int
    entropy: float


def analyze_url(url: str) -> URLAnalysis:
    """Extract all numeric features and human-readable metadata from a URL."""
    normalized, domain = normalize_url(url)
    parsed = urlparse(normalized)
    path = parsed.path or ""
    query = parsed.query or ""
    tld, _, subdomain_count = _extract_tld_and_sld(domain)

    url_len = len(normalized)
    domain_len = len(domain)
    path_len = len(path)
    query_len = len(query)
    num_digits = sum(ch.isdigit() for ch in normalized)
    num_dots = domain.count(".")
    num_hyphens = normalized.count("-")
    num_underscores = normalized.count("_")
    num_slashes = path.count("/")
    num_params = query.count("&") + (1 if query else 0)
    has_at = "@" in parsed.netloc
    has_ip = bool(IP_HOST_RE.match(domain))
    is_https = parsed.scheme == "https"
    has_punycode = "xn--" in domain
    is_suspicious_tld = tld in HIGH_RISK_TLDS

    lowered = normalized.lower()
    matched_keywords = [kw for kw in SUSPICIOUS_KEYWORDS if kw in lowered]
    suspicious_kw_count = float(len(matched_keywords))
    digit_ratio = num_digits / max(url_len, 1)
    entropy = _shannon_entropy(normalized)

    brand_dist, is_brand_lookalike, matched_brand = _detect_brand_lookalike(domain, normalized)
    capped_brand_dist = float(min(brand_dist, 10))

    features = [
        float(url_len),
        float(domain_len),
        float(path_len),
        float(query_len),
        float(num_digits),
        float(num_dots),
        float(num_hyphens),
        float(num_underscores),
        float(num_slashes),
        float(num_params),
        1.0 if has_at else 0.0,
        1.0 if has_ip else 0.0,
        1.0 if is_https else 0.0,
        1.0 if has_punycode else 0.0,
        suspicious_kw_count,
        digit_ratio,
        entropy,
        float(subdomain_count),
        1.0 if is_suspicious_tld else 0.0,
        is_brand_lookalike,
        capped_brand_dist,
    ]

    return URLAnalysis(
        normalized_url=normalized,
        domain=domain,
        tld=tld,
        features=features,
        matched_brand=matched_brand,
        brand_edit_dist=brand_dist,
        matched_keywords=matched_keywords,
        is_suspicious_tld=is_suspicious_tld,
        has_ip=has_ip,
        has_punycode=has_punycode,
        has_at=has_at,
        is_https=is_https,
        subdomain_count=subdomain_count,
        entropy=entropy,
    )


def extract_lexical_features(url: str) -> list[float]:
    """Extract numeric lexical/brand/TLD features from a URL."""
    return analyze_url(url).features


LEXICAL_FEATURE_NAMES = [
    "url_len",
    "domain_len",
    "path_len",
    "query_len",
    "num_digits",
    "num_dots",
    "num_hyphens",
    "num_underscores",
    "num_slashes",
    "num_params",
    "has_at",
    "has_ip",
    "is_https",
    "has_punycode",
    "suspicious_kw_count",
    "digit_ratio",
    "entropy",
    "subdomain_count",
    "is_suspicious_tld",
    "is_brand_lookalike",
    "brand_edit_dist",
]


class LexicalFeatureExtractor:
    """Scikit-learn compatible transformer for URL lexical, brand, and TLD features."""

    def fit(self, X: Any, y: Any = None) -> "LexicalFeatureExtractor":
        return self

    def transform(self, X: Any) -> list[list[float]]:
        return [extract_lexical_features(url) for url in X]


def explain_url_verdict(
    analysis: URLAnalysis,
    verdict: str,
    score: float,
    decision_source: str,
    list_source: str | None = None,
) -> list[str]:
    """Generate plain-English sentences explaining why a URL received its verdict."""
    if decision_source == "blocklist":
        src = f" ({list_source})" if list_source else ""
        return [f"This link is on your organization's blocklist{src}."]
    if decision_source == "allowlist":
        src = f" ({list_source})" if list_source else ""
        return [f"This domain is on your organization's allowlist{src}."]

    reasons: list[str] = []

    if analysis.matched_brand:
        if analysis.brand_edit_dist == 0:
            reasons.append(
                f"The link mentions '{analysis.matched_brand}' on an unofficial domain ({analysis.domain}), a common brand-impersonation tactic."
            )
        else:
            reasons.append(
                f"The domain '{analysis.domain}' looks like a misspelled version of '{analysis.matched_brand}' ({analysis.brand_edit_dist} character(s) off)."
            )

    if analysis.has_ip:
        reasons.append("The link uses a raw IP address instead of a normal website name.")

    if analysis.has_punycode:
        reasons.append("The domain uses encoded international characters (punycode), which can disguise lookalike names.")

    if analysis.has_at:
        reasons.append("The link contains an '@' symbol in the address, which can hide the real destination.")

    if analysis.is_suspicious_tld:
        reasons.append(f"It uses a high-risk top-level domain (.{analysis.tld}) frequently abused in phishing.")

    if analysis.matched_keywords:
        shown = ", ".join(analysis.matched_keywords[:4])
        reasons.append(f"The link contains sensitive account or login words ({shown}).")

    if not analysis.is_https:
        reasons.append("The site does not use HTTPS encryption.")

    if analysis.subdomain_count >= 3:
        reasons.append(f"The address has an unusually deep subdomain structure ({analysis.subdomain_count} subdomains).")

    if len(analysis.normalized_url) >= 75:
        reasons.append(f"The web address is unusually long ({len(analysis.normalized_url)} characters).")

    if analysis.entropy >= 4.4:
        reasons.append("The link contains a high mix of random-looking characters.")

    if not reasons:
        if verdict == "benign":
            reasons.append("No common phishing patterns (lookalike brands, suspicious keywords, or risky domain traits) were detected.")
        else:
            reasons.append(f"The URL character structure closely matches known phishing patterns (risk score {round(score * 100)}%).")

    return reasons


def compute_lexical_contributions(pipeline: Any, url: str, base_prob: float) -> dict[str, float]:
    """Estimate per-feature impact on phishing probability via fast neutral-baseline ablation."""
    try:
        features_union = pipeline.named_steps["features"]
        lexical_pipe = dict(features_union.transformer_list)["lexical"]
        scaler = lexical_pipe.named_steps["scale"]
        baseline_lex = scaler.mean_.tolist()
    except Exception:
        return {}

    analysis = analyze_url(url)
    orig_lex = analysis.features

    # Build a single batch of ablated lexical vectors + original char_svd vector
    try:
        full_vec = pipeline.named_steps["features"].transform([url])
        if hasattr(full_vec, "toarray"):
            full_vec = full_vec.toarray()
        n_lex = len(orig_lex)
        lex_scaled_base = scaler.transform([baseline_lex])[0]
        batch = []
        for idx in range(n_lex):
            row = full_vec[0].copy()
            row[idx] = lex_scaled_base[idx]
            batch.append(row)
        import numpy as np

        clf = pipeline.named_steps["clf"]
        ablated_probs = clf.predict_proba(np.vstack(batch))[:, 1]
        contributions = {
            name: round(float(base_prob - ablated_probs[i]), 4)
            for i, name in enumerate(LEXICAL_FEATURE_NAMES)
        }
        return dict(sorted(contributions.items(), key=lambda kv: abs(kv[1]), reverse=True))
    except Exception:
        return {}
