import re
import math
import tldextract
from modules.virustotal import check_url

SUSPICIOUS_TLDS = {".xyz", ".tk", ".ml", ".ga", ".cf", ".gq", ".pw", ".top", ".click", ".loan"}
URL_SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "goo.gl", "ow.ly", "is.gd", "buff.ly", "adf.ly"}
LOOKALIKE_BRANDS = ["paypal", "amazon", "google", "microsoft", "apple", "facebook", "netflix",
                    "instagram", "linkedin", "twitter", "bank", "secure", "login", "account"]


def _entropy(s: str) -> float:
    if not s:
        return 0.0
    freq = {c: s.count(c) / len(s) for c in set(s)}
    return -sum(p * math.log2(p) for p in freq.values())


def _find_lookalike(domain: str) -> str | None:
    domain_lower = domain.lower()
    for brand in LOOKALIKE_BRANDS:
        if brand in domain_lower and domain_lower != brand:
            # Check for leet substitutions
            leet = domain_lower.replace("0", "o").replace("1", "l").replace("3", "e").replace("@", "a")
            if brand in leet and brand not in domain_lower:
                return f"Leet lookalike: '{domain}' mimics '{brand}'"
            if brand in domain_lower and domain_lower != brand + ".com":
                return f"Brand keyword abuse: '{brand}' in '{domain}'"
    return None


def analyze_url(url: str) -> dict:
    findings = []
    score = 0

    extracted = tldextract.extract(url)
    domain = extracted.registered_domain
    suffix = "." + extracted.suffix if extracted.suffix else ""
    subdomain = extracted.subdomain

    # IP-based URL
    if re.match(r"^\d{1,3}(\.\d{1,3}){3}", extracted.domain):
        findings.append("IP address used instead of domain")
        score += 30

    # Suspicious TLD
    if suffix in SUSPICIOUS_TLDS:
        findings.append(f"Suspicious TLD: {suffix}")
        score += 20

    # URL shortener
    if domain in URL_SHORTENERS:
        findings.append(f"URL shortener detected: {domain}")
        score += 15

    # Lookalike domain
    lookalike = _find_lookalike(domain)
    if lookalike:
        findings.append(lookalike)
        score += 30

    # Excessive subdomains
    if subdomain and subdomain.count(".") >= 2:
        findings.append(f"Excessive subdomain depth: {subdomain}")
        score += 10

    # High entropy domain (random-looking)
    ent = _entropy(extracted.domain)
    if ent > 3.8:
        findings.append(f"High entropy domain (looks random): {ent:.2f} bits")
        score += 15

    # HTTP (not HTTPS)
    if url.startswith("http://"):
        findings.append("No HTTPS")
        score += 10

    # Long URL
    if len(url) > 100:
        findings.append(f"Unusually long URL ({len(url)} chars)")
        score += 5

    # VirusTotal
    vt = check_url(url)

    return {
        "type": "url",
        "target": url,
        "score": min(score, 100),
        "findings": findings,
        "virustotal": vt,
    }
