import email
import re


def analyze_email(path: str) -> dict:
    findings = []
    score = 0

    try:
        with open(path, "rb") as f:
            msg = email.message_from_bytes(f.read())
    except FileNotFoundError:
        return {"type": "email", "target": path, "score": 0,
                "findings": [f"File not found: {path}"], "virustotal": None}

    from_header = msg.get("From", "")
    reply_to = msg.get("Reply-To", "")
    subject = msg.get("Subject", "")
    received_spf = msg.get("Received-SPF", "")
    auth_results = msg.get("Authentication-Results", "")

    # SPF check
    if "fail" in received_spf.lower():
        findings.append("SPF check failed")
        score += 30
    elif not received_spf:
        findings.append("No SPF header found")
        score += 10

    # DKIM/DMARC
    if "dkim=fail" in auth_results.lower():
        findings.append("DKIM signature failed")
        score += 25
    if "dmarc=fail" in auth_results.lower():
        findings.append("DMARC check failed")
        score += 25

    # Reply-To mismatch
    if reply_to and reply_to != from_header:
        from_domain = re.search(r"@([\w.]+)", from_header)
        reply_domain = re.search(r"@([\w.]+)", reply_to)
        if from_domain and reply_domain and from_domain.group(1) != reply_domain.group(1):
            findings.append(f"Reply-To domain mismatch: {reply_domain.group(1)} vs {from_domain.group(1)}")
            score += 30

    # Urgency keywords in subject
    urgency = ["urgent", "immediately", "suspended", "verify", "confirm", "account", "limited", "action required"]
    subject_lower = subject.lower()
    matched = [w for w in urgency if w in subject_lower]
    if matched:
        findings.append(f"Urgency keywords in subject: {', '.join(matched)}")
        score += 15

    # Suspicious links in body
    urls = []
    for part in msg.walk():
        if part.get_content_type() in ("text/html", "text/plain"):
            try:
                body = part.get_payload(decode=True).decode("utf-8", errors="ignore")
                urls = re.findall(r"https?://[^\s\"'>]+", body)
            except Exception:
                pass

    if urls:
        from modules.url_analyzer import _find_lookalike
        import tldextract
        for url in urls[:5]:
            ext = tldextract.extract(url)
            lookalike = _find_lookalike(ext.registered_domain)
            if lookalike:
                findings.append(f"Suspicious link: {url[:60]}...")
                score += 20
                break

    return {
        "type": "email",
        "target": path,
        "score": min(score, 100),
        "findings": findings,
        "virustotal": None,
    }
