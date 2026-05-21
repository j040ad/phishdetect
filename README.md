# PhishDetect

Analyze URLs and emails for phishing indicators using heuristics and VirusTotal API.

## Features

- URL analysis: suspicious TLDs, lookalike domains, URL shorteners, IP-based URLs, entropy
- Email header analysis: SPF/DKIM/DMARC, reply-to mismatch, spoofed display names
- VirusTotal API integration for URL reputation
- Risk score with detailed breakdown
- JSON output support

## Installation

```bash
git clone https://github.com/j040ad/phishdetect.git
cd phishdetect
pip3 install -r requirements.txt
cp .env.example .env  # add your VirusTotal API key
```

## Usage

```bash
# Analyze a URL
python3 phishdetect.py --url "http://paypa1-secure.xyz/login"

# Analyze an email file (.eml)
python3 phishdetect.py --email suspicious.eml

# JSON output
python3 phishdetect.py --url "http://example.com" --json
```

## Example Output

```
[!] Risk Score: 78/100 — HIGH RISK
    [+] Suspicious TLD: .xyz
    [+] Lookalike domain detected: paypa1 ~ paypal
    [+] URL shortener detected
    [+] VirusTotal: 12/90 engines flagged
```

## Configuration

```env
VIRUSTOTAL_API_KEY=your_key_here
```

Get a free VirusTotal API key at https://www.virustotal.com

---

> By [j040ad](https://github.com/j040ad)
