import os
import base64
import requests
from dotenv import load_dotenv

load_dotenv()

VT_BASE = "https://www.virustotal.com/api/v3"


def check_url(url: str) -> dict:
    api_key = os.getenv("VIRUSTOTAL_API_KEY")
    if not api_key:
        return {"error": "VIRUSTOTAL_API_KEY not set in .env"}

    headers = {"x-apikey": api_key}
    url_id = base64.urlsafe_b64encode(url.encode()).decode().rstrip("=")

    try:
        resp = requests.get(f"{VT_BASE}/urls/{url_id}", headers=headers, timeout=10)
        if resp.status_code == 404:
            # Submit URL for analysis first
            post = requests.post(f"{VT_BASE}/urls", headers=headers,
                                 data={"url": url}, timeout=10)
            post.raise_for_status()
            return {"info": "URL submitted for analysis — check again in a few minutes"}

        resp.raise_for_status()
        stats = resp.json()["data"]["attributes"]["last_analysis_stats"]
        return {
            "malicious": stats.get("malicious", 0),
            "suspicious": stats.get("suspicious", 0),
            "harmless": stats.get("harmless", 0),
            "total": sum(stats.values()),
        }
    except requests.RequestException as e:
        return {"error": str(e)}
