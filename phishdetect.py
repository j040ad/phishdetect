#!/usr/bin/env python3
import argparse
import json
import sys
from colorama import Fore, Style, init

init(autoreset=True)

BANNER = f"""{Fore.RED}
  ____  _     _     _     ____       _            _
 |  _ \\| |__ (_)___| |__ |  _ \\  ___| |_ ___  ___| |_
 | |_) | '_ \\| / __| '_ \\| | | |/ _ \\ __/ _ \\/ __| __|
 |  __/| | | | \\__ \\ | | | |_| |  __/ ||  __/ (__| |_
 |_|   |_| |_|_|___/_| |_|____/ \\___|\\__\\___|\\___|\\__|
{Style.RESET_ALL}  Phishing Analyzer — by {Fore.GREEN}j040ad{Style.RESET_ALL}
"""


def parse_args():
    parser = argparse.ArgumentParser(description="PhishDetect — Phishing URL and email analyzer")
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--url", help="URL to analyze")
    group.add_argument("--email", help="Path to .eml email file")
    parser.add_argument("--json", action="store_true", help="Output as JSON")
    return parser.parse_args()


def print_result(result: dict, as_json: bool):
    if as_json:
        print(json.dumps(result, indent=2))
        return

    score = result["score"]
    if score >= 70:
        color = Fore.RED
        label = "HIGH RISK"
    elif score >= 40:
        color = Fore.YELLOW
        label = "MODERATE"
    else:
        color = Fore.GREEN
        label = "LOW RISK"

    print(f"\nTarget:     {result['target']}")
    print(f"Risk Score: {color}{score}/100 — {label}{Style.RESET_ALL}")
    print(f"Type:       {result['type']}\n")

    if result["findings"]:
        print("Findings:")
        for f in result["findings"]:
            print(f"  {Fore.YELLOW}[!]{Style.RESET_ALL} {f}")
    else:
        print(f"  {Fore.GREEN}[+]{Style.RESET_ALL} No suspicious indicators found.")

    if result.get("virustotal"):
        vt = result["virustotal"]
        if "error" in vt:
            print(f"\n  VirusTotal: {Fore.RED}{vt['error']}{Style.RESET_ALL}")
        else:
            flagged = vt["malicious"] + vt["suspicious"]
            print(f"\n  VirusTotal: {flagged}/{vt['total']} engines flagged")


def main():
    print(BANNER)
    args = parse_args()

    if args.url:
        from modules.url_analyzer import analyze_url
        result = analyze_url(args.url)
    else:
        from modules.email_analyzer import analyze_email
        result = analyze_email(args.email)

    print_result(result, args.json)


if __name__ == "__main__":
    main()
