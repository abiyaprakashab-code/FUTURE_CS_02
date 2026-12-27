#!/usr/bin/env python3
"""Explainable, offline phishing indicator checker. Does not open links."""
import argparse, json, re
from email import policy
from email.parser import BytesParser
from pathlib import Path
from urllib.parse import urlparse
from bs4 import BeautifulSoup

URGENCY = ["urgent", "immediately", "within 24 hours", "account suspended", "verify now", "final warning"]
SENSITIVE = ["password", "login", "bank account", "credit card", "one-time password", "otp", "payment"]
SHORTENERS = {"bit.ly", "tinyurl.com", "t.co", "is.gd", "cutt.ly", "rb.gy"}

def analyze(text, sender=""):
    points, reasons = 0, []
    low = text.lower()
    def flag(condition, score, reason):
        nonlocal points
        if condition:
            points += score
            reasons.append(reason)
    flag(any(x in low for x in URGENCY), 2, "Urgency or threat language detected.")
    flag(any(x in low for x in SENSITIVE), 2, "Message mentions credentials, financial data, or OTPs.")
    urls = re.findall(r'https?://[^\s<>"\']+', text, flags=re.I)
    short = [u for u in urls if urlparse(u).hostname and urlparse(u).hostname.lower() in SHORTENERS]
    flag(bool(short), 2, "URL shortener detected; destination is obscured.")
    flag(len(urls) >= 3, 1, "Multiple links are present.")
    flag(bool(re.search(r'(?i)(gift card|wire transfer|crypto wallet|claim your prize)', text)), 2,
         "Common payment or prize-scam wording detected.")
    sender_domain = sender.rsplit("@", 1)[-1].strip(" >") if "@" in sender else ""
    link_domains = {urlparse(u).hostname.lower() for u in urls if urlparse(u).hostname}
    if sender_domain and link_domains and not any(d == sender_domain or d.endswith("." + sender_domain) for d in link_domains):
        flag(True, 1, "Link domain differs from the sender domain; this may be legitimate but deserves review.")
    if points >= 5:
        label = "Phishing"
    elif points >= 2:
        label = "Suspicious"
    else:
        label = "Safe"
    advice = {
        "Safe": "No strong indicators were found. Still verify unexpected requests independently.",
        "Suspicious": "Do not click links or open attachments until the sender and request are verified.",
        "Phishing": "Treat as likely phishing. Do not reply, click, download, or provide information; report it to your security team."
    }[label]
    return {"classification": label, "risk_score": points, "indicators": reasons,
            "urls_found": urls, "sender": sender or "Not supplied", "guidance": advice,
            "disclaimer": "Heuristic result only; not a guarantee or substitute for header and domain verification."}

def load_message(path):
    raw = Path(path).read_bytes()
    if path.lower().endswith(".eml"):
        msg = BytesParser(policy=policy.default).parsebytes(raw)
        chunks = []
        for part in msg.walk():
            if part.get_content_type() == "text/plain":
                try: chunks.append(part.get_content())
                except Exception: pass
            elif part.get_content_type() == "text/html":
                try: chunks.append(BeautifulSoup(part.get_content(), "html.parser").get_text(" "))
                except Exception: pass
        return "\n".join(chunks), msg.get("From", "")
    return raw.decode("utf-8", errors="replace"), ""

def main():
    p = argparse.ArgumentParser(description=__doc__)
    p.add_argument("file")
    p.add_argument("--json", action="store_true")
    a = p.parse_args()
    text, sender = load_message(a.file)
    result = analyze(text, sender)
    print(json.dumps(result, indent=2) if a.json else
          f"Classification: {result['classification']} (score {result['risk_score']})\n" +
          "\n".join("- " + x for x in result["indicators"]) + "\n\n" + result["guidance"])
if __name__ == "__main__":
    main()
