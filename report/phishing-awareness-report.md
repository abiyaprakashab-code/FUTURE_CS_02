# Phishing Email Detection & Awareness Report

## Objective
Demonstrate identification of common phishing indicators and communicate risks in plain language.

## Detection approach
The included offline prototype scores urgency language, credential/payment requests, shortened URLs, multiple links, scam wording, and sender/link-domain mismatch. The score maps to Safe, Suspicious, or Phishing.

## Example analysis
Use `python detector.py samples/phishing.eml --json` to reproduce the synthetic example. The sample is fictional and uses reserved `.invalid` domains.

## User awareness guidance
1. Check the complete sender address, not just the display name.
2. Hover over links (without opening them) and compare the destination domain.
3. Treat unexpected password, OTP, payment, or gift-card requests as high risk.
4. Do not open unexpected attachments.
5. Verify urgent requests through a known phone number or trusted portal.
6. Report suspected phishing using the organization's approved process.

## Limitations
This is a heuristic demonstration. It does not verify SPF, DKIM, or DMARC; it does not query threat-intelligence feeds; and it can produce false positives and false negatives. A Safe label is not a safety guarantee.
