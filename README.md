# FUTURE_CS_02 — Phishing Email Detection & Awareness System

## Purpose
A local, explainable rule-based email triage tool. It classifies pasted email text as **Safe**, **Suspicious**, or **Phishing** based on visible indicators. It is an educational aid, not a production spam filter.

## Features
- Checks sender/domain mismatch patterns, urgency language, credential/payment requests, URL shorteners, and links whose displayed text differs from the destination.
- Produces a risk score, classification, reasons, and user guidance.
- Includes synthetic training examples and unit tests.

## Run
```bash
python -m venv .venv
# activate the environment
pip install -r requirements.txt
python detector.py samples/phishing.eml
python detector.py samples/legitimate.eml --json
python -m unittest discover -s tests
```
The tool reads a local `.eml` or text file only. It does not connect to mailboxes or open links.

## Important limitation
A message classified Safe is not guaranteed safe. Verify sender identity through a separate trusted channel, inspect full headers, and never enter credentials through links in unexpected messages.
