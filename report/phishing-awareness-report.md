# FUTURE_CS_02
# Phishing Email Detection & Awareness System

## 1. Project Overview

The Phishing Email Detection & Awareness System is a Python-based cybersecurity application designed to identify common phishing indicators in email messages.

The system analyses email content and provides a risk score, classification, detected indicators, and security recommendations.

It classifies emails into three categories:
- Safe
- Suspicious
- Phishing

This project demonstrates how rule-based techniques can help users identify potentially malicious emails.

## 2. Project Objectives

- Identify common phishing email indicators.
- Detect suspicious sender and link-domain mismatches.
- Identify urgency and threat-based language.
- Detect credential and financial information requests.
- Recognise shortened URLs.
- Generate explainable risk scores and classifications.
- Improve user awareness of email-based cyber threats.

## 3. Technologies Used

| Technology | Purpose |
|---|---|
| Python | Application development |
| BeautifulSoup | HTML email content parsing |
| Email samples (.eml) | Testing input |
| JSON | Structured analysis output |
| VS Code | Development environment |
| Git and GitHub | Version control and project hosting |

## 4. Detection Methodology

The application uses an offline, rule-based heuristic approach.

It examines email content for indicators such as:

1. Urgency or threat language.
2. Requests for passwords, credentials, OTPs, or financial information.
3. URL shorteners that obscure the destination.
4. Multiple links.
5. Suspicious scam-related wording.
6. Differences between sender and link domains.

The system assigns risk points to detected indicators and maps the resulting score to Safe, Suspicious, or Phishing.

The tool provides explanations so users can understand why an email received a particular classification.

## 5. Implementation

The main application is implemented in `detector.py`.

The user provides a local `.eml` or text file as input. The application analyses the message and displays:

- Classification
- Risk score
- Detected indicators
- Extracted URLs
- Security guidance

The application works locally and does not connect to mailboxes or open email links.

## 6. Testing and Results

Automated unit tests were executed using:

`python -m unittest discover -s tests -v`

**Result:** 2 tests passed successfully.

### Test Case 1: Phishing Email

Command:

`python detector.py samples/phishing.eml`

Observed result:

- Classification: Phishing
- Risk score: 7

Detected indicators:
- Urgency or threat language.
- Credential, financial data, or OTP requests.
- URL shortener detected.
- Sender domain and link domain mismatch.

The system correctly identified the supplied synthetic phishing sample as Phishing.

### Test Case 2: Legitimate Email

Command:

`python detector.py samples/legitimate.eml --json`

Observed result:

- Classification: Safe
- Risk score: 0
- Indicators: None
- Sender: Library Updates
- URL found: `https://library.example.org/hours`

The system classified the supplied synthetic legitimate email as Safe.

**Note:** These are controlled demonstration samples, not real-world email threat assessments. A Safe classification does not guarantee that an email is genuine.

## 7. User Awareness and Prevention

Recommended precautions:

1. Verify the complete sender email address.
2. Inspect link destinations before opening them.
3. Never share passwords or OTPs through unexpected email links.
4. Avoid opening unexpected attachments.
5. Verify urgent financial requests through a trusted communication channel.
6. Report suspected phishing emails through the organisation's approved reporting process.

## 8. Limitations

- The application uses rule-based heuristics rather than a trained machine-learning model.
- It does not verify SPF, DKIM, or DMARC authentication.
- It does not connect to external threat-intelligence services.
- It may produce false positives and false negatives.
- A Safe classification is not a guarantee of email authenticity.
- Testing was performed using synthetic demonstration emails.

## 9. Conclusion

The project successfully demonstrates an offline phishing email analysis system using Python.

It identifies common phishing indicators, calculates risk scores, classifies messages, and provides understandable security recommendations.

The prototype successfully classified the supplied phishing sample as Phishing with a score of 7 and the supplied legitimate sample as Safe with a score of 0. Both automated unit tests passed.

This project demonstrates the importance of explainable email security checks and cybersecurity awareness.

## 10. Project Repository

GitHub Repository:

https://github.com/abiyaprakashab-code/FUTURE_CS_02

Repository Name: FUTURE_CS_02

Project Type: Cybersecurity – Phishing Detection and Awareness

