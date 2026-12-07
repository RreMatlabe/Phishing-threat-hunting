# Phishing Threat-Hunting Investigations

A personal, hands-on series: take real phishing emails that reached my spam folder, dissect them end to end, document the infrastructure, and write up what a defender can do about each one.

The goal is a repeatable habit (one clean, evidence-backed write-up per sample) rather than a pile of IOCs.

## Method
1. **Preserve:** download the original `.eml`, hash it (SHA-256), keep the original private.
2. **Redact:** produce a copy with personal data removed, hash that too.
3. **Header analysis:** SPF, DKIM, DMARC, alignment, relay chain, forged headers.
4. **Content analysis:** split the MIME parts, decode each one by hand in CyberChef (Base64, quoted-printable, UTF-8), extract URLs, tracking parameters and evasion tricks.
5. **Infrastructure:** passive DNS, certificates, hosting, related names, using VirusTotal, urlscan.io, RDAP/WHOIS and similar.
6. **Map and detect:** ATT&CK mapping and hunting queries, marked tested or untested.
7. **Report:** abuse reports where appropriate, logged with dates.
8. **Write up:** [`TEMPLATE/report-template.md`](TEMPLATE/report-template.md), with every finding labelled **observed**, **assessed** or **hypothesis**.

## Safety rules
- All URLs, domains and IPs are **defanged** (`hxxps://example[.]com`). Do not visit them.
- No live phishing page is opened from my own host. Scans are submitted as **unlisted** to sandboxes.
- Originals are never published. Redacted copies replace my address and username with `[redacted]`, including inside encoded bodies.
- Screenshots in `evidence/` are cropped or blurred so no personal or account details show.
- Nothing here is an accusation about a real person. Indicators describe infrastructure used in unsolicited mail.

## Investigations
| # | Date | Lure theme | Staging | Status | Report |
|---|---|---|---|---|---|
| 001 | Dec 2026 | Cloud storage payment-failure | Trusted cloud bucket + fake Turnstile page | Reported to Google Cloud | `investigations/2026-12-cloud-storage-renewal-lure/` |

Target: 10-15 samples.

## Repository layout
```
TEMPLATE/              report template
investigations/        one folder per sample: report.md, iocs.csv, evidence/, detections/
tools/                 helper scripts (e.g. .eml parser)
```

## Tools
CyberChef, VirusTotal, urlscan.io (unlisted scans), RDAP/WHOIS, passive DNS, Gmail "Show original", PowerShell `Get-FileHash`, Python `email` library.

## Disclaimer
Educational and defensive work. Findings are based on passive data and may be stale. Indicators should be validated before use in blocking.
