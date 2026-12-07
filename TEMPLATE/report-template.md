# Investigation NNN: <Lure theme> (<short identifier>)

| Field | Value |
|---|---|
| Date received | YYYY-MM-DD |
| Date analysed | YYYY-MM-DD |
| Classification | Phishing / Credential harvesting / Malware delivery / Scam (pick one, mark confidence) |
| Analyst | <name or handle> |
| Status | Open / Reported / Taken down / Closed |

> **Handling:** all URLs, domains and IPs are defanged (`hxxps://example[.]com`). Do not visit them from a normal host or browser.

## 1. BLUF
Three sentences maximum: what it is, how it works, what defenders should do.

## 2. Confidence key
- **Observed:** directly seen in the sample or a tool I ran myself.
- **Assessed:** reasoned from observed evidence (state the reasoning).
- **Hypothesis:** plausible, not confirmed.

## 3. Evidence
| Item | Value |
|---|---|
| Original sample | `<filename>.eml` (not published) |
| SHA-256 (original) | |
| SHA-256 (redacted copy) | |
| Redaction notes | What was removed, and what that changes (e.g. DKIM no longer verifies) |
| Tools used | |
| Screenshots | List files in `evidence/` (crop or blur anything personal) |
| Scan visibility | Unlisted / private. No live URL opened from my own host. |

## 4. Kill chain
```
[ Sender ] -> [ Victim inbox ] -> [ Stage 1 ] -> [ Stage 2 ] -> [ Objective ]
```
Short paragraph per stage. Tag each claim: *(observed)*, *(assessed)* or *(hypothesis)*.

## 5. Technical analysis
### 5.1 Delivery and authentication
| Check | Result | Notes |
|---|---|---|
| SPF | pass/fail | Aligned with From? (SPF pass is not alignment) |
| DKIM | pass/fail | `d=` domain vs From domain |
| DMARC | pass/fail | |
| Sending IP / ASN | | rDNS vs HELO match? |
| Header anomalies | | Forged Received lines, invalid TLDs, odd MIME encodings |

### 5.2 MIME structure and decoding
| Part | Content-Type | Declared encoding | Actual encoding | Decoded with (CyberChef recipe) |
|---|---|---|---|---|
| 1 | | | | |
| 2 | | | | |
| 3 | | | | |

Note any mismatches (bogus encoding names, declared charset vs actual bytes). Remove boundary lines and headers before decoding, and add *Decode text (UTF-8)* if emojis or accents look garbled.

### 5.3 Content and evasion
- **Lure:** theme, urgency cues, brand impersonation, fake trust banners.
- **Links:** table of every distinct URL and where it appears (button, whole-card wrapper, footer, "unsubscribe"). Do the unsubscribe links go to the lure?
- **Hidden or filler text:** what, where (which part), how many units, and whether the hiding actually works (malformed or valid CSS).
- **Header vs body split:** do `List-Unsubscribe` and body links use different infrastructure?
- **Template leftovers:** merge fields, usernames or tracking strings left in the body (hypothesis unless confirmed).

### 5.4 Staging and infrastructure
Hosting platform abused, anti-bot gates, redirects, domains, certificates, passive DNS.
Mark weak pivots (shared hosting, old certificates, co-tenants) as **low confidence**.

### 5.5 What I did not observe
Pages not reached, forms not seen, behaviour not confirmed.

## 6. MITRE ATT&CK
| Technique | ID | Evidence | Confidence |
|---|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | | |
| Acquire Infrastructure: Domains | T1583.001 | | |
| Acquire Infrastructure: Web Services | T1583.006 | | |
| User Execution: Malicious Link | T1204.001 | | |
| Impersonation | T1656 | | |

Only keep techniques you can support. Remove the rest.

## 7. Indicators of compromise (defanged)
| Type | Indicator | Role | Confidence | First/last seen |
|---|---|---|---|---|
| IPv4 | | | | |
| Domain | | | | |
| URL | | | | |
| Email / Message-ID | | | | |
| Certificate / JARM | | | | |
| Campaign IDs | | | | |

Machine-readable copy: `iocs.csv`.

## 8. Detection and hunting
Queries (KQL, Sigma, Gmail/Workspace search, etc.). State whether each was **tested** or **untested**, and against what.

## 9. Response and reporting
| Date | Party | Action | Reference / outcome |
|---|---|---|---|
| | | | |

Follow-up check (date) and result, e.g. whether the object or domain still resolves.

## 10. Limitations
- Single sample or several?
- Passive data only, or active scanning?
- Pages not detonated, data that may be stale, scans from one region only.

## 11. Defender takeaways
Two or three specific, actionable points.

## 12. Lessons for my own process
What worked, what failed, what I would do differently next time.
