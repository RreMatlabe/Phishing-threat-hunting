# Investigation 001: Cloud storage "payment failed" lure (trusted-bucket staging)

| Field | Value |
|---|---|
| Date received | 2026-12-02 (Date header 18:01:40 +0100; accepted by Gmail 09:14:14 PST, after 754 s) |
| Date analysed | 2026-12-07 |
| Classification | Phishing, payment/credential harvesting **(assessed from lure theme; final page not observed)** |
| Analyst | _your name or GitHub handle_ |
| Status | Reported to Google Cloud (2026-12-07). Follow-up check pending. |

> **Handling:** all URLs, domains and IPs are defanged (`hxxps://example[.]com`). Do not visit them from a normal host or browser.

## 1. BLUF
An unsolicited email posing as a cloud-storage billing alert links every clickable element to a static page in a Google Cloud Storage bucket, which imitates a Cloudflare Turnstile security check and, per VirusTotal link data, points to a campaign subdomain under `gogomailbali[.]eu[.]org`. The sender passed SPF on a disposable subdomain but failed DKIM and DMARC, and the From address uses an invalid TLD. When I scanned the downstream host on 2026-12-07 it served a "coming soon" placeholder, so credential or payment harvesting is assessed from the lure, not observed. Defenders should monitor bucket-level Google Cloud Storage paths, because allowlisting the `storage.googleapis[.]com` domain misses this kind of abuse.

## 2. Confidence key
- **Observed:** directly seen in the sample or in a tool I ran myself.
- **Assessed:** reasoned from observed evidence (reasoning stated).
- **Hypothesis:** plausible, not confirmed.

## 3. Evidence
| Item | Value |
|---|---|
| Original sample | `We_ve_Blocked_Your_Account...02-12-2026.eml` (18,206 bytes, not published) |
| SHA-256 (original) | `033158c81a1139435f6079a0122b71846e0740f39ce36540027d4a86f5a603b8` |
| SHA-256 (redacted copy) | `e0fee59ff43b00b014e426cac59bb09c3ae2533f063b12d755dbc79fd5d6e41f` |
| Redaction notes | Recipient username replaced with `[redacted]` in headers and inside the Base64 body (re-encoded); recipient address removed. DKIM/ARC signatures no longer verify on the redacted copy. |
| Tools used | Gmail "Show original", CyberChef, VirusTotal, urlscan.io (unlisted), RDAP/WHOIS, PowerShell `Get-FileHash` |
| Scan visibility | Unlisted. No phishing URL was opened in my own browser. |
| Screenshots | `evidence/`: VirusTotal (IP, domain, bucket URL), urlscan.io (hostname scan), cropped to remove personal details |

## 4. Kill chain
```
[ VPS 193[.]32[.]163[.]34 ]  SPF pass (throwaway subdomain), DKIM fail, DMARC fail
        |
        v
[ Inbox: "payment failed" lure ]  3 distinct links, all to one bucket path
        |
        v
[ Stage 1: hxxps://storage.googleapis[.]com/hmdbox/hmd_v3.html ]
        fake "Cloudflare | Security Check" + Turnstile widget
        |  (outbound link per VirusTotal, scan 2026-04-10)
        v
[ Stage 2: hxxp://hmdv3[.]gogomailbali[.]eu[.]org/ ]
        2026-12-07: "Welcome / website coming soon" placeholder (observed)
        final harvesting page: not observed
```

## 5. Technical analysis
### 5.1 Delivery and authentication
| Check | Result | Notes |
|---|---|---|
| SPF | pass (observed) | For the envelope domain `one.bss0006.hsbcunilever[.]biz[.]ua` (sender IP authorised). **Not aligned** with the From domain `hdtls[.]gpp`. |
| DKIM | fail (observed) | `d=364.4662.UkgR.one.bss0006.hsbcunilever[.]biz[.]ua`, `rsa-sha1`, selector `mail`. A legacy `DomainKey-Signature` is also present. |
| DMARC | fail (observed) | From domain differs from the SPF and DKIM domains. |
| Sending IP / ASN | `193[.]32[.]163[.]34`, AS396073 (Majestic Hosting Solutions, LLC) (observed) | VirusTotal 0/92. RIPE assignment `California-V4V` (ASSIGNED PA). |
| HELO / rDNS | HELO `spruce-goose-ax[.]x[.]com`, rDNS `verity[.]itri[.]org[.]tw` (observed) | The two do not match. The rDNS name is probably a previous tenant of the IP and not attacker-owned (hypothesis). |
| Header anomalies | See below (observed) | |

Header anomalies (all observed):
- From `alert-364-4662@hdtls[.]gpp` and To `me@TnsyE[.]yh` use TLDs that do not exist. The From display name was set to the recipient's own username.
- Two forged `Received:` lines name `mg-202-170[.]substack[.]com` (`161[.]38[.]202[.]170`) and `spruce-goose-ax[.]twitter[.]com` (`199[.]59[.]150[.]93`); one contains a literal `javascript:void(0);`. These IPs are not attacker infrastructure and should not be blocked on this evidence.
- `Feedback-ID: ...:substack` and several `X-Mailgun-*` headers mimic newsletter and ESP traffic. `X-Mailgun-Sid` and `X-Mailgun-Sending-Ip-Pool-Name` contain the tracking-parameter string.
- `Content-Type: multipart/digest` with an empty first part and a bogus `Content-Transfer-Encoding: GKZYfhHuFQ` on the HTML part.
- `List-Unsubscribe` (with `List-Unsubscribe-Post: One-Click`) points to `pkfskfv[.]com`, a different domain from the body links.

### 5.2 MIME structure and decoding
| Part | Content-Type | Declared encoding | Actual encoding | Decoded with |
|---|---|---|---|---|
| 1 | text/html | `GKZYfhHuFQ` (bogus) | empty | n/a |
| 2 | text/html; utf-8 | `GKZYfhHuFQ` (bogus) | Base64 | From Base64, then Decode text (UTF-8) |
| 3 | text/html; iso-8859-1 | quoted-printable | quoted-printable, with UTF-8 byte sequences (`=C2=A0`, `=E2=80=99`) | From Quoted Printable, then Decode text (UTF-8) |

Boundary lines and part headers were removed before decoding. Declared charset vs actual bytes in part 3 is a mismatch (observed).

### 5.3 Content and evasion
- **Lure (observed):** subject says the account is blocked and photos and videos will be deleted on 02-12-2026, the day the email was sent. The body says a cloud-storage renewal payment failed and shows `Subscription ID: CLDSTRG-69357742`. Subject and body tell different stories. The number `69357742` also appears in `Feedback-ID: post-69357742`, so the "subscription ID" is a campaign or message identifier, not a real account (assessed).
- **Brand (observed):** generic "Cloud / Cloud Services Inc." branding with no real brand. HTML title is "Cloud Payment Notice" plus a warning emoji.
- **Fake trust banner (observed):** a green banner at the top reads "This message was sent from a trusted sender." It is meant to lower suspicion (assessed).
- **Links (observed):** four anchors, three distinct URLs, all to `hxxps://storage.googleapis[.]com/hmdbox/hmd_v3.html#?act=<x>&pid=36713_md&uid=2&vid=2956071&ofid=397&lid=364&cid=4662`.

  | `act=` | Where it appears |
  |---|---|
  | `cl` | A wrapper anchor around the whole card (clicking anywhere), and the "Update payment method" button |
  | `un` | The "unsubscribe" link in the footer |
  | `oop` | The "click here to remove yourself" link |

  The unsubscribe and opt-out links lead to the lure page, not to an opt-out.
- **Hidden `<object style="display:none;">` (part 2, observed):** filler paragraphs from unrelated fiction and travel text, plus the recipient username joined to a tracking-parameter string, which looks like a template merge leftover (hypothesis).
- **Padding (part 3, observed):** the same filler plus two blocks of `?` followed by a non-breaking space (U+00A0) repeated 30+ times each (exact count per block: _fill in_). The style attribute is written `style"..."` without `=`, so the intended `font-size:1px; opacity:0` hiding probably does not take effect in a strict parser (hypothesis). Purpose: dilute spam scoring (assessed).
- **Overlap (observed):** three of the four filler paragraphs in part 3 also appear in part 2. This suggests a shared template drawing on a filler pool (hypothesis; one sample).

### 5.4 Staging and infrastructure
**Stage 1: Google Cloud Storage bucket (observed, VirusTotal, scan of 2026-04-19):**
- Object `hxxps://storage.googleapis[.]com/hmdbox/hmd_v3.html`, 3,937 bytes, `last-modified` 2026-03-10 07:30:21 GMT, `x-goog-generation` 1773127821847576, ETag `58c3d14a8825c846df68568ff9ef6bc4`. The object was about nine months old when the email was sent.
- Title "Cloudflare | Security Check". It loads `challenges[.]cloudflare[.]com/turnstile/v0/api.js` and a Google Cloud Storage icon. The Turnstile challenge request contains the sitekey `0x4AAAAAAAWyD8kIgIxaOYq5`.
- 5 of 91 vendors flagged it: ADMINUSLabs (malicious), BitDefender, ESET, G-Data and VIPRE (phishing). The data is stale.
- External outbound link to `hxxp://hmdv3[.]gogomailbali[.]eu[.]org/` (relation date 2026-04-10).
- Assessed: Turnstile is used to keep automated scanners from reaching the next stage, and the Google domain reputation helps the link pass mail filters.
- The hostname-level "malicious verdicts" for `storage.googleapis[.]com` are not evidence about this bucket and are not used here.

**Stage 2: `hmdv3[.]gogomailbali[.]eu[.]org` (observed, my urlscan scan 2026-12-07 07:51 UTC):**
- Resolves to `208[.]89[.]219[.]149` (AS62904 Eonix Corporation, US). HTTP 307 to HTTPS. TLS certificate issued by "YR2" on 2026-12-05, valid 3 months.
- Page title "Home", content "Welcome... website coming soon" with an email input. urlscan verdict: no classification. Google Safe Browsing: no classification.
- urlscan hostname age: first seen 4 days earlier, last seen 1 day earlier. The apex `gogomailbali[.]eu[.]org` does not resolve; urlscan shows it first seen over 2 years ago, last seen 11 days earlier.
- VirusTotal for the apex: 0 malicious, 2 suspicious (alphaMountain, Gridinsoft); Sophos category "phishing and fraud". Cloudflare nameservers (`dave`/`eve`), TTL 300 s, Zoho MX and SPF.
- **Do not cite "31 years old":** that is the registry domain `eu[.]org` (1995), not the attacker's subdomain.

**Campaign subdomain cluster (observed, VirusTotal passive DNS, 9 subdomains):** `hmd`, `hmdv2` (8/92), `hmdv3`, `allhmd`, `allimn`, `allass`, `strow`, `short` (2/92), `ass0005`. `hmd`, `hmdv2` and `hmdv3` share `208[.]89[.]219[.]149`; `hmd` and `short` share `104[.]140[.]84[.]6`. The version suffixes suggest rotated campaign infrastructure (assessed). The `ass0005` / `bss0006` naming parallel suggests an operator numbering scheme (hypothesis).

**Weak pivots (low confidence, shared-hosting history, may belong to previous tenants):**
- Certificates `alvaroadam.hlubina[.]com` (self-signed, 2024) and `vmi1398263.contaboserver[.]net` (2023-08-16) in the apex's SSL history.
- Domains `ciranda[.]me` and a `migrainebuddy` subdomain that resolved to `193[.]32[.]163[.]34` on 2026-12-02 (possible co-tenants).
- `us1[.]freew[.]org` certificate on the sender IP, expired 2026-02-27.
- `hsbcunilever[.]biz[.]ua`: VirusTotal 0/93, Sophos "dynamic dns and isp sites". The 2026-12-06 "first submission" is my own upload, not first-seen evidence. The brand strings in the name suggest a throwaway sender domain (hypothesis).

### 5.5 What I did not observe
- The final credential or payment page. Stage 2 returned a placeholder when scanned from Germany with no referrer.
- Whether the bucket object is still live. I relied on a VirusTotal scan from April 2026.
- Possible explanations for the placeholder, all unconfirmed: cloaking by referrer, country or user agent; a page that was taken down or swapped; a decoy host.
- No sibling messages in the mailbox. This is a single sample.

## 6. MITRE ATT&CK
| Technique | ID | Evidence | Confidence |
|---|---|---|---|
| Phishing: Spearphishing Link | T1566.002 | Email with links to the bucket page | Observed |
| Acquire Infrastructure: Domains | T1583.001 | `gogomailbali[.]eu[.]org` subdomains; `hsbcunilever[.]biz[.]ua` sender subdomain | Assessed |
| Acquire Infrastructure: Web Services | T1583.006 | Attacker-uploaded object in a Google Cloud Storage bucket | Assessed |
| Impersonation | T1656 | Fake "Cloudflare | Security Check" page and fake billing notice | Observed |
| User Execution: Malicious Link | T1204.001 | Requires a click; no click occurred | Assessed |

## 7. Indicators of compromise (defanged)
See `iocs.csv`. Key items:

| Type | Indicator | Role | Confidence |
|---|---|---|---|
| IPv4 | `193[.]32[.]163[.]34` | Sending host | High |
| IPv4 | `208[.]89[.]219[.]149` | Stage 2 host | High (resolved 2026-12-07) |
| URL | `hxxps://storage[.]googleapis[.]com/hmdbox/hmd_v3[.]html` | Stage 1 page | High |
| Domain | `hmdv3[.]gogomailbali[.]eu[.]org` | Stage 2 host | High |
| Domain | `pkfskfv[.]com` | List-Unsubscribe domain | Medium |
| Domain | `one[.]bss0006[.]hsbcunilever[.]biz[.]ua` | Envelope sender | High |
| Other | Turnstile sitekey `0x4AAAAAAAWyD8kIgIxaOYq5` | Fake challenge widget | Medium |

## 8. Detection and hunting
**UNTESTED. Written without access to a Defender tenant; validate column names before use.**

Inbound mail linking to the bucket path or related domains:
```kusto
let badDomains = dynamic(["gogomailbali.eu.org","pkfskfv.com"]);
EmailUrlInfo
| where Timestamp > ago(30d)
| where UrlDomain has_any (badDomains) or Url has "storage.googleapis.com/hmdbox/"
| join kind=inner (
    EmailEvents
    | where Timestamp > ago(30d) and EmailDirection == "Inbound"
) on NetworkMessageId
| extend Auth = parse_json(AuthenticationDetails)
| project Timestamp, SenderFromAddress, SenderDisplayName, SenderIPv4,
          Subject, Url, UrlDomain, DKIM=tostring(Auth.DKIM), DMARC=tostring(Auth.DMARC)
| order by Timestamp desc
```
Clicks on the same URLs:
```kusto
UrlClickEvents
| where Timestamp > ago(30d)
| where Url has "storage.googleapis.com/hmdbox/" or UrlChain has_any ("gogomailbali.eu.org")
| project Timestamp, AccountUpn, Url, ActionType, IsClickedThrough
```
Heuristic (assessed): From domain not resolving to a real TLD, plus SPF pass and DKIM/DMARC fail, plus links to cloud-storage bucket paths.

## 9. Response and reporting
| Date | Party | Action | Reference / outcome |
|---|---|---|---|
| 2026-12-07 | Google Cloud abuse | Reported the bucket object with ETag, generation, email evidence | Case reference: _fill in_ |
| 2026-12-14 (planned) | n/a | Re-check whether the bucket object returns 404 | _fill in_ |

I chose not to file additional reports (Cloudflare, registry, hosting provider) for this sample.

## 10. Limitations
- Single sample; no sibling emails found in the mailbox.
- Passive data only for the bucket (VirusTotal, April 2026). I did not fetch the object.
- One urlscan scan of Stage 2, from one country, with no referrer.
- Several pivots rest on shared-hosting history and are low confidence.
- Detection queries are untested.

## 11. Defender takeaways
1. **Clean IP and domain reputation is not enough.** The sending IP had 0/92 detections and the bucket sits on a top-ranked Google domain.
2. **Inspect URLs at bucket-path level**, and look for fake security-check pages and Turnstile redirect chains, rather than allowlisting `storage.googleapis[.]com` as a whole.
3. **Treat SPF pass as meaningless without alignment.** A pass on a disposable subdomain with an invalid From TLD should still be filtered.
4. **"Unsubscribe" links in unsolicited mail are part of the lure.** Here every one led to the phishing page.

## 12. Lessons for my own process
- Decode each MIME part separately: my first summary mixed up which trick sat in which part until I decoded them by hand.
- Check that every tool field means what I think it does ("first submission" was my own upload, "31 years" was the parent registry).
- Scan the right thing: a bare filename is not a URL, and the apex domain did not resolve.
- Label findings observed, assessed or hypothesis from the start; it changed how I described the final page.
