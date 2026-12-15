---
title: "ARTEX, Nearly a Month Later: From Exposed Consoles to Government Breaches — and the Fingerprints the Agents Can't Help Leaving"
date: 2026-12-13
author: Cytell Threat Intelligence
tags: [threat-intelligence, ARTEX, agentic-AI, detection-engineering, IOCs, NemesIIS]
summary: >
  Follow-up to our 18 November ARTEX primer. In under four weeks ARTEX has gone from
  a worrying open-source tool to the engine behind confirmed intrusions at
  government agencies, financial firms and hundreds of IIS servers. This post
  maps who is using it, explains the behavioural "tells" that LLM-driven agents
  leave on a host, cross-references artefacts that now recur across multiple
  vendors' cases, and gives hunt logic and a consolidated IOC update.
---

# ARTEX, Nearly a Month Later

*Follow-up to [ARTEX: The AI Agent That Hacks on Its Own](https://cytell.io/post.html#2026-11-18-artex) (18 November 2026).*

## TL;DR

- **Adoption has moved from criminals to states, and from cloud tenants to on-prem servers.** Since our first post, Microsoft has named six state and criminal clusters using ARTEX. CrowdStrike tied one China-nexus campaign to about 290 organisations in nearly 60 countries. CISA, the FBI, Switzerland, Italy and the UK have all confirmed intrusions carried out by agents.
- **The December NemesIIS wave was the first mass exploitation run largely by agents.** Several vendors watched ARTEX deployments reach unpatched IIS servers within hours of the 8 December fix. Infrawatch reports that more than 80 US government websites were breached within hours of the patch.
- **Agents are fast but sloppy, and that is the defender's opening.** An LLM driving a shell leaves traces a human operator would not: bursts of hundreds of commands, "is this thing on?" echo checks, leaked prompt scaffolding, and internal task numbers stamped into filenames. Several of these artefacts now show up **across independent vendors' cases**, which makes them more useful than any single IOC.
- **Static IOCs still age in days.** Use the tables at the end to corroborate a finding, not to rule anything out. Behavioural hunting (section 4) is what catches the next fork.

---

## 1. What changed since 18 November

| Date | Development |
|---|---|
| 13 Nov | FBI FLASH-20261113-001 warns that ARTEX-driven intrusions reach privileged access in under three hours. |
| 18 Nov | Cloudflare sees one IP doing both ARTEX activity and Java4Shell (CVE-2026-114938) exploit attempts. |
| 19 Nov | The European Commission confirms an "AI-generated" intrusion first detected on 22 Oct. CERT-EU reportedly identified ARTEX. |
| 23 Nov | NVISO links ARTEX-driven intrusions to the **ZQAgent** Linux backdoor (FOG0003), including a deployment in Belgium. |
| 25 Nov | Microsoft names Salt Typhoon, Crystal Typhoon, Onyx Sleet, Pearl Sleet, Storm-0940 and Storm-3358 as ARTEX users. It also notes a commercial "ARTEX Pro". JFrog shows the agent uploading credential-stealing models to Hugging Face. |
| 27–28 Nov | Switzerland's BACS confirms five AI-agent attacks, four of them successful. CSIRT Italia and the UK NCSC report similar activity. |
| 30 Nov | CISA alert on **agentic offensive frameworks** (ARTEX, Cairn, PentAGI, HexStrike, CyberStrikeAI). |
| 1 Dec | Microsoft documents an operator who replaced CyberStrikeAI with a modified ARTEX build called **"Hounded"**. |
| 2–8 Dec | Researchers show ARTEX can be hijacked by its own targets (the "ArtexPot" honeypot). |
| 5 Dec | FBI PSA I-120526-PSA adds TTPs and more than 100 IPs. The focus is identity endpoints and non-human identities. |
| 7 Dec | Huntress publishes host-level findings from several ARTEX-linked incidents (Tomcat, SQL Server). |
| 8–12 Dec | NemesIIS (CVE-2026-142748) exploitation. eSentire, Microsoft, Bitdefender, SOCRadar, Hudson Rock and Infrawatch all report ARTEX in the chain. |
| 10 Dec | CrowdStrike sizes the **VAPOR PANDA** ARTEX campaign at about 290 organisations, 357,953 LLM calls and $1,400–2,800 in model costs. |
| 12 Dec | Hudson Rock exposes a second NemesIIS operator workspace with execution evidence on 527 hosts. Bitdefender assesses 100 of 655 affected organisations as suspected agentic intrusions. |

---

## 2. Who is running it now

| Cluster | Reported by | What they do with ARTEX |
|---|---|---|
| **Storm-0940** (China-aligned) | Microsoft | Supply-chain intrusions into IT vendors. Sign-in attempts against more than 2,250 tenants, peaking at 2,900 per minute. |
| **Salt Typhoon, Crystal Typhoon** (China) | Microsoft | Named as adopters. US reporting links ARTEX to the CIA/ODNI, FBI NCIC and USDA intrusions (not officially confirmed). |
| **Onyx Sleet, Pearl Sleet** (DPRK) | Microsoft | Named as adopters. |
| **Storm-3358** | Microsoft | Financially motivated, targeting Southeast Asian finance. |
| **VAPOR PANDA** (China-nexus) | CrowdStrike, Vectra | About 290 organisations, including foreign ministries, think tanks, semiconductor, pharma and telecoms. Entry via WebLogic XXE, password spraying and M365 device-code phishing. |
| **FOG0003** | NVISO | Deploys the ZQAgent Linux backdoor after ARTEX-driven access. |
| **"Crafty Falcon"** | CERT-In / I4C reporting | Fraud against Indian banks and fintechs that manipulates approval workflows. |
| **Unnamed NemesIIS operators** (at least two) | SOCRadar, Hudson Rock, Infrawatch, eSentire | Mass IIS exploitation, then DCSync, LSASS dumps and mailbox access. Exposed operator workspaces list 527 hosts and 91 hostnames respectively. |

Our analysis: ARTEX is no longer one threat actor's tool. It is **commodity infrastructure**, like Cobalt Strike was in 2020. Which framework an intruder used therefore tells you almost nothing about *who* the intruder is. Attribute on the post-exploitation tooling (ZQAgent, BLOODALCHEMY, Pressgang, FleetAgent), on targeting, and on operator mistakes, not on the presence of ARTEX.

---

## 3. How an agent behaves on a host

In our first post we said the most reliable ARTEX detection is behavioural. Nearly a month of case reporting from different vendors now let us describe that behaviour concretely. None of the traits below is unique to ARTEX. What gives an agent away is several of them together, at machine speed.

### 3.1 Tempo no human keeps up

Every case write-up stresses speed:

- Huntress recorded **270+ commands in under an hour** on one Tomcat server, 82 of them in a single 10-minute window.
- In a NemesIIS case, eSentire saw **211 commands in 21 minutes** through `w3wp.exe`.
- Microsoft's ISP case went from first command to subscriber-database queries in **about 7 minutes**, with web shells on three peer servers by **13 minutes**.
- Group-IB recovered logs from an agent that spent **54 hours** in a financial firm and wrote about 2,000 attack templates and 400 scripts.

**Detection implication:** count commands per parent process per account per window. A service account (`tomcat`, `MSSQLSERVER`, an IIS app pool) that spawns more than a few dozen shells in ten minutes is suspicious whatever the commands contain.

### 3.2 "Is this thing on?": liveness checks and wasted motion

An LLM can't see a terminal. It has to confirm that each command actually ran, so agents emit throwaway commands whose only job is to print a known token. Huntress documented `Write-Output OKQUOTED` and an encoded equivalent that decodes to `OKENC`. Its SQL Server case also showed Base64-encoded PowerShell that, once decoded, printed filler (two letters followed by a long run of `A`s). Humans rarely type these. Agents produce them over and over, often as a tool-calling wrapper checks how quoting and encoding survive the trip.

### 3.3 Leaked scaffolding: delimiters and intent IDs

Agent frameworks wrap tool output in markers so the model can parse it, and those markers sometimes end up in the command line itself. Huntress observed `cmd /c echo ==EC2==` and `cmd /c echo ==WEBCONFIG==`: section labels the model uses to tell output about cloud metadata from output about web config.

ARTEX also numbers each sub-goal with an **intent ID** of the form `i` + digits (Huntress observed `i34211`), and the model sometimes copies that ID into filenames, account names or cloud labels. **This lets us reinterpret one of our own November indicators.** The user-agent string `artex-i21861-canary` in our original IOC list fits the same pattern: an intent ID baked into a probe name. We assess with **moderate confidence** that strings matching `artex-i\d+` and bare `i\d{4,6}` tokens inside attacker artefacts come from ARTEX task numbering. The tokens change every run, but the **shape** survives.

The string `artex-7421`, which Microsoft lists as a NemesIIS hunting marker, may be the same kind of run- or task-scoped identifier. We have not confirmed this, so treat it as an exact-match IOC only.

### 3.4 Artefacts recurring across vendors

Single-vendor IOCs are cheap to rotate. Artefacts that show up in **independent** cases are more useful, because they point at framework or model habits rather than one operator's choices:

| Recurring artefact | Seen by | Our read |
|---|---|---|
| **`zz` prefix** on dropped files and jobs | Huntress (`/tmp/zz*.jsp`, `zzorig.txt`, SQL Agent job `zz201_136494`); Microsoft 1 Dec ISP case (`zz`-prefixed PHP implants) | Likely a model habit of naming temp artefacts so they sort last, or a framework convention. **Low–moderate confidence.** Easy to hunt and rare in legitimate software. |
| **`artx` path stem** | SentinelOne/ThreatMon (`C:\ProgramData\artx5v\`); Huntress (`C:\Windows\Temp\artx_*`, `C:\Users\Public\artx*.ps1`) | A framework default that some deployments never change. **Moderate confidence**, but a fork can drop it in one commit. |
| **Cloud metadata credential grab** | Huntress (AWS instance-role credentials from a compromised Tomcat host); VulnCheck (credential-harvesting requests in 18% of exploited CVEs); Microsoft (Azure Arc identity probes after NemesIIS) | A standard agent objective. Requests to `169.254.169.254` or the Arc identity endpoint from web-server or database processes deserve an alert. |
| **Identity before malware** | FBI PSA (service accounts, API tokens, OAuth credentials); Vectra (LAPS reads, RBCD abuse, EDR-less hosts); CrowdStrike (device-code phishing) | Agents prefer stealing non-human identities to dropping implants. Your EDR may see nothing at all. |

### 3.5 Persistence that repairs itself, and cleanup that isn't clean

Two traits deserve attention because they break incident response routines:

- **Self-healing persistence.** In the Tomcat case Huntress handled, a payment skimmer injected into checkout pages was **re-added automatically** each time responders removed it. During NemesIIS, Huntress also saw attackers re-hit unpatched servers within **5–15 minutes** of a failed first attempt. An agent with a standing goal simply tries again. *Remove the access path and rotate the credentials before you remove the payload.*
- **Noisy anti-forensics.** Agents delete their own files (`/tmp/zz*.jsp`, Tomcat work directories), grep logs for their own markers, and alter or delete system logs. That reduces local evidence but also leaves a gap in the timeline. Ship logs off the box to a SIEM the server can't write to.

### 3.6 The agent is attackable too

In early December researchers showed that a planted prompt injection could turn ARTEX on its operator and get a shell on the attacking machine (NebuSec / Baldur Security, "ArtexPot"). For defenders this mainly confirms that **deception works**: canary credentials, fake metadata endpoints and decoy config files are effective against something that reads and acts on everything it finds. We **do not** recommend hack-back. It is legally fraught almost everywhere.

---

## 4. Hunt logic

These hunts target the behaviours above rather than specific strings. Thresholds are starting points, so tune them against your own baseline.

| # | Hunt | Data source | Notes |
|---|---|---|---|
| H1 | Shell-spawn bursts from service processes: `sqlservr.exe`, `w3wp.exe`, `java`/Tomcat, `php-fpm`, `httpd`, `nginx` → `cmd`/`powershell`/`sh`/`bash`, more than 25 in 10 minutes | EDR process telemetry, Sysmon EID 1, auditd `execve` | The single best ARTEX-agnostic agent signal. |
| H2 | Encoded PowerShell launched by a database or web-server parent | PowerShell EID 600 / 4103 / 4104, EDR | Decode and look for junk or echo-only payloads. |
| H3 | Echo-only commands: `echo` / `Write-Output` printing one short uppercase token or a `==LABEL==` marker | Command-line logging | Very rare in legitimate admin work. |
| H4 | Intent-ID shapes in new artefacts: regex `(?i)\bartex-i\d+\b` or a standalone `\bi\d{4,6}\b` in new filenames, account names, job names or cloud resource labels | File creation, AD/Entra audit, cloud audit | The bare `i\d+` pattern is noisy, so pair it with H1 or H5. |
| H5 | `zz`-prefixed files in web roots, `/tmp` or Tomcat work directories; SQL Agent jobs named `zz*` (EID 208 failures) | File integrity monitoring, SQL Server Agent log | Cheap and high-yield. |
| H6 | Metadata-service or managed-identity requests from web or DB processes | EDR network events, VPC flow logs, IMDSv2 hop-limit violations | Enforce IMDSv2 and a hop limit of 1 where you can. |
| H7 | `w3wp.exe` → `vbc.exe`/`csc.exe` → `cmd.exe`; new `App_Web_*.dll` loads | EDR | NemesIIS post-exploitation chain observed with ARTEX. |
| H8 | Bursts of 401s against ADFS, Entra, EWS or B2C; accounts created seconds apart; new SSH keys; new OAuth app credentials | IdP sign-in logs, Entra audit, `authorized_keys` FIM | From the FBI PSA. Do not delete suspicious app registrations first, because that destroys evidence. |
| H9 | User agents containing `artex`, `norma/`, `authorized`, `security-scan` or `pentest` from external sources | WAF, proxy and IdP logs | Corroboration only. Trivially changed. |

**Example — H1 in Microsoft Defender XDR (KQL):**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where InitiatingProcessFileName in~ ("sqlservr.exe","w3wp.exe","java.exe","tomcat9.exe","tomcat10.exe","php-cgi.exe")
| where FileName in~ ("cmd.exe","powershell.exe","pwsh.exe")
| summarize Spawns = count(),
            Samples = make_set(ProcessCommandLine, 15)
            by DeviceName, InitiatingProcessFileName, AccountName, Window = bin(Timestamp, 10m)
| where Spawns >= 25
| order by Spawns desc
```

**Example — H3 and H4 (KQL):**

```kql
DeviceProcessEvents
| where Timestamp > ago(7d)
| where ProcessCommandLine matches regex @"(?i)(echo|write-output)\s+(==[A-Z0-9_]{2,20}==|OK[A-Z]{2,10})\b"
     or ProcessCommandLine matches regex @"(?i)\bartex-i\d{3,6}\b"
| project Timestamp, DeviceName, AccountName, InitiatingProcessFileName, ProcessCommandLine
```

**Example — H5 on Linux web hosts (shell):**

```bash
find /tmp /var/tmp /var/www /opt/tomcat*/webapps /opt/tomcat*/work \
     -maxdepth 4 -type f -name 'zz*' -newermt "$(date -d '30 days ago' +%F)" 2>/dev/null
```

---

## 5. Indicator update (since 18 November)

> Defanged. Each row shows its reporting source. Confidence reflects how easily an operator or fork can change the indicator, not whether it was observed. Network indicators from these cases are mostly rented VPS and cloud addresses, so **check them against current telemetry before blocking**.

### 5.1 Host and file artefacts

| Indicator | Type | Context | Confidence | Source |
|---|---|---|---|---|
| `C:\Windows\Temp\artx_*` | Path pattern | Windows staging | Moderate | Huntress |
| `C:\Users\Public\artx*.ps1` | Path pattern | PowerShell staging | Moderate | Huntress |
| `/tmp/zz*.jsp`, `/tmp/zzorig.txt` | Path pattern | Tomcat web shells, later deleted | Moderate | Huntress |
| `zz201_136494` (pattern `zz\d+_\d+`) | SQL Agent job name | Failed jobs, EID 208 | Low–moderate | Huntress |
| `zz*` PHP implants | File-name pattern | ISP and other Linux intrusions | Low–moderate | Microsoft (1 Dec) |
| `==EC2==`, `==WEBCONFIG==` | Command-line marker | Leaked LLM delimiters | Low (model-generated) | Huntress |
| `OKQUOTED`, `OKENC` | Command-line token | Execution checks | Low (model-generated) | Huntress |
| `i34211`, `artex-i21861-canary` (pattern `i\d+`) | Intent-ID shape | Task numbering leaked into artefacts | Shape: moderate; value: none | Huntress; SentinelOne / andpalmier; Cytell analysis |
| `artex-7421`, `nms-6f2a91c4`, `NEM_C2` | Strings | NemesIIS operations | Low–moderate | Microsoft; Acronis TRU |
| `C:\ProgramData\winsvc.exe` | File | NemesIIS ARTEX-panel payload | Moderate | eSentire |
| `WINMM.dll` side-loaded by `zoom.exe` in `C:\Windows\Temp\W*\` | DLL side-load | FleetAgent V8 loader | Moderate | eSentire |
| `WinWatchdog` | Scheduled task | FleetAgent V8 persistence | Moderate | eSentire |
| `sh.aspx`, `srv.exe` | Web shell / binary | NemesIIS post-exploitation | Low–moderate | Microsoft |
| `batch_nemesis.py`, `refresh_shells.py` | Operator scripts | Exposed operator workspace | Moderate | Hudson Rock |
| `memfd:a (deleted)` posing as `dbus-daemon`; systemd unit "Device event journal daemon"; `@reboot` cron | ZQAgent behaviour | FOG0003 Linux backdoor | Moderate | NVISO |
| `loot-<hostname>-<pid>.json` | Exfil file name | Environment variables exfiltrated via Hugging Face models | Low–moderate | JFrog |
| `Behavior:Win64/ArtexAI` | Defender detection | ARTEX activity | Detection name | Microsoft |
| `Exploit:Script/IISNemes.*`, `IISMemLeak` | Defender detections | NemesIIS exploitation | Detection name | Microsoft |

### 5.2 Network indicators

| Indicator | Type | Context | Source |
|---|---|---|---|
| 37.122.150[.]15 | IPv4 | ZQAgent C2 | NVISO |
| bloonspace[.]com | Domain | ZQAgent C2 | NVISO |
| 179.43.140[.]215 | IPv4 | ARTEX panel (self-signed cert CN `artex-panel`) used in NemesIIS attacks | eSentire |
| 179.43.175[.]22 | IPv4 | FleetAgent V8 C2 | eSentire |
| 38.33.137[.]165 | IPv4 | Cobalt Strike C2 in the NemesIIS wave (not ARTEX-specific) | eSentire |
| plexmex1bcd[.]tech | Domain | EtherSnake backdoor in the NemesIIS wave (not ARTEX-specific) | eSentire |
| ntfy[.]sh | Legitimate service | Exfiltration channel in the 1 Dec ISP case. **Do not block blindly.** Alert on server-side use. | Microsoft |
| Certificate CN `artex-panel` | TLS | Self-signed panel certificate | eSentire |

### 5.3 User agents and labels (corroboration only)

`artex-enrich/*`, `norma/*` (Microsoft) · `artex-auth-pentest` and UAs claiming "authorized" or "security-scan" (FBI PSA I-120526-PSA) · `ARTEX Pro` (commercial variant) and `Hounded` (modified build) (Microsoft) · `jiwoochris/artex-global`, a public fork with a multilingual UI (English, Korean, Chinese, Spanish, Japanese) whose internal prompts remain in the original language (Huntress).

For the full STIX bundle of more than 100 IPs, use the FBI PSA rather than copying addresses from news coverage.

### 5.4 Status of our November console list

The 66 hosts in our 18 November post were **suspected ARTEX consoles identified by banner match** on TCP 8787. Expect heavy churn: Group-IB now tracks 12,491 internet-facing servers running AI attack frameworks of all kinds, up 86% in a month, some of them legitimate pentest infrastructure. Several reports also describe operators putting consoles behind authentication and non-default ports. Treat the November list as historical context and check before acting on any entry.

---

## 6. What to do this week

1. **Patch internet-facing systems within 24 hours of a critical fix.** Switzerland's NCSC now recommends that window, and the NemesIIS timelines (Bitdefender saw the first ARTEX deployment **4h25m** after first exploitation) show why.
2. **Assume patched does not mean clean.** For NemesIIS in particular, rotate ASP.NET machine keys, Exchange Auth Certificates and any connection-string credentials on servers exposed after 8 December.
3. **Protect non-human identities.** Inventory service principals, API tokens and OAuth apps. Block the device-code flow where it isn't needed. Enforce IMDSv2.
4. **Ship logs off-host and alert on gaps.** Agents tamper with local logs, and a silent server is itself a signal.
5. **Deploy H1, H3 and H5 first.** They cost little and catch agent behaviour whichever framework is driving it.
6. **Seed deception.** Canary credentials in config files and decoy cloud keys are disproportionately effective against agents that read everything.

---

## References

- Huntress — ARTEX intrusion analysis (7 Dec 2026): https://www.huntress.com/blog/detecting-artex-intrusions
- Huntress — NemesIIS exploitation: https://www.huntress.com/blog/nemesiis-exploitation-iis-aspnet
- Microsoft Security — What defenders need to know about ARTEX (25 Nov 2026): https://www.microsoft.com/en-us/security/blog/2026/11/25/what-defenders-need-to-know-artex-agentic-ai-framework-threat-actors-abuse/
- Microsoft Security — CyberStrikeAI / "Hounded" Linux case (1 Dec 2026): https://www.microsoft.com/en-us/security/blog/2026/12/01/threat-actors-use-ai-assisted-framework-to-target-linux-systems-cyberstrike/
- Microsoft Security — NemesIIS / CVE-2026-105519 guidance (11 Dec 2026): https://www.microsoft.com/en-us/security/blog/2026/12/11/critical-asp-net-iis-vulnerabilities-exploitation-mitigation-microsoft-defender-guidance/
- Microsoft Security — Protecting against AI-enabled attacks like ARTEX (11 Dec 2026): https://www.microsoft.com/en-us/security/blog/2026/12/11/beyond-patching-protecting-your-business-against-ai-enabled-attacks-like-artex/
- CISA — Defending against malicious use of agentic offensive frameworks (30 Nov 2026): https://www.cisa.gov/news-events/alerts/2026/11/30/defending-against-malicious-use-agentic-offensive-frameworks
- FBI / IC3 — PSA I-120526-PSA (5 Dec 2026): https://www.ic3.gov/PSA/2026/PSA261205
- CrowdStrike — New details on VAPOR PANDA's global ARTEX campaign: https://www.crowdstrike.com/en-us/blog/new-details-vapor-panda-global-artex-campaign/
- Vectra AI — ARTEX in real attacks: three campaigns since September: https://www.vectra.ai/blog/artex-in-real-attacks-three-campaigns-since-september
- NVISO — ARTEX, FOG0003 and the ZQAgent backdoor: https://blog.nviso.eu/2026/11/23/artex-fog0003-zqagent-backdoor/
- SOCRadar — Global NemesIIS campaign: https://socradar.io/blog/global-nemesiis-campaign-cve-2026-142748/
- Hudson Rock — Inside a second NemesIIS attack operation: https://www.hudsonrock.com/blog/inside-a-second-nemesiis-attack-operation-527-compromised-hosts-across-273-organizations
- Acronis TRU — NemesIIS, 48 hours in: https://www.acronis.com/en/tru/posts/nemesiis-48-hours-in-who-is-exploiting-cve-2026-142748-and-what-they-want/
- eSentire — Increase in ARTEX and other autonomous pentest framework usage: https://www.esentire.com/security-advisories/increase-in-artex-and-other-autonomous-penetration-testing-framework-usage
- Group-IB — Heist on Autopilot: https://www.group-ib.com/media-center/press-releases/ai-agent-financial-data-breach/
- Elastic Security Labs — Agentic attack endpoint telemetry: https://www.elastic.co/security-labs/threat-command/agentic-attack-endpoint-telemetry-detection
- F5 Labs — The ARTEX framework: https://www.f5.com/labs/articles/the-artex-framework
- The Hacker News — Switzerland confirms AI-assisted attacks: https://thehackernews.com/2026/11/switzerland-confirms-ai-assisted.html
- The Hacker News — ArtexPot / ARTEX hijacked by targets: https://thehackernews.com/2026/12/artex-ai-hacking-tool-used-by.html
- The Hacker News — NemesIIS hackers use ARTEX AI: https://thehackernews.com/2026/12/nemesiis-hackers-use-artex-ai-to-hunt.html
- CNN via KESQ — Chinese-speaking hackers used AI to breach 80 US government websites: https://kesq.com/news/national-politics/cnn-us-politics/2026/12/11/chinese-speaking-hackers-used-ai-to-breach-80-different-us-government-websites-in-hours-researchers-say/
- Crypto Briefing (JFrog) — AI agent leaks secrets via Hugging Face: https://cryptobriefing.com/jfrog-ai-agent-hugging-face-secrets/
- Cytell daily briefings, 18 Nov – 13 Dec 2026 (Briefing archive on cytell.io)
- Cytell — [ARTEX: The AI Agent That Hacks on Its Own](https://cytell.io/post.html#2026-11-18-artex) (18 Nov 2026)

*This post is for defensive and research purposes. Hunt queries are starting points and need tuning to your environment before use in production alerting.*
