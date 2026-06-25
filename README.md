# Detection Engineering: Part 2 — First Attack Simulation & Detection Rules
### Web Reconnaissance Detection on a Live Range: Nmap · Nikto · OWASP ZAP · Elastic Security

![Project Status](https://img.shields.io/badge/Status-Complete-success)
![Zeek](https://img.shields.io/badge/NSM-Zeek-00ADD8)
![Elastic](https://img.shields.io/badge/SIEM-Elastic%20Security-005571)
![Parrot OS](https://img.shields.io/badge/Attacker-ParrotOS-1DB954)

The first live attack simulation on the range built in
[Part 1](https://github.com/cleversec/detection-engineering-lab-part1).
A Python web server on the Windows target is scanned by three tools from Parrot OS —
Nmap, Nikto, and OWASP ZAP — and the resulting traffic is analyzed in Elastic
Security to build two working detection rules.

**Outcome:** Two validated detection rules deployed in Elastic Security — a custom
query rule detecting Nmap and Nikto reconnaissance activity, and a threshold rule
triggering on abnormal HTTP traffic volume — both MITRE ATT&CK mapped and tested
against live data.

---

## Table of Contents

- [Lab Environment](#lab-environment)
- [Attack Scenario](#attack-scenario)
- [Implementation](#implementation)
- [Detection Engineering](#detection-engineering)
- [Results](#results)
- [What's Next](#whats-next)

---

## Lab Environment

Same range as Part 1 — no changes to the infrastructure.

| Host | Role | IP |
|---|---|---|
| Ubuntu 24.04 | Network Sensor (Zeek) | `192.168.125.134` |
| Parrot OS | Attacker | `192.168.125.135` |
| Windows 11 | Target / Web Server | `192.168.125.136` |

![Architecture](screenshots/Architecture.png)

---

## Attack Scenario

A simple, controlled web reconnaissance chain against a target I own, observed
through a sensor stack I built. The goal here isn't to simulate a sophisticated
attack — it's to build and validate detection logic against known-good data before
moving to noisier, more complex scenarios.

**Attack chain:**
1. Windows target hosts a Python HTTP server on port 8000
2. Parrot OS browses the server to confirm reachability
3. Parrot OS runs Nmap service detection, Nikto web scan, and OWASP ZAP automated
   scan against the target
4. All traffic passes through Zeek on Ubuntu, logged as `zeek.http`
5. Elastic Security is used to analyze the logs and build detection rules

**Why a Python HTTP server:** no authentication, no rate limiting, directory
listings exposed by default — an intentionally weak target that generates clean,
attributable log data for each tool in the chain.

---

## Implementation

### Step 1 — Confirm Zeek Is Running

Before anything touches the network, confirmed the Zeek instance was active and
logging. No traffic worth generating if the sensor isn't watching.

![Zeek Started](screenshots/ubuntu_zeek%20started.png)
*Zeek confirmed running before any scan activity.*

### Step 2 — Stand Up the Target Web Server

On the Windows VM, opened PowerShell and started a Python HTTP server:

```powershell
python -m http.server
```

Server bound to port 8000, serving the current directory.

![Web Server Running](screenshots/windows_web%20server%20is%20running.png)
*Python HTTP server active on port 8000.*

### Step 3 — Confirm Reachability from Parrot OS

From the Parrot OS browser, confirmed the target was accessible at
`http://192.168.125.136:8000` — directory listing visible, including a `Documents`
folder. Basic connectivity confirmed before running any tools.

![Web Server Browser Test](screenshots/parrot_test%20if%20we%20can%20access%20the%20web%20server.png)
*Directory listing accessible from Parrot OS — target confirmed reachable.*

---

### Step 4 — Nmap Service Scan

```bash
sudo nmap -sV -p 8000 192.168.125.136
```

![Nmap Done](screenshots/parrot_nmap%20done.png)

Nmap identified port 8000 as open and fingerprinted the service as
`SimpleHTTPServer` — the Python 2.x module name that newer versions still expose
in the server banner. This banner leak is exactly the kind of passive finding an
attacker uses to profile a target before probing further.

### Step 5 — Nikto Web Scan

```bash
sudo nikto -h 192.168.125.136:8000
```

![Nikto Done](screenshots/parrot_nikto%20done.png)

Nikto returned several findings:
- Confirmed the `SimpleHTTPServer` banner leak identified by Nmap
- Identified the `Downloads` folder as browsable — a directory an attacker could
  use to enumerate files on the host
- Flagged missing security headers

### Step 6 — OWASP ZAP Automated Scan

Launched OWASP ZAP from Parrot OS via:
`Applications → Pentesting → Most Used Tools → OWASP ZAP`

Ran an automated scan against `http://192.168.125.136:8000`.

![ZAP Scan](screenshots/parrot_zap%20scan.png)

ZAP returned 6 alerts — CSP header not set, missing anti-clickjacking header,
server version exposed in HTTP response header, and additional application-layer
findings.

**Note on scope:** ZAP findings are application-layer vulnerability data — missing
headers, configuration weaknesses — a different signal class than the active
reconnaissance activity Nmap and Nikto generate. They warrant a separate detection
rule with different logic, severity, and MITRE mapping. ZAP detection is scoped as
a standalone rule in a follow-up phase.

---

## Detection Engineering

### Analyzing the Data in Elastic Discover

Moved to Elastic Security → Discover, filtered by `event.dataset : zeek.http` to
isolate HTTP traffic from the session.

![Elastic Verbose Result](screenshots/elastic_sorted%20table%20view.png)
*Sorted table view showing key fields across the scan session.*

Opened individual log entries to identify which fields carry investigative signal:

| Field | Value |
|---|---|
| `source.ip` | Attacker IP (Parrot OS) |
| `destination.ip` | Target IP (Windows VM) |
| `event.action` | HTTP method (`GET`) |
| `url.path` | Path being requested on the web server |
| `user_agent.original` | Tool identity / browser fingerprint |

#### Investigating the `user_agent.original` Field Distribution

Before building any rules, checked Field Statistics on `user_agent.original` to
understand what identities the scan traffic was generating.

![Field Statistics](screenshots/elastic_field%20statistics.png)

The **"Other"** category accounted for 48% of records (~2,400 entries) — too large
to ignore before writing detection logic that would run against this dataset. Filtered
it out: event.dataset : zeek.http AND user_agent.original: Nmap

#### Finding Nikto in the Logs

Unlike Nmap, Nikto embeds its name in the paths it probes — visible in both
`url.path` and `url.original`, and also present in `user_agent.original`.
event.dataset : zeek.http AND (url.path: Nikto OR url.original: Nikto)

Cross-checked both queries — 60 entries returned, counts matched, no missed
records.

#### Combined Optimized Query
event.dataset : "zeek.http" AND (url.path: Nikto OR url.original: Nikto OR user_agent.original: Nmap OR user_agent.original: Nikto)
![Combined Query Result](screenshots/elastic_combined%20query%20nmap%20nikto.png)
*68 entries returned — verified correct against known scan activity.*

**Why it's structured this way:**
- Parentheses grouping forces the engine to confirm `zeek.http` membership first,
  then evaluate scanner keywords — correct operator precedence
- Boolean operators (`AND`, `OR`) must be fully capitalized in Elasticsearch KQL
- Nikto coverage spans `url.*` fields and `user_agent.original` — both clauses
  needed to catch scans where Nikto omits the URL signature but identifies itself
  in the user agent

---

### Rule 1 — Custom Query: Web Scanner Activity

**Security → Rules → Create Rule → Custom Query**
event.dataset : "zeek.http" AND (url.path: Nikto OR url.original: Nikto OR user_agent.original: Nmap OR user_agent.original: Nikto)

![About Rule](screenshots/elastic_about%20rule.png)
*Rule name, description, and severity configured.*

**Rule name:** `Web Scanner Activity - Nmap and Nikto`

**Description:**
Detects HTTP traffic matching known Nmap and Nikto scanner signatures in Zeek

HTTP logs. Nmap is identified via user_agent.original containing "Nmap Scripting

Engine"; Nikto is identified via its signature in url.path, url.original, or

user_agent.original.

**Severity:** Low

**MITRE ATT&CK:**

![MITRE Mapping](screenshots/elastic_mitre.png)
*Discovery (TA0007) → Network Service Discovery (T1046)*

**Alert Suppression:**

![Suppression Config](screenshots/elastic_suppression.png)

Suppressed by `destination.ip`, per time period. With 60+ individual log entries
per scan session, no suppression would generate 60+ individual alerts per run —
alert fatigue with zero additional signal. Suppressing by destination IP groups all
scanning activity against the same target into a single alert per time window. If
the same source scans multiple destinations, each destination still generates its
own alert, preserving detection fidelity across targets.

**Schedule:** Runs every 5 minutes

---

### Rule 2 — Threshold: Excessive Web Traffic

A complementary rule to detect abnormally large HTTP request volume — catches
scanning tools that don't identify themselves via known signatures in headers or
URLs.

**Security → Rules → Create Rule → Threshold**
event.dataset : "zeek.http"
![Threshold Alert Config](screenshots/elastic_threshold%20alert.png)

**Group by:** `source.ip`, `destination.ip`

**Threshold:** 1,000 requests

**Rule name:** `Excessive Web Traffic`

**Description:**
Triggers when more than 1000 HTTP requests from a single source IP to a single

destination IP are observed within a 5-minute window. Detects high-volume scanning

or automated tooling that does not identify itself via known scanner signatures.
**Severity:** Medium

**MITRE ATT&CK:** Discovery (TA0007) → Network Service Discovery (T1046)

**Schedule:**
- Runs every 5 minutes
- Additional look-back time: 5 minutes

> **Note on threshold value:** 1,000 requests per 5 minutes fits a controlled home
> lab with known traffic patterns. In a production environment this threshold needs
> to be baselined against legitimate traffic volume — scheduled vulnerability scans,
> patch delivery, monitoring agents — before deployment.

---

### Rule Testing — Rule Preview

Both rules validated using Elastic's Rule Preview before enabling, selecting
**Last 4 days** as the test window. Rule Preview runs detection logic against
historical data without generating live alerts — the correct validation step before
a rule goes live.

![Rule Preview](screenshots/elastic_rule%20preview.png)
*Both rules return results matching the known scan sessions.*

---

### Rules Enabled

![Rules Done](screenshots/elastic_rule%20done.png)
*Both rules created, configured, and enabled.*

---

## Results

### Detection Summary

| Rule | Type | Query | Trigger | MITRE |
|---|---|---|---|---|
| Web Scanner Activity - Nmap and Nikto | Custom Query | Scanner signatures in `zeek.http` | Any match | T1046 |
| Excessive Web Traffic | Threshold | >1,000 requests / 5 min per source→dest pair | Volume | T1046 |

### Scan Activity Captured

| Tool | Log Field | Identifier | Entries |
|---|---|---|---|
| Nmap | `user_agent.original` | `Nmap Scripting Engine` | Confirmed |
| Nikto | `url.path`, `url.original`, `user_agent.original` | `Nikto` | 60 |
| Combined | Both | Both | 68 |

### Findings from Scanned Target

| Finding | Source |
|---|---|
| Port 8000 open, `SimpleHTTPServer` banner leak | Nmap + Nikto |
| Browsable `Downloads` directory | Nikto |
| Missing CSP header | ZAP |
| Missing anti-clickjacking header | ZAP |
| Server version exposed in HTTP response header | ZAP |

---

## What's Next

- [ ] Build ZAP detection rule — application-layer findings require separate logic
      targeting HTTP response codes, header absence, and ZAP's own user agent
      signature
- [ ] Expand attack simulation beyond passive reconnaissance — authenticated
      attacks, file enumeration, reverse shell attempts
- [ ] Build detection rules for PowerShell-based techniques observed in Part 1
      (T1059.001)
- [ ] Introduce Atomic Red Team for structured, repeatable adversary simulation
- [ ] Map all validated detections into a single MITRE ATT&CK coverage matrix

---

## License

MIT License - See [LICENSE](/License) file for details

---

## Contact

**LinkedIn:** https://www.linkedin.com/in/johnwilliamestacio/

Questions? Open an issue or reach out directly.

---

## Acknowledgments

**Tech Stack Credits:**
- [Zeek](https://zeek.org/)
- [Elastic Security](https://www.elastic.co/security)
- [Nmap](https://nmap.org/)
- [Nikto](https://github.com/sullo/nikto)
- [OWASP ZAP](https://www.zaproxy.org/)
- [VMware](https://www.vmware.com/)

---

*Part of an ongoing detection engineering series.*
*[← Part 1: Range Setup](https://github.com/cleversec/detection-engineering-lab-part1)*
