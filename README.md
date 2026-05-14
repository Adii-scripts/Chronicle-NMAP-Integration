# Nmap — Chronicle SOAR Integration

## Overview

Nmap (Network Mapper) is an open source network scanning tool widely used in security operations for host discovery, port scanning, service version detection, operating system fingerprinting, and vulnerability assessment via the Nmap Scripting Engine (NSE). It is a foundational tool in any IR analyst's toolkit, capable of rapidly characterising an unknown host's attack surface and identifying exposed services that represent risk to the environment.

This integration exposes three Chronicle SOAR actions — `QuickScan`, `OSScan`, and `VulnerabilityScan` — that allow SOAR playbooks to run Nmap scans automatically against suspicious hosts and enrich SOAR case entities with structured findings. Enrichment fields include risk verdicts, exposure scores, host classification, OS detection results, compliance violations, and CVE references extracted from NSE script output. Unlike REST API integrations that communicate with an external service over HTTP, this integration runs Nmap as a subprocess directly on the Remote Agent using Python's `subprocess` module, captures XML output via the `-oX -` flag, and parses it with `xml.etree.ElementTree`.

---

## Architecture

The integration follows a strict five-file layered architecture that enforces separation of concerns across every component.

`constants.py` is the single source of truth for every constant used across the integration — scan flags, timeouts, risk port sets, dangerous service definitions, compliance rules, XML tag names, input validation patterns, and exposure score weights. Nothing is hardcoded in any other file; all values are imported from this module. This means any threshold or configuration change requires editing exactly one file.

`auth.py` holds the integration configuration. Because Nmap requires no authentication credentials, this file is intentionally minimal — it defines a `NmapConfiguration` dataclass with a single `additional_options` field and a `get_configuration()` function that extracts it from the SOAR integration settings page. The file exists for architectural consistency with other integrations in the platform and to allow future configuration parameters to be added without restructuring.

`manager.py` contains all business logic. It is the only file in the integration that interacts with Nmap. Unlike REST API integrations which instantiate an HTTP client, this manager communicates with Nmap by building a command list and executing it via `subprocess.run()` with `shell=False` enforced. The `-oX -` flag in every scan command instructs Nmap to write XML output to stdout, which the manager captures and parses with `xml.etree.ElementTree`. The manager also contains all enrichment calculation logic — risk scoring, host classification, compliance checking, unexpected service detection, and recommendation generation. It has zero knowledge of Chronicle SOAR internals.

The three action files — `QuickScan.py`, `OSScan.py`, and `VulnerabilityScan.py` — are Chronicle SOAR entry points and contain zero business logic. Each action reads parameters from the playbook, validates the target, instantiates `NmapManager`, calls the appropriate scan method, attaches the returned enrichment to matching SOAR entities, and ends the action with the risk verdict for playbook branching.

```
Nmap/
├── core/
│   ├── constants.py
│   ├── auth.py
│   └── manager.py
└── actions/
    ├── QuickScan.py
    ├── OSScan.py
    └── VulnerabilityScan.py
```

---

## Prerequisites

1. **Nmap installed on the Remote Agent** — the integration executes the `nmap` binary directly via subprocess. Nmap must be installed and available on the system `PATH` of every Remote Agent that will run these actions. Use the appropriate command for your platform:

   - Ubuntu / Debian: `sudo apt-get install nmap`
   - CentOS / RHEL: `sudo yum install nmap`
   - macOS: `brew install nmap`

   Run `nmap --version` after installation to confirm it is reachable. If Nmap is installed to a non-standard location, update the `NMAP_EXECUTABLE` constant in `constants.py` to the absolute path (e.g. `/usr/local/bin/nmap`) rather than modifying any other file.

2. **Remote Agent configured in Chronicle SOAR** — this integration is designed exclusively for Remote Agents. Nmap must be executed on a host with network access to the scan targets. It cannot run on the cloud SOAR engine.

3. **Elevated privileges for OS detection** — the `OSScan` action uses the `-O` flag, which requires root privileges on Linux or Administrator privileges on Windows. Without elevated privileges the action degrades gracefully: port and service data is still returned, but `os_info` will be `None` and all OS enrichment fields will show `Unknown`. `QuickScan` and `VulnerabilityScan` do not require elevated privileges.

4. **Python dependencies** — the integration requires `TIPCommon` and `SiemplifyAction`, both of which are provided by the Chronicle SOAR platform and do not require separate installation.

---

## Integration Parameters

This integration requires no authentication credentials. Nmap is a locally installed tool and does not use API keys, tokens, or passwords.

| Parameter | Type | Mandatory | Description |
|---|---|---|---|
| `Additional Options` | String | No | Optional extra Nmap flags appended to every scan command. Dangerous tokens (shell metacharacters and `--script-args`) are automatically filtered before reaching the subprocess. Example: `--max-retries 2` |

---

## How to Install the Integration

1. **Verify Nmap is installed on the Remote Agent.** Run `nmap --version` on the Remote Agent host. If Nmap is not installed, use the install commands listed in the Prerequisites section above.

2. **Copy the integration files to the Chronicle SOAR integration directory.** The exact path depends on your SOAR deployment but is typically under the `integrations` directory of the Remote Agent. The folder structure must be preserved exactly as shown in the Architecture section — `core/` and `actions/` must remain as subdirectories of the `Nmap/` root.

3. **Open Chronicle SOAR and navigate to the Integrations marketplace or the custom integrations page.**

4. **Create a new integration instance.** Set the Integration Name to `Nmap`. Leave the `Additional Options` field empty unless custom flags are required for your environment.

5. **Click Test to verify connectivity.** The Ping action will run and confirm that Nmap is reachable on the Remote Agent. If the test fails, verify that Nmap is installed and that the `nmap` binary is on the system `PATH` of the Remote Agent process user.

6. **Save the integration instance.** The integration is now available for use in playbooks.

7. **Add actions to playbooks** by searching for `QuickScan`, `OSScan`, or `VulnerabilityScan` in the playbook action library.

---

## Actions

### QuickScan

**Purpose:** Scans the top 100 most common ports with service version detection for fast IR triage.

**When to use:** `QuickScan` should be the first automated scan in any IR playbook when a suspicious IP address is identified. It answers the question "is this host alive and what is exposed?" without committing to a longer scan. Typical completion time is under 2 minutes on a reachable LAN or VPN host.

**Input parameters:**

| Parameter | Type | Mandatory | Description |
|---|---|---|---|
| `Target` | String | Yes | IP address or hostname to scan |
| `Additional Options` | String | No | Extra Nmap flags appended to the scan command. Default empty. |

**Nmap command executed:**

```
nmap -F -sV -T4 -v -oX - {target}
```

**Enrichment fields:**

| Field | Description |
|---|---|
| `NMAP_QS_Verdict` | Risk verdict: `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `CLEAN`, or `DOWN` |
| `NMAP_QS_Verdict_Reason` | Human-readable explanation of why the verdict was assigned |
| `NMAP_QS_Host_Status` | Host reachability status: `up` or `down` |
| `NMAP_QS_Open_Port_Count` | Number of open ports detected |
| `NMAP_QS_Open_Ports` | Comma-separated list of open port numbers |
| `NMAP_QS_Services` | Comma-separated list of service names on open ports |
| `NMAP_QS_Dangerous_Services` | Comma-separated list of dangerous services in `Name (port)` format |
| `NMAP_QS_Dangerous_Service_Count` | Number of dangerous services detected |
| `NMAP_QS_Exposure_Score` | Weighted exposure score formatted as `score/100` |
| `NMAP_QS_Recommended_Actions` | Numbered list of remediation recommendations |
| `NMAP_QS_Scan_Timestamp` | ISO 8601 timestamp of when the scan completed |

**Verdict values:**

| Verdict | Condition |
|---|---|
| `HIGH` | Dangerous services present and exposure score ≥ 60 |
| `MEDIUM` | Dangerous services present, or exposure score ≥ 50 |
| `LOW` | Open ports detected with no high-risk indicators |
| `CLEAN` | Host is up with no open ports detected |
| `DOWN` | Host did not respond to scan probes |

**Playbook branching:** The second argument to `siemplify.end()` is the verdict string. Branch `CLEAN` or `LOW` to log and close, `MEDIUM` to notify the analyst, `HIGH` to escalate and run `OSScan`, and `DOWN` to verify host reachability via an alternate method.

---

### OSScan

**Purpose:** Identifies the operating system running on the target host and classifies the host type based on its open service profile.

**When to use:** `OSScan` should follow a `QuickScan` that returned a `HIGH` or `MEDIUM` verdict. It provides the OS context needed to assess whether detected services are expected for the host type and whether the OS is end-of-life. Typical completion time is 2–4 minutes.

**Input parameters:**

| Parameter | Type | Mandatory | Description |
|---|---|---|---|
| `Target` | String | Yes | IP address or hostname to scan |
| `Additional Options` | String | No | Extra Nmap flags appended to the scan command. Default empty. |

**Nmap command executed:**

```
nmap -O -sV -T4 -v -oX - {target}
```

**Elevated privileges note:** OS detection via the `-O` flag requires root privileges on Linux or Administrator privileges on Windows on the Remote Agent. Without these privileges, Nmap will still complete the scan and return port and service data, but `os_info` will be `None` and all OS-related enrichment fields (`NMAP_OS_Name`, `NMAP_OS_Family`, `NMAP_OS_Accuracy`) will show `Unknown`. The action does not fail — it degrades gracefully.

**Enrichment fields:**

| Field | Description |
|---|---|
| `NMAP_OS_Verdict` | Risk verdict for this scan |
| `NMAP_OS_Verdict_Reason` | Human-readable explanation of the verdict |
| `NMAP_OS_Host_Status` | Host reachability status: `up` or `down` |
| `NMAP_OS_Open_Port_Count` | Number of open ports detected |
| `NMAP_OS_Open_Ports` | Comma-separated list of open port numbers |
| `NMAP_OS_Services` | Comma-separated list of service names on open ports |
| `NMAP_OS_Dangerous_Services` | Comma-separated list of dangerous services in `Name (port)` format |
| `NMAP_OS_Dangerous_Service_Count` | Number of dangerous services detected |
| `NMAP_OS_Exposure_Score` | Weighted exposure score formatted as `score/100` |
| `NMAP_OS_Recommended_Actions` | Numbered list of remediation recommendations |
| `NMAP_OS_Scan_Timestamp` | ISO 8601 timestamp of when the scan completed |
| `NMAP_OS_Host_Classification` | Inferred host type: e.g. `Web Server`, `Database Server`, `RDP Server` |
| `NMAP_OS_Classification_Reason` | Explanation of which ports triggered the classification |
| `NMAP_OS_Family` | Derived OS family: `Windows`, `Linux`, `macOS`, `Cisco`, etc. |
| `NMAP_OS_Name` | Full OS name string from Nmap (e.g. `Linux 4.15`). `Unknown` if OS detection was inconclusive. |
| `NMAP_OS_Accuracy` | OS detection confidence percentage. `N/A` if OS detection was inconclusive. |
| `NMAP_OS_EOL_Warning` | `YES — immediate upgrade required` if the OS is end-of-life, otherwise `No` |
| `NMAP_OS_Unexpected_Services` | Newline-separated list of services unexpected for the detected OS type, or `None detected` |
| `NMAP_OS_Attack_Surface_Summary` | Single-paragraph plain-English summary of the host's attack surface |

**Verdict values:**

| Verdict | Condition |
|---|---|
| `HIGH` | Dangerous services with exposure ≥ 60, or an end-of-life OS detected |
| `MEDIUM` | Dangerous services present, exposure ≥ 50, or unexpected services for the OS type |
| `LOW` | Open ports with no high-risk indicators |
| `CLEAN` | Host is up with no open ports detected |
| `DOWN` | Host did not respond to scan probes |

End-of-life OS detection escalates the verdict to `HIGH` regardless of port findings, because EOL systems no longer receive security patches and represent unmitigated risk.

**Playbook branching:** Branch `HIGH` or `CRITICAL` to run `VulnerabilityScan`, `MEDIUM` to route to analyst review, `LOW` or `CLEAN` to document and close.

---

### VulnerabilityScan

**Purpose:** Runs NSE vulnerability scripts against all detected services to identify known CVEs and confirm or rule out exploitable vulnerabilities.

**When to use:** `VulnerabilityScan` should follow an `OSScan` that returned a `HIGH` or `CRITICAL` verdict, or when a specific service known to be vulnerable is detected. NSE scripts probe each service individually against known CVE patterns. Typical completion time is 5–15 minutes depending on the number of open services and network latency.

**Input parameters:**

| Parameter | Type | Mandatory | Description |
|---|---|---|---|
| `Target` | String | Yes | IP address or hostname to scan |
| `Additional Options` | String | No | Extra Nmap flags appended to the scan command. Default empty. |

**Nmap command executed:**

```
nmap -sV --script vuln -T4 -v -oX - {target}
```

> **⚠ Timeout warning:** The SOAR playbook action timeout **must** be configured to at least **20 minutes** for this action. The default SOAR action timeout is typically shorter and will cause premature termination of the scan before NSE scripts complete. Configure the timeout on the action block in the playbook editor before deploying.

**Enrichment fields:**

| Field | Description |
|---|---|
| `NMAP_VS_Verdict` | Risk verdict for this scan |
| `NMAP_VS_Verdict_Reason` | Human-readable explanation of the verdict |
| `NMAP_VS_Host_Status` | Host reachability status: `up` or `down` |
| `NMAP_VS_Open_Port_Count` | Number of open ports detected |
| `NMAP_VS_Open_Ports` | Comma-separated list of open port numbers |
| `NMAP_VS_Services` | Comma-separated list of service names on open ports |
| `NMAP_VS_Dangerous_Services` | Comma-separated list of dangerous services in `Name (port)` format |
| `NMAP_VS_Dangerous_Service_Count` | Number of dangerous services detected |
| `NMAP_VS_Exposure_Score` | Weighted exposure score formatted as `score/100` |
| `NMAP_VS_Scan_Timestamp` | ISO 8601 timestamp of when the scan completed |
| `NMAP_VS_Host_Classification` | Inferred host type based on open service profile |
| `NMAP_VS_Classification_Reason` | Explanation of which ports triggered the classification |
| `NMAP_VS_OS_Family` | Derived OS family from Nmap OS detection |
| `NMAP_VS_OS_Name` | Full OS name string. `Unknown` if OS detection was inconclusive. |
| `NMAP_VS_OS_Accuracy` | OS detection confidence percentage. `N/A` if inconclusive. |
| `NMAP_VS_EOL_Warning` | `YES — immediate upgrade required` if the OS is end-of-life, otherwise `No` |
| `NMAP_VS_Unexpected_Services` | Newline-separated list of services unexpected for the detected OS type |
| `NMAP_VS_Vuln_Count` | Total number of vulnerability findings across all ports |
| `NMAP_VS_Critical_Vuln_Count` | Number of confirmed `VULNERABLE` findings |
| `NMAP_VS_Likely_Vuln_Count` | Number of `LIKELY_VULNERABLE` findings |
| `NMAP_VS_Critical_Vulns` | Comma-separated NSE script IDs with `VULNERABLE` state |
| `NMAP_VS_All_Vulns` | Comma-separated NSE script IDs for all findings |
| `NMAP_VS_CVEs` | Comma-separated deduplicated CVE identifiers across all findings |
| `NMAP_VS_Vulnerable_Ports` | Comma-separated port numbers that have vulnerability findings |
| `NMAP_VS_Compliance_Flags` | Newline-separated compliance violations, or `None detected` |
| `NMAP_VS_Attack_Surface_Summary` | Single-paragraph plain-English summary of the host's attack surface |
| `NMAP_VS_Recommended_Actions` | Numbered list of remediation recommendations including CVE-specific patch actions |

**Verdict values:**

| Verdict | Condition |
|---|---|
| `CRITICAL` | One or more NSE scripts returned `VULNERABLE` state — confirmed exploitable vulnerability |
| `HIGH` | One or more NSE scripts returned `LIKELY_VULNERABLE` state — strong indicators requiring investigation |
| `MEDIUM` | Dangerous services detected but no confirmed or likely vulnerabilities |
| `LOW` | No vulnerabilities detected but exposure score ≥ 50 |
| `CLEAN` | No vulnerabilities detected and low exposure score |
| `DOWN` | Host did not respond to scan probes |

**Playbook branching:** Branch `CRITICAL` to immediate containment actions (isolate host, create Jira ticket, notify on-call), `HIGH` to analyst investigation and patch planning, `MEDIUM` to scheduled review, `LOW` or `CLEAN` to documentation and close.

---

## Recommended Playbook Flow

```
Suspicious IP detected in SOAR case
        ↓
    QuickScan
        ↓
  ┌─────┴──────────┬──────────────┐
CLEAN/LOW        MEDIUM          HIGH
  ↓                ↓               ↓
Log and close   Notify analyst   OSScan
                                   ↓
                          ┌─────────┴──────────┐
                        MEDIUM               HIGH/CRITICAL
                          ↓                     ↓
                     Analyst review       VulnerabilityScan
                                                ↓
                                     ┌──────────┴──────────┐
                                   HIGH                 CRITICAL
                                     ↓                     ↓
                               Patch planning       Immediate containment
                                                    + Jira ticket
                                                    + Teams notification
```

The three Nmap actions integrate naturally with other Chronicle SOAR integrations. On a `CRITICAL` verdict from `VulnerabilityScan`, a Jira action can automatically create a patch ticket with the CVE list and recommended actions pre-populated from enrichment fields. A Microsoft Teams action can notify the on-call analyst with the attack surface summary. On a parallel branch, a Cuckoo action can submit any associated file indicators for dynamic malware analysis while the Nmap scan characterises the network-facing exposure of the same host.

---

## Verdict Reference

| Verdict | Meaning | Recommended Action |
|---|---|---|
| `CRITICAL` | Confirmed exploitable vulnerability detected | Isolate host immediately |
| `HIGH` | High-risk services, EOL OS, or likely vulnerabilities | Escalate to senior analyst |
| `MEDIUM` | Dangerous services or unexpected exposure | Analyst investigation |
| `LOW` | Open ports, no high-risk indicators | Monitor and document |
| `CLEAN` | No significant findings | Log and close |
| `DOWN` | Host did not respond | Verify reachability via alternate method |

---

## Risk Classification Reference

### High Risk Ports

Open ports in this set contribute a +20 point bonus to the exposure score on top of the base per-port weight and will trigger at minimum a `MEDIUM` verdict.

| Port | Service | Reason |
|---|---|---|
| 21 | FTP | Transmits credentials in plaintext — replace with SFTP |
| 23 | Telnet | Transmits all data in plaintext — replace with SSH |
| 445 | SMB | Commonly exploited for lateral movement and ransomware |
| 3389 | RDP | Frequently targeted for brute force and RCE exploits |
| 4444 | Metasploit default | Default Metasploit listener port — likely malicious |
| 5900 | VNC | Remote desktop protocol with historically weak authentication |
| 6667 | IRC | Commonly used by malware for C2 communication |

### Compliance Rules

These rules are evaluated during `VulnerabilityScan`. A violation string is added to `NMAP_VS_Compliance_Flags` for each open port that matches a rule.

| Port | Framework | Requirement | Description |
|---|---|---|---|
| 23 | PCI-DSS | 2.2.1 | Telnet transmits data in plaintext — insecure protocol prohibited |
| 21 | PCI-DSS | 2.2.1 | FTP transmits credentials in plaintext — insecure protocol prohibited |
| 3389 | CIS | Control 4 | RDP exposed externally — restrict administrative access |
| 5900 | PCI-DSS | 2.2.1 | VNC exposed — insecure remote access protocol |
| 445 | CIS | Control 9 | SMB exposed — limit and control network ports |

---

## Security Notes

- **Command injection prevention:** The `Target` parameter is validated against a strict whitelist regex (`^[a-zA-Z0-9.\-:/\[\]]+$`) at both the action layer and the manager layer before it reaches the subprocess. This defence-in-depth approach ensures a malformed or injected target is rejected before it can influence the command. `shell=False` is enforced on all `subprocess.run()` calls — the `nmap` binary is executed directly without shell interpretation, meaning shell metacharacters in any argument have no effect.

- **Token sanitisation:** Analyst-supplied additional options from the `Additional Options` parameter are split into individual tokens and filtered before use. Any token containing a shell metacharacter (`;`, `|`, `&`, `$`) or starting with `--script-args` is silently removed. The remaining safe tokens are appended to the command list, never concatenated into a shell string.

- **No credentials:** This integration stores no API keys, passwords, or tokens. The only configurable parameter is an optional string of additional Nmap flags. There is nothing sensitive to protect in the integration configuration.

- **`MOCK_MODE`:** `manager.py` contains a `MOCK_MODE` constant at the top of the file that **must be set to `False` before deploying to production**. When `True`, the integration returns pre-built mock data without executing any real Nmap commands or sending any network traffic. This constant exists for development and testing only. Leaving it `True` in production will cause all three actions to return the same static mock results regardless of the actual target.

---

## Developer Notes

**Mock mode:** Setting `MOCK_MODE = True` in `manager.py` enables local testing without a Remote Agent or a live Nmap installation. Each of the three scan types has its own realistic mock XML string (`MOCK_QUICK_SCAN_XML`, `MOCK_OS_SCAN_XML`, `MOCK_VULN_SCAN_XML`) defined as module-level constants. These strings mirror real Nmap XML output structure and include a host with open ports, OS detection results, and NSE vulnerability findings. Set `MOCK_MODE = False` before deploying to any environment where real scans are expected.

**Adding new scan types:** New scan types follow the same pattern as the existing three. Add a flag list constant and a timeout constant to `constants.py`. Add a realistic mock XML string to `manager.py`. Add a `_parse_*` method if the new scan type produces output that requires a new parser, add a `_build_*_enrichment` method that returns a flat `Dict[str, str]`, and add a public scan method that follows the validate → mock check → build command → run → parse → enrich → return tuple pattern. Finally, create a new action file in `actions/` following the same structure as `QuickScan.py`.

**Customising risk thresholds:** `HIGH_RISK_PORTS`, `MEDIUM_RISK_PORTS`, `DANGEROUS_SERVICES`, `COMPLIANCE_RULES`, and the exposure score weights (`EXPOSURE_WEIGHT_PER_PORT`, `EXPOSURE_WEIGHT_HIGH_RISK_PORT`, `EXPOSURE_WEIGHT_MEDIUM_RISK_PORT`) are all defined in `constants.py`. Adjusting any of these values requires editing only that one file — no changes to `manager.py` or any action file are needed.

**Testing:** All three scan types can be tested locally using mock mode without Chronicle SOAR access or a real Nmap installation. Instantiate `NmapManager` with a `NmapConfiguration()`, call `quick_scan()`, `os_scan()`, or `vulnerability_scan()` with any valid IP address as the target, and inspect the returned `(result, enrichment)` tuple. The `result` dict contains the full structured scan output and the `enrichment` dict contains the flat string fields that would be written to the SOAR entity. Confirm that `MOCK_MODE = True` is set in `manager.py` before running local tests.
