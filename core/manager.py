"""
Business logic orchestrator for the Nmap Chronicle SOAR integration.

Unlike REST API integrations which instantiate an HTTP client, this manager
runs Nmap as a subprocess and parses its XML output. It has zero knowledge of
Chronicle SOAR internals — no SiemplifyAction, no output_handler, no SOAR
imports of any kind. All SOAR interaction is handled exclusively by the action
files in the actions/ directory.

Responsibilities:
  - Validate and sanitise scan targets and analyst-supplied flags.
  - Build Nmap command lists and execute them via subprocess with shell=False.
  - Parse Nmap XML output using xml.etree.ElementTree.
  - Calculate risk verdicts, exposure scores, host classifications, compliance
    violations, and recommended actions.
  - Return a tuple of (full_result_dict, flat_enrichment_dict) from every
    public scan method so the action layer has both structured data and
    Chronicle SOAR-compatible string enrichment fields.
"""

# Standard library
import logging
import subprocess
import warnings
import xml.etree.ElementTree as ET
from datetime import datetime
from typing import Any, Dict, List, Optional, Tuple

# Local
from .auth import NmapConfiguration
from .constants import (
    ALLOWED_TARGET_PATTERN,
    COMPLIANCE_RULES,
    DANGEROUS_SERVICES,
    EOL_OPERATING_SYSTEMS,
    EXPOSURE_MAX_SCORE,
    EXPOSURE_WEIGHT_HIGH_RISK_PORT,
    EXPOSURE_WEIGHT_MEDIUM_RISK_PORT,
    EXPOSURE_WEIGHT_PER_PORT,
    HIGH_RISK_PORTS,
    HOST_CLASSIFICATION_PORTS,
    HOST_DOWN,
    HOST_UP,
    MAX_TARGET_LENGTH,
    MEDIUM_RISK_PORTS,
    MOCK_TARGET,
    NMAP_EXECUTABLE,
    OS_SCAN_FLAGS,
    OS_SCAN_TIMEOUT,
    PORT_OPEN,
    QUICK_SCAN_FLAGS,
    QUICK_SCAN_TIMEOUT,
    VERDICT_CLEAN,
    VERDICT_CRITICAL,
    VERDICT_DOWN,
    VERDICT_HIGH,
    VERDICT_LOW,
    VERDICT_MEDIUM,
    VULN_SCAN_FLAGS,
    VULN_SCAN_TIMEOUT,
    VULN_STATE_LIKELY,
    VULN_STATE_NOT,
    VULN_STATE_VULNERABLE,
    XML_ADDRESS,
    XML_ATTR_ACCURACY,
    XML_ATTR_ADDR,
    XML_ATTR_ADDRTYPE,
    XML_ATTR_EXTRAINFO,
    XML_ATTR_ID,
    XML_ATTR_NAME,
    XML_ATTR_OUTPUT,
    XML_ATTR_PORTID,
    XML_ATTR_PRODUCT,
    XML_ATTR_PROTOCOL,
    XML_ATTR_STATE,
    XML_ATTR_VERSION,
    XML_ELEM,
    XML_HOST,
    XML_HOSTNAME,
    XML_HOSTNAMES,
    XML_OS,
    XML_OSMATCH,
    XML_PORT,
    XML_PORTS,
    XML_SCRIPT,
    XML_SERVICE,
    XML_STATE,
    XML_STATUS,
    XML_TABLE,
)


# ---------------------------------------------------------------------------
# Module-level configuration
# ---------------------------------------------------------------------------

# SET THIS TO False BEFORE DEPLOYING TO PRODUCTION.
# When True, all three public scan methods return pre-built mock results
# instead of executing real Nmap commands. This allows the integration to be
# tested inside Chronicle SOAR without Nmap installed on the Remote Agent and
# without sending any traffic to real hosts.
MOCK_MODE = True

# Module-level logger. Used for internal debug/warning messages that should
# surface in execution logs but must NOT appear on the SOAR case timeline.
# The SOAR case timeline is written to exclusively via siemplify.LOGGER in the
# action files — this logger is for manager-internal diagnostics only.
logger = logging.getLogger(__name__)


# ---------------------------------------------------------------------------
# Mock XML fixtures
# ---------------------------------------------------------------------------

# Realistic Nmap XML for quick scan — host up, four ports, no OS, no scripts.
MOCK_QUICK_SCAN_XML: str = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -F -sV -T4 -v -oX - 192.168.1.1" start="1715000000" version="7.94">
  <host starttime="1715000001" endtime="1715000060">
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="test-host.internal" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.4" extrainfo="protocol 2.0"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.41" extrainfo="(Ubuntu)"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="" version="" extrainfo=""/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open" reason="syn-ack"/>
        <service name="ms-wbt-server" product="" version="" extrainfo=""/>
      </port>
    </ports>
  </host>
</nmaprun>"""

# Realistic Nmap XML for OS scan — identical to quick scan plus OS detection.
MOCK_OS_SCAN_XML: str = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -O -sV -T4 -v -oX - 192.168.1.1" start="1715000000" version="7.94">
  <host starttime="1715000001" endtime="1715000120">
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="test-host.internal" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.4" extrainfo="protocol 2.0"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.41" extrainfo="(Ubuntu)"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="" version="" extrainfo=""/>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open" reason="syn-ack"/>
        <service name="ms-wbt-server" product="" version="" extrainfo=""/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 4.15" accuracy="94"/>
    </os>
  </host>
</nmaprun>"""

# Realistic Nmap XML for vulnerability scan — OS detection plus NSE script output.
# Port 445 carries a confirmed MS17-010 (EternalBlue) finding.
# Port 80 carries a likely Shellshock finding.
MOCK_VULN_SCAN_XML: str = """<?xml version="1.0" encoding="UTF-8"?>
<nmaprun scanner="nmap" args="nmap -sV --script vuln -T4 -v -oX - 192.168.1.1" start="1715000000" version="7.94">
  <host starttime="1715000001" endtime="1715000600">
    <status state="up" reason="echo-reply"/>
    <address addr="192.168.1.1" addrtype="ipv4"/>
    <hostnames>
      <hostname name="test-host.internal" type="PTR"/>
    </hostnames>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open" reason="syn-ack"/>
        <service name="ssh" product="OpenSSH" version="8.4" extrainfo="protocol 2.0"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open" reason="syn-ack"/>
        <service name="http" product="Apache httpd" version="2.4.41" extrainfo="(Ubuntu)"/>
        <script id="http-vuln-shellshock" output="LIKELY_VULNERABLE">
          <table key="http-vuln-shellshock">
            <elem key="state">LIKELY_VULNERABLE</elem>
            <elem key="description">Web server may be vulnerable to Shellshock (CVE-2014-6271)</elem>
            <elem key="refs">CVE-2014-6271&#xa;CVE-2014-7169</elem>
          </table>
        </script>
      </port>
      <port protocol="tcp" portid="445">
        <state state="open" reason="syn-ack"/>
        <service name="microsoft-ds" product="" version="" extrainfo=""/>
        <script id="smb-vuln-ms17-010" output="VULNERABLE">
          <table key="smb-vuln-ms17-010">
            <elem key="state">VULNERABLE</elem>
            <elem key="description">Remote Code Execution vulnerability in Microsoft SMBv1</elem>
            <elem key="refs">CVE-2017-0143&#xa;CVE-2017-0144</elem>
          </table>
        </script>
      </port>
      <port protocol="tcp" portid="3389">
        <state state="open" reason="syn-ack"/>
        <service name="ms-wbt-server" product="" version="" extrainfo=""/>
      </port>
    </ports>
    <os>
      <osmatch name="Linux 4.15" accuracy="94"/>
    </os>
  </host>
</nmaprun>"""


# ---------------------------------------------------------------------------
# NmapManager class
# ---------------------------------------------------------------------------

class NmapManager:
    """
    Orchestrates Nmap execution and result parsing for the Chronicle SOAR
    integration.

    This class is the sole interface between the SOAR action layer and the
    Nmap subprocess. It handles command construction, subprocess execution,
    XML parsing, enrichment calculation, and verdict determination. It has
    no knowledge of Chronicle SOAR internals.

    All public methods return a tuple of:
        - result (Dict[str, Any]): Full structured scan result for JSON storage.
        - enrichment (Dict[str, str]): Flat string-only dict for SOAR entity
          enrichment. Chronicle SOAR requires all enrichment values to be strings.
    """

    def __init__(self, config: NmapConfiguration) -> None:
        """
        Initialise the manager with integration configuration.

        Args:
            config: NmapConfiguration dataclass from get_configuration().
                    Holds any analyst-supplied additional flags from the
                    SOAR integration settings page.
        """
        self._config = config

    # -----------------------------------------------------------------------
    # Validation and command building
    # -----------------------------------------------------------------------

    def _validate_target(self, target: str) -> Tuple[bool, str]:
        """
        Validate a scan target before it is passed to the subprocess layer.

        Three sequential checks are applied, each addressing a distinct
        security or correctness concern:

          1. Empty check — an empty target would produce a malformed Nmap
             command that either errors or scans an unintended host.
          2. Length check — enforces the RFC 1035 maximum hostname length of
             253 characters to reject obviously malformed inputs early.
          3. Pattern check — the critical security gate. The target is matched
             against a strict whitelist regex that permits only characters
             legitimately present in IP addresses and hostnames. This prevents
             OS command injection via the target parameter. A blacklist approach
             is explicitly avoided because blacklists are incomplete by
             definition and can be bypassed with encoding tricks.

        Args:
            target: The raw target string extracted from the playbook parameter,
                    with leading/trailing whitespace already stripped by the caller.

        Returns:
            Tuple of (bool, str):
                (True, "")               — all checks passed, target is safe.
                (False, "<error message>") — a check failed; message is suitable
                                            for display in the SOAR case timeline.
        """
        if not target:
            return (False, "Target cannot be empty — provide an IP address or hostname")

        if len(target) > MAX_TARGET_LENGTH:
            return (
                False,
                f"Target exceeds maximum allowed length of {MAX_TARGET_LENGTH} "
                "characters per RFC 1035",
            )

        # SECURITY CRITICAL: This is the primary injection prevention gate.
        # The whitelist regex permits only characters valid in IPv4 addresses,
        # IPv6 addresses (colons, brackets), and DNS hostnames (alphanumeric,
        # dots, hyphens). Any shell metacharacter — space, semicolon, pipe,
        # ampersand, dollar, backtick, quote — will cause this check to fail
        # and the target will never reach the subprocess.
        if not ALLOWED_TARGET_PATTERN.match(target):
            return (
                False,
                "Target contains invalid characters. Only alphanumeric characters, "
                "dots, hyphens, colons, and brackets are permitted — this is a "
                "security requirement to prevent command injection",
            )

        return (True, "")

    def _parse_additional_options(self, options_str: str) -> List[str]:
        """
        Parse and sanitise analyst-supplied additional Nmap flags.

        Even though shell=False prevents shell interpretation of the command
        list, individual tokens that contain shell metacharacters could still
        cause unexpected behaviour if Nmap passes them to a sub-process or
        if the token is later logged and interpreted. This method filters out
        any token that contains characters commonly used for injection attacks.

        Filtered patterns:
          - Tokens starting with "--script-args": could inject arbitrary data
            into NSE scripts, potentially causing unintended script behaviour.
          - Tokens containing ";", "|", "&", "$": shell metacharacters that
            could be used for command injection even within individual flags
            if the execution context ever changes.

        Args:
            options_str: Raw additional options string from NmapConfiguration.

        Returns:
            List of sanitised flag tokens, or an empty list if options_str
            is empty or all tokens were filtered out.
        """
        if not options_str.strip():
            return []

        tokens = options_str.split()

        # Filter tokens that could be used for injection even within flags.
        # shell=False prevents shell expansion but defence-in-depth requires
        # we also sanitise individual tokens before they reach the subprocess.
        safe_tokens = [
            token for token in tokens
            if not token.startswith("--script-args")
            and ";" not in token
            and "|" not in token
            and "&" not in token
            and "$" not in token
        ]

        filtered_count = len(tokens) - len(safe_tokens)
        if filtered_count > 0:
            logger.warning(
                f"_parse_additional_options: filtered {filtered_count} potentially "
                "dangerous token(s) from analyst-supplied additional options"
            )

        return safe_tokens

    def _build_command(
        self,
        flags: List[str],
        target: str,
        additional_options: Optional[List[str]] = None,
    ) -> List[str]:
        """
        Assemble the complete Nmap command as a list of strings.

        The command is always built as a list, never as a single string.
        This is a security requirement: subprocess.run() with shell=False
        and a list argument bypasses the system shell entirely, preventing
        any shell interpretation of the arguments regardless of their content.

        Command structure:
            [nmap_executable, *scan_flags, *additional_options, target]

        The target is always the final element. Nmap interprets the last
        non-flag argument as the target specification.

        Args:
            flags:              Scan-type-specific flags from constants.py
                                (QUICK_SCAN_FLAGS, OS_SCAN_FLAGS, or VULN_SCAN_FLAGS).
            target:             Validated target IP address or hostname.
            additional_options: Sanitised list of extra flags from the analyst.
                                Defaults to None (no extra flags appended).

        Returns:
            Complete command list ready to pass to subprocess.run().
        """
        command: List[str] = [NMAP_EXECUTABLE]
        command.extend(flags)

        if additional_options:
            command.extend(additional_options)

        # Target must always be the last element. The command must always be a
        # list, never a string. shell=False is enforced in _run_nmap to prevent
        # injection — passing a list with shell=False means the OS executes
        # nmap directly with each list element as a separate argv entry.
        command.append(target)

        return command

    # -----------------------------------------------------------------------
    # Subprocess execution
    # -----------------------------------------------------------------------

    def _run_nmap(self, command: List[str], timeout: int) -> str:
        """
        Execute an Nmap command as a subprocess and return its stdout.

        This method is the only place in the integration where a subprocess
        is spawned. All security controls for subprocess execution are
        centralised here.

        Subprocess approach:
            Nmap is invoked directly via subprocess.run() with the command
            provided as a list. The -oX - flags in every scan command instruct
            Nmap to write XML output to stdout, which is captured via
            capture_output=True and returned as a string for XML parsing.

        Args:
            command: Complete command list from _build_command(). Must be a
                     list — never a string.
            timeout: Maximum seconds to wait before raising TimeoutExpired.
                     Always sourced from constants.py, never hardcoded.

        Returns:
            Nmap XML output as a string (stdout of the subprocess).

        Raises:
            Exception: If Nmap produces no output (unreachable target, not
                       installed, or scan blocked by firewall).
            Exception: If the scan exceeds the timeout.
            Exception: If the Nmap executable is not found on the system PATH.
            Exception: If the process lacks permission to run Nmap.
        """
        logger.debug("Executing Nmap command: %s", " ".join(command))

        try:
            # ----------------------------------------------------------------
            # SECURITY CRITICAL — shell=False is mandatory and must NEVER be
            # changed to shell=True under any circumstances.
            #
            # shell=True passes the command to the system shell (/bin/sh or
            # cmd.exe), which would interpret shell metacharacters in any
            # argument — including the target — enabling command injection.
            #
            # shell=False with a list argument bypasses the shell entirely.
            # The OS executes the nmap binary directly with each list element
            # passed as a separate argv entry. No shell expansion occurs.
            # ----------------------------------------------------------------
            result = subprocess.run(
                command,
                capture_output=True,
                text=True,
                timeout=timeout,
                shell=False,  # SECURITY CRITICAL — see comment above
            )

            # Non-zero return code does not always mean failure — Nmap returns
            # non-zero for some valid scan results (e.g. when a host is down).
            # Log the stderr for diagnostics and continue to output evaluation.
            if result.returncode != 0:
                logger.warning(
                    "Nmap exited with non-zero return code %d. stderr: %s",
                    result.returncode,
                    result.stderr.strip() if result.stderr else "(empty)",
                )

            # Always log stderr if present — never silently ignore it.
            # Nmap writes progress and warning messages to stderr even on
            # successful scans; these are valuable for diagnosing scan issues.
            if result.stderr and result.stderr.strip():
                logger.warning("Nmap stderr output: %s", result.stderr.strip())

            if not result.stdout or not result.stdout.strip():
                raise Exception(
                    "Nmap produced no output — the target may be unreachable, "
                    "Nmap may not be installed, or the scan was blocked by a firewall"
                )

            return result.stdout

        except subprocess.TimeoutExpired:
            raise Exception(
                f"Nmap scan timed out after {timeout} seconds — consider "
                "reducing scan scope or increasing the timeout parameter"
            )

        except FileNotFoundError:
            raise Exception(
                f"Nmap executable not found at '{NMAP_EXECUTABLE}' — ensure "
                "Nmap is installed on the Remote Agent and available on the system PATH"
            )

        except PermissionError:
            raise Exception(
                "Permission denied running Nmap — the Remote Agent may lack "
                "sufficient privileges for this scan type"
            )

    # -----------------------------------------------------------------------
    # XML parsing
    # -----------------------------------------------------------------------

    def _parse_host_info(self, host_elem: ET.Element) -> Dict[str, Any]:
        """
        Extract top-level host metadata from an Nmap host XML element.

        Args:
            host_elem: The <host> XML element from the parsed Nmap output.

        Returns:
            Dict with keys:
                status       (str): "up" or "down" from the <status> element.
                address      (str): IP address from the first <address> element.
                address_type (str): Address type, typically "ipv4" or "ipv6".
                hostnames    (List[str]): All resolved hostnames for this host.
        """
        # XML_STATUS targets the <status> element which is a direct child of
        # <host> and carries the state attribute ("up"/"down"). XML_STATE targets
        # the <state> element inside <port> elements and is incorrect here —
        # using it would silently return None and fall back to HOST_DOWN for
        # every host regardless of actual reachability.
        status_elem = host_elem.find(XML_STATUS)
        status: str = (
            status_elem.get(XML_ATTR_STATE, HOST_DOWN)
            if status_elem is not None
            else HOST_DOWN
        )

        address_elem = host_elem.find(XML_ADDRESS)
        address: str = address_elem.get(XML_ATTR_ADDR, "") if address_elem is not None else ""
        address_type: str = address_elem.get(XML_ATTR_ADDRTYPE, "") if address_elem is not None else ""

        hostnames_elem = host_elem.find(XML_HOSTNAMES)
        hostnames: List[str] = []
        if hostnames_elem is not None:
            for hn in hostnames_elem.findall(XML_HOSTNAME):
                name = hn.get(XML_ATTR_NAME, "")
                if name:
                    hostnames.append(name)

        return {
            "status": status,
            "address": address,
            "address_type": address_type,
            "hostnames": hostnames,
        }

    def _parse_ports(self, host_elem: ET.Element) -> List[Dict[str, Any]]:
        """
        Extract all port entries from an Nmap host XML element.

        Iterates the <ports><port> elements and extracts port number, protocol,
        state, and service details. Ports are returned sorted by port number
        ascending so enrichment fields present data in a consistent order.

        Args:
            host_elem: The <host> XML element from the parsed Nmap output.

        Returns:
            List of port dicts, each containing:
                portid    (int): Port number.
                protocol  (str): "tcp" or "udp".
                state     (str): "open", "closed", or "filtered".
                service   (str): Service name (e.g. "ssh", "http").
                product   (str): Product name (e.g. "OpenSSH"), or "".
                version   (str): Version string (e.g. "8.4"), or "".
                extrainfo (str): Extra service info, or "".
        """
        ports: List[Dict[str, Any]] = []

        # Using XML_PORTS constant instead of hardcoded string — consistent with
        # the integration's XML constant pattern defined in constants.py.
        ports_elem = host_elem.find(XML_PORTS)
        if ports_elem is None:
            return ports

        for port_elem in ports_elem.findall(XML_PORT):
            portid: int = int(port_elem.get(XML_ATTR_PORTID, 0))
            protocol: str = port_elem.get(XML_ATTR_PROTOCOL, "")

            state_elem = port_elem.find(XML_STATE)
            state: str = state_elem.get(XML_ATTR_STATE, "") if state_elem is not None else ""

            service_elem = port_elem.find(XML_SERVICE)
            service: str = ""
            product: str = ""
            version: str = ""
            extrainfo: str = ""
            if service_elem is not None:
                service = service_elem.get(XML_ATTR_NAME, "")
                product = service_elem.get(XML_ATTR_PRODUCT, "")
                version = service_elem.get(XML_ATTR_VERSION, "")
                extrainfo = service_elem.get(XML_ATTR_EXTRAINFO, "")

            ports.append({
                "portid": portid,
                "protocol": protocol,
                "state": state,
                "service": service,
                "product": product,
                "version": version,
                "extrainfo": extrainfo,
            })

        # Sort ascending by port number for consistent enrichment field ordering
        ports.sort(key=lambda p: p["portid"])
        return ports

    def _parse_os_info(self, host_elem: ET.Element) -> Optional[Dict[str, Any]]:
        """
        Extract OS detection results from an Nmap host XML element.

        OS detection requires elevated privileges (root on Linux,
        Administrator on Windows) and may not return results in all
        environments. This method returns None gracefully when OS data
        is absent rather than raising an exception.

        Args:
            host_elem: The <host> XML element from the parsed Nmap output.

        Returns:
            Dict with keys:
                os_name    (str):  Full OS name string from Nmap (e.g. "Linux 4.15").
                os_accuracy (str): Detection confidence percentage (e.g. "94").
                os_family  (str):  Derived OS family: "Windows", "Linux", "macOS",
                                   "iOS", "Android", "Cisco", "Juniper", or "Unknown".
                is_eol     (bool): True if the OS name matches any entry in
                                   EOL_OPERATING_SYSTEMS.
            None if OS detection data is absent from the XML.
        """
        # OS detection requires elevated privileges and may not return results
        # in all environments — return None rather than raising so callers can
        # degrade gracefully and still return port/service data.
        os_elem = host_elem.find(XML_OS)
        if os_elem is None:
            return None

        osmatch_elem = os_elem.find(XML_OSMATCH)
        if osmatch_elem is None:
            return None

        os_name: str = osmatch_elem.get(XML_ATTR_NAME, "Unknown")
        os_accuracy: str = osmatch_elem.get(XML_ATTR_ACCURACY, "0")

        # Derive a simplified OS family from the full OS name string.
        # This is used for host classification and unexpected service detection.
        os_family: str = "Unknown"
        for family in ("Windows", "Linux", "macOS", "iOS", "Android", "Cisco", "Juniper"):
            if family.lower() in os_name.lower():
                os_family = family
                break

        # Check if the detected OS is end-of-life. Any EOL OS match should
        # trigger an immediate escalation in the verdict and recommended actions.
        is_eol: bool = any(eol.lower() in os_name.lower() for eol in EOL_OPERATING_SYSTEMS)

        return {
            "os_name": os_name,
            "os_accuracy": os_accuracy,
            "os_family": os_family,
            "is_eol": is_eol,
        }

    def _parse_vulnerabilities(self, port_elem: ET.Element) -> List[Dict[str, Any]]:
        """
        Extract NSE vulnerability script results from a port XML element.

        Nmap's NSE vulnerability scripts write their output as <script> child
        elements of each <port> element. Each script contains a <table> with
        <elem> children keyed by "state", "description", and "refs". The refs
        value is a newline-separated string of CVE identifiers.

        This method targets scripts whose id indicates a vulnerability check:
          - Any script id containing "vuln"
          - Scripts prefixed with "smb-vuln", "http-vuln", "ftp-vuln", "ssl-"

        Args:
            port_elem: A <port> XML element that may contain <script> children.

        Returns:
            List of vulnerability dicts, each containing:
                script_id   (str):       NSE script identifier.
                state       (str):       Vulnerability state constant from constants.py.
                description (str):       Human-readable vulnerability description.
                cves        (List[str]): CVE identifiers extracted from refs.
                raw_output  (str):       Full script output attribute for reference.
            Empty list if no vulnerability scripts are present on this port.
        """
        vulns: List[Dict[str, Any]] = []

        for script_elem in port_elem.findall(XML_SCRIPT):
            script_id: str = script_elem.get(XML_ATTR_ID, "")

            # Only process scripts that indicate a vulnerability check.
            # This filters out informational scripts (e.g. banner grabbing)
            # that are not relevant to vulnerability assessment.
            is_vuln_script = (
                "vuln" in script_id
                or script_id.startswith("smb-vuln")
                or script_id.startswith("http-vuln")
                or script_id.startswith("ftp-vuln")
                or script_id.startswith("ssl-")
            )
            if not is_vuln_script:
                continue

            raw_output: str = script_elem.get(XML_ATTR_OUTPUT, "")

            # NSE scripts write structured data into <table><elem key="..."> elements.
            # We search all table children for the keys we care about.
            state: str = VULN_STATE_NOT
            description: str = ""
            refs_raw: str = ""

            for table_elem in script_elem.findall(XML_TABLE):
                for elem in table_elem.findall(XML_ELEM):
                    key = elem.get("key", "")
                    value = (elem.text or "").strip()
                    if key == "state" and value:
                        state = value
                    elif key == "description" and value:
                        description = value
                    elif key == "refs" and value:
                        refs_raw = value

            # Parse CVE references — refs is a newline-separated list of
            # identifiers; we keep only strings that start with "CVE-".
            cves: List[str] = [
                ref.strip()
                for ref in refs_raw.splitlines()
                if ref.strip().upper().startswith("CVE-")
            ]

            vulns.append({
                "script_id": script_id,
                "state": state,
                "description": description,
                "cves": cves,
                "raw_output": raw_output,
            })

        return vulns

    def _parse_xml_output(self, xml_string: str, scan_type: str) -> Dict[str, Any]:
        """
        Parse a complete Nmap XML output string into a structured result dict.

        Orchestrates the individual parse helpers (_parse_host_info,
        _parse_ports, _parse_os_info, _parse_vulnerabilities) and assembles
        their outputs into a single result dict. For vulnerability scans,
        vulnerability data is attached to each port dict under the key
        "vulnerabilities".

        Args:
            xml_string: Raw XML string from Nmap stdout.
            scan_type:  One of "quick", "os", or "vuln". Controls which
                        optional parse steps are executed.

        Returns:
            Structured result dict with keys:
                target, scan_type, timestamp, status, address, address_type,
                hostnames, ports — always present.
                os_info — present when scan_type is "os" or "vuln".

        Raises:
            Exception: If the XML cannot be parsed (malformed or incomplete).
            Exception: If no host element is found in the parsed XML.
        """
        try:
            root = ET.fromstring(xml_string)
        except ET.ParseError as exc:
            raise Exception(
                f"Failed to parse Nmap XML output — output may be malformed or incomplete: {exc}"
            )

        host_elem = root.find(XML_HOST)
        if host_elem is None:
            raise Exception(
                "No host data in Nmap output — target may be down or filtered"
            )

        host_info = self._parse_host_info(host_elem)
        ports = self._parse_ports(host_elem)

        os_info: Optional[Dict[str, Any]] = None
        if scan_type in ("os", "vuln"):
            os_info = self._parse_os_info(host_elem)

        # For vulnerability scans, attach NSE script results to each port dict.
        # We need the original port XML elements to pass to _parse_vulnerabilities,
        # so we re-iterate the ports element here in sync with the ports list.
        if scan_type == "vuln":
            # Using XML_PORTS constant instead of hardcoded string — consistent with
            # the integration's XML constant pattern defined in constants.py.
            ports_elem = host_elem.find(XML_PORTS)
            if ports_elem is not None:
                # Build a mapping from portid to port XML element for O(1) lookup
                port_elem_map: Dict[int, ET.Element] = {
                    int(pe.get(XML_ATTR_PORTID, 0)): pe
                    for pe in ports_elem.findall(XML_PORT)
                }
                for port_dict in ports:
                    port_xml = port_elem_map.get(port_dict["portid"])
                    port_dict["vulnerabilities"] = (
                        self._parse_vulnerabilities(port_xml)
                        if port_xml is not None
                        else []
                    )

        result: Dict[str, Any] = {
            # Always use the address parsed from the XML output rather than the
            # MOCK_TARGET constant. The mock XML already contains a realistic
            # address. Using MOCK_TARGET here created an unnecessary dependency
            # on MOCK_MODE inside the parser, violating separation of concerns —
            # the parser should only parse what it receives regardless of execution mode.
            "target": host_info["address"],
            "scan_type": scan_type,
            "timestamp": datetime.now().isoformat(),
            "status": host_info["status"],
            "address": host_info["address"],
            "address_type": host_info["address_type"],
            "hostnames": host_info["hostnames"],
            "ports": ports,
        }

        if scan_type in ("os", "vuln"):
            result["os_info"] = os_info

        return result

    # -----------------------------------------------------------------------
    # Enrichment calculation helpers
    # -----------------------------------------------------------------------

    def _get_open_ports(self, ports: List[Dict[str, Any]]) -> List[int]:
        """
        Return a list of port numbers whose state is PORT_OPEN.

        Args:
            ports: List of port dicts from _parse_ports().

        Returns:
            List of integer port numbers that are in the open state.
        """
        return [p["portid"] for p in ports if p.get("state") == PORT_OPEN]

    def _calculate_exposure_score(self, open_ports: List[int]) -> int:
        """
        Calculate a 0-100 exposure score based on the open ports found.

        Scoring model:
          - Each open port contributes EXPOSURE_WEIGHT_PER_PORT points.
          - Each open port that is in HIGH_RISK_PORTS adds an additional
            EXPOSURE_WEIGHT_HIGH_RISK_PORT points on top of the base weight.
          - Each open port that is in MEDIUM_RISK_PORTS adds an additional
            EXPOSURE_WEIGHT_MEDIUM_RISK_PORT points on top of the base weight.
          - The total is capped at EXPOSURE_MAX_SCORE (100).

        Args:
            open_ports: List of open port numbers from _get_open_ports().

        Returns:
            Integer exposure score in the range [0, EXPOSURE_MAX_SCORE].
        """
        score: int = 0

        for port in open_ports:
            score += EXPOSURE_WEIGHT_PER_PORT
            if port in HIGH_RISK_PORTS:
                score += EXPOSURE_WEIGHT_HIGH_RISK_PORT
            elif port in MEDIUM_RISK_PORTS:
                score += EXPOSURE_WEIGHT_MEDIUM_RISK_PORT

        # Cap the score — a host with many ports should not exceed 100
        return min(score, EXPOSURE_MAX_SCORE)

    def _detect_dangerous_services(self, open_ports: List[int]) -> List[Dict[str, Any]]:
        """
        Identify open ports that correspond to known dangerous services.

        Args:
            open_ports: List of open port numbers from _get_open_ports().

        Returns:
            List of dicts for each dangerous service found, each containing:
                port   (int): Port number.
                name   (str): Service name (e.g. "SMB").
                reason (str): Security reason this service is dangerous.
            Empty list if no dangerous services are detected.
        """
        return [
            {"port": port, "name": DANGEROUS_SERVICES[port]["name"], "reason": DANGEROUS_SERVICES[port]["reason"]}
            for port in open_ports
            if port in DANGEROUS_SERVICES
        ]

    def _classify_host(
        self,
        open_ports: List[int],
        os_info: Optional[Dict[str, Any]] = None,
    ) -> Tuple[str, str]:
        """
        Classify the host based on which service ports are open.

        Iterates HOST_CLASSIFICATION_PORTS and selects the classification
        whose defined port set has the largest intersection with the host's
        open ports. Ties are broken by the order of iteration (dict insertion
        order in Python 3.7+).

        Args:
            open_ports: List of open port numbers.
            os_info:    Optional OS info dict from _parse_os_info(). Used to
                        refine the classification reason when OS family is known.

        Returns:
            Tuple of (classification, reason):
                classification (str): Human-readable host type label.
                reason         (str): Explanation of which ports triggered it.
        """
        open_port_set = set(open_ports)
        best_classification: str = "Unknown"
        best_intersection: set = set()

        for classification, port_set in HOST_CLASSIFICATION_PORTS.items():
            intersection = open_port_set & port_set
            if len(intersection) > len(best_intersection):
                best_intersection = intersection
                best_classification = classification

        if not best_intersection:
            return ("Unknown", "No recognisable service pattern detected")

        triggering_ports = ", ".join(str(p) for p in sorted(best_intersection))
        reason = (
            f"Classified as '{best_classification}' based on open ports: {triggering_ports}"
        )

        # Refine the reason when OS family provides additional context
        if (
            os_info is not None
            and os_info.get("os_family") == "Windows"
            and best_classification == "Web Server"
        ):
            reason += " (Windows web server — verify IIS configuration and patch level)"

        return (best_classification, reason)

    def _detect_unexpected_services(
        self,
        open_ports: List[int],
        os_info: Optional[Dict[str, Any]],
    ) -> List[str]:
        """
        Identify services that are unusual or unexpected for the detected OS.

        Cross-references the OS family with the open port list to flag
        combinations that warrant analyst attention — for example, RDP on a
        Linux host or SSH on a Windows host.

        Args:
            open_ports: List of open port numbers.
            os_info:    OS info dict from _parse_os_info(), or None if OS
                        detection was not performed or returned no results.

        Returns:
            List of human-readable warning strings. Empty list if os_info is
            None or no unexpected combinations are detected.
        """
        if os_info is None:
            # Cannot determine unexpected services without OS context
            return []

        os_family: str = os_info.get("os_family", "Unknown")
        unexpected: List[str] = []

        if os_family == "Linux" and 3389 in open_ports:
            unexpected.append(
                "RDP (3389) is unexpected on a Linux host — verify this is intentional "
                "and not a sign of compromise or misconfiguration"
            )

        if os_family == "Windows" and 22 in open_ports:
            unexpected.append(
                "SSH (22) is uncommon on a Windows host — verify this is intentional "
                "(OpenSSH for Windows or WSL) and not an unauthorised service"
            )

        if os_family == "Network Device" and 80 in open_ports and 443 in open_ports:
            unexpected.append(
                "Web server ports on network device — verify management interface "
                "is intended and access is restricted to authorised networks"
            )

        return unexpected

    def _check_compliance(self, open_ports: List[int]) -> List[str]:
        """
        Check open ports against defined compliance rules.

        Iterates COMPLIANCE_RULES and builds a violation string for each rule
        whose port is present in the open ports list.

        Args:
            open_ports: List of open port numbers.

        Returns:
            List of compliance violation strings formatted as:
            "{framework}: Port {port} open — {description} (Requirement {requirement})"
            Empty list if no violations are detected.
        """
        violations: List[str] = []
        for rule in COMPLIANCE_RULES:
            if rule["port"] in open_ports:
                violations.append(
                    f"{rule['framework']}: Port {rule['port']} open — "
                    f"{rule['description']} (Requirement {rule['requirement']})"
                )
        return violations

    def _build_recommended_actions(
        self,
        dangerous_services: List[Dict[str, Any]],
        vuln_list: Optional[List[Dict[str, Any]]] = None,
        os_info: Optional[Dict[str, Any]] = None,
    ) -> List[str]:
        """
        Build a numbered list of recommended remediation actions.

        Recommendations are generated from three sources in priority order:
          1. Dangerous services — each service's reason string becomes a recommendation.
          2. Confirmed vulnerabilities (VULN_STATE_VULNERABLE) — urgent patch actions.
          3. Likely vulnerabilities (VULN_STATE_LIKELY) — investigation actions.
          4. EOL operating system — urgent upgrade recommendation.

        Args:
            dangerous_services: List of dangerous service dicts from
                                 _detect_dangerous_services().
            vuln_list:          Optional list of vulnerability dicts from
                                 _parse_vulnerabilities(). Pass None for scans
                                 that do not include vulnerability data.
            os_info:            Optional OS info dict. Used to add EOL upgrade
                                 recommendation when is_eol is True.

        Returns:
            Numbered list of recommendation strings formatted as
            "1. <recommendation>", "2. <recommendation>", etc.
            Empty list if no recommendations apply.
        """
        raw_recommendations: List[str] = []

        for svc in dangerous_services:
            raw_recommendations.append(svc["reason"])

        if vuln_list:
            for vuln in vuln_list:
                if vuln.get("state") == VULN_STATE_VULNERABLE:
                    raw_recommendations.append(
                        f"URGENT: Patch {vuln['script_id']} — {vuln.get('description', 'no description available')}"
                    )
                elif vuln.get("state") == VULN_STATE_LIKELY:
                    raw_recommendations.append(
                        f"Investigate potential vulnerability: {vuln['script_id']}"
                    )

        if os_info is not None and os_info.get("is_eol"):
            raw_recommendations.append(
                f"URGENT: Operating system {os_info['os_name']} is end of life "
                "and no longer receives security patches — plan immediate upgrade"
            )

        return [f"{i + 1}. {rec}" for i, rec in enumerate(raw_recommendations)]

    def _build_attack_surface_summary(
        self,
        host_info: Dict[str, Any],
        open_ports: List[int],
        classification: str,
        dangerous_services: List[Dict[str, Any]],
        os_info: Optional[Dict[str, Any]] = None,
        vuln_count: int = 0,
    ) -> str:
        """
        Build a single plain-English paragraph summarising the host's attack surface.

        Intended for the NMAP_OS_Attack_Surface_Summary and
        NMAP_VS_Attack_Surface_Summary enrichment fields. Provides analysts
        with an at-a-glance narrative without requiring them to read individual
        enrichment fields.

        Args:
            host_info:          Host info dict from _parse_host_info().
            open_ports:         List of open port numbers.
            classification:     Host classification string from _classify_host().
            dangerous_services: List of dangerous service dicts.
            os_info:            Optional OS info dict.
            vuln_count:         Number of confirmed vulnerabilities (VULNERABLE state).

        Returns:
            Single paragraph string summarising the host.
        """
        os_prefix = ""
        if os_info is not None:
            os_prefix = f"{os_info.get('os_family', 'Unknown')} "

        summary = f"{os_prefix}{classification} with {len(open_ports)} open port(s)."

        if dangerous_services:
            svc_names = ", ".join(s["name"] for s in dangerous_services)
            summary += f" {len(dangerous_services)} dangerous service(s) detected: {svc_names}."

        if vuln_count > 0:
            summary += (
                f" {vuln_count} confirmed vulnerability/vulnerabilities found — "
                "immediate action required."
            )
        elif vuln_count == 0 and dangerous_services:
            summary += " No confirmed vulnerabilities detected — review dangerous services."

        if os_info is not None and os_info.get("is_eol"):
            summary += f" WARNING: {os_info['os_name']} is end of life."

        return summary

    # -----------------------------------------------------------------------
    # Verdict calculators
    # -----------------------------------------------------------------------

    def _calculate_quick_scan_verdict(
        self,
        open_ports: List[int],
        dangerous_services: List[Dict[str, Any]],
        exposure_score: int,
        host_status: str,
    ) -> Tuple[str, str]:
        """
        Determine the risk verdict for a quick scan result.

        Verdict priority (highest to lowest):
          DOWN     — host did not respond.
          HIGH     — dangerous services present AND exposure score >= 60.
          MEDIUM   — dangerous services present OR exposure score >= 50.
          CLEAN    — host is up but no open ports found.
          LOW      — open ports present but no high-risk indicators.

        Args:
            open_ports:         List of open port numbers.
            dangerous_services: List of dangerous service dicts.
            exposure_score:     Integer exposure score 0-100.
            host_status:        "up" or "down" from host info.

        Returns:
            Tuple of (verdict, reason) where verdict is a VERDICT_* constant.
        """
        if host_status == HOST_DOWN:
            return (VERDICT_DOWN, "Host is unreachable or not responding")

        if dangerous_services:
            svc_names = ", ".join(s["name"] for s in dangerous_services)
            if exposure_score >= 60:
                return (VERDICT_HIGH, f"High-risk services exposed: {svc_names}")
            return (VERDICT_MEDIUM, f"Dangerous services detected: {svc_names}")

        if exposure_score >= 50:
            return (
                VERDICT_MEDIUM,
                f"{len(open_ports)} ports open with medium exposure score of {exposure_score}",
            )

        if not open_ports:
            return (VERDICT_CLEAN, "Host is up with no open ports detected")

        return (VERDICT_LOW, f"{len(open_ports)} ports open, no high-risk services detected")

    def _calculate_os_scan_verdict(
        self,
        open_ports: List[int],
        dangerous_services: List[Dict[str, Any]],
        exposure_score: int,
        host_status: str,
        os_info: Optional[Dict[str, Any]],
        unexpected_services: List[str],
    ) -> Tuple[str, str]:
        """
        Determine the risk verdict for an OS scan result.

        Starts with the quick scan verdict logic and escalates based on
        OS-specific findings:
          - EOL OS detected → escalate to HIGH minimum.
          - Unexpected services for OS type → escalate to MEDIUM minimum.

        Args:
            open_ports:          List of open port numbers.
            dangerous_services:  List of dangerous service dicts.
            exposure_score:      Integer exposure score 0-100.
            host_status:         "up" or "down".
            os_info:             OS info dict or None.
            unexpected_services: List of unexpected service warning strings.

        Returns:
            Tuple of (verdict, reason).
        """
        verdict, reason = self._calculate_quick_scan_verdict(
            open_ports, dangerous_services, exposure_score, host_status
        )

        # Escalate to HIGH if an EOL OS is detected — EOL systems represent
        # unmitigated risk regardless of which ports are open.
        if os_info is not None and os_info.get("is_eol"):
            os_name = os_info.get("os_name", "Unknown")
            eol_reason = (
                f"End of life OS detected: {os_name} — no longer receives security patches"
            )
            verdict_order = [VERDICT_CLEAN, VERDICT_LOW, VERDICT_MEDIUM, VERDICT_HIGH, VERDICT_CRITICAL]
            if verdict_order.index(verdict) < verdict_order.index(VERDICT_HIGH):
                verdict = VERDICT_HIGH
                reason = eol_reason

        # Escalate to MEDIUM if unexpected services are detected for this OS type
        if unexpected_services:
            verdict_order = [VERDICT_CLEAN, VERDICT_LOW, VERDICT_MEDIUM, VERDICT_HIGH, VERDICT_CRITICAL]
            if verdict_order.index(verdict) < verdict_order.index(VERDICT_MEDIUM):
                verdict = VERDICT_MEDIUM
                reason = f"Unexpected services for this OS type: {unexpected_services[0]}"

        return (verdict, reason)

    def _calculate_vuln_scan_verdict(
        self,
        all_vulns: List[Dict[str, Any]],
        dangerous_services: List[Dict[str, Any]],
        exposure_score: int,
        host_status: str,
        os_info: Optional[Dict[str, Any]],
    ) -> Tuple[str, str]:
        """
        Determine the risk verdict for a vulnerability scan result.

        Verdict priority (highest to lowest):
          DOWN     — host did not respond.
          CRITICAL — confirmed vulnerabilities (VULNERABLE state) present.
          HIGH     — likely vulnerabilities (LIKELY_VULNERABLE state) present.
          MEDIUM   — dangerous services present, no confirmed vulnerabilities.
          LOW      — no vulnerabilities but moderate exposure score.
          CLEAN    — no vulnerabilities and low exposure.

        Args:
            all_vulns:          Flat list of all vulnerability dicts across all ports.
            dangerous_services: List of dangerous service dicts.
            exposure_score:     Integer exposure score 0-100.
            host_status:        "up" or "down".
            os_info:            OS info dict or None (reserved for future escalation).

        Returns:
            Tuple of (verdict, reason).
        """
        if host_status == HOST_DOWN:
            return (VERDICT_DOWN, "Host is unreachable or not responding")

        critical_vulns = [v for v in all_vulns if v.get("state") == VULN_STATE_VULNERABLE]
        likely_vulns = [v for v in all_vulns if v.get("state") == VULN_STATE_LIKELY]

        if critical_vulns:
            ids = ", ".join(v["script_id"] for v in critical_vulns)
            return (VERDICT_CRITICAL, f"Confirmed vulnerabilities detected: {ids} — immediate action required")

        if likely_vulns:
            ids = ", ".join(v["script_id"] for v in likely_vulns)
            return (VERDICT_HIGH, f"Likely vulnerabilities detected: {ids} — investigation required")

        if dangerous_services:
            return (
                VERDICT_MEDIUM,
                "Dangerous services detected with no confirmed vulnerabilities — review recommended",
            )

        if exposure_score >= 50:
            return (VERDICT_LOW, f"No vulnerabilities detected but moderate exposure score of {exposure_score}")

        return (VERDICT_CLEAN, "No vulnerabilities detected and low exposure")

    # -----------------------------------------------------------------------
    # Enrichment dict builders
    # -----------------------------------------------------------------------

    def _build_quick_scan_enrichment(self, result: Dict[str, Any]) -> Dict[str, str]:
        """
        Build the flat string enrichment dict for a quick scan result.

        Chronicle SOAR enrichment requires all values to be strings. Every
        value in the returned dict is explicitly cast to str() before being
        added to prevent type errors at the SOAR layer.

        Args:
            result: Full result dict from _parse_xml_output() with scan_type "quick".

        Returns:
            Flat dict with NMAP_QS_ prefixed keys and string values only.
        """
        ports = result.get("ports", [])
        open_ports = self._get_open_ports(ports)
        exposure_score = self._calculate_exposure_score(open_ports)
        dangerous_services = self._detect_dangerous_services(open_ports)
        verdict, verdict_reason = self._calculate_quick_scan_verdict(
            open_ports, dangerous_services, exposure_score, result.get("status", HOST_DOWN)
        )
        recommended_actions = self._build_recommended_actions(dangerous_services)

        services = [
            p["service"] for p in ports
            if p.get("state") == PORT_OPEN and p.get("service")
        ]

        return {
            "NMAP_QS_Verdict":               str(verdict),
            "NMAP_QS_Verdict_Reason":        str(verdict_reason),
            "NMAP_QS_Host_Status":           str(result.get("status", "")),
            "NMAP_QS_Open_Port_Count":       str(len(open_ports)),
            "NMAP_QS_Open_Ports":            str(", ".join(str(p) for p in open_ports)),
            "NMAP_QS_Services":              str(", ".join(services)),
            "NMAP_QS_Dangerous_Services":    str(", ".join(f"{s['name']} ({s['port']})" for s in dangerous_services)),
            "NMAP_QS_Dangerous_Service_Count": str(len(dangerous_services)),
            "NMAP_QS_Exposure_Score":        str(f"{exposure_score}/{EXPOSURE_MAX_SCORE}"),
            "NMAP_QS_Recommended_Actions":   str("\n".join(recommended_actions) if recommended_actions else "No actions required"),
            "NMAP_QS_Scan_Timestamp":        str(result.get("timestamp", "")),
        }

    def _build_os_scan_enrichment(self, result: Dict[str, Any]) -> Dict[str, str]:
        """
        Build the flat string enrichment dict for an OS scan result.

        Extends quick scan enrichment with OS detection fields, host
        classification, unexpected service detection, and attack surface summary.
        All values are explicitly cast to str().

        Args:
            result: Full result dict from _parse_xml_output() with scan_type "os".

        Returns:
            Flat dict with NMAP_OS_ prefixed keys and string values only.
        """
        ports = result.get("ports", [])
        open_ports = self._get_open_ports(ports)
        os_info: Optional[Dict[str, Any]] = result.get("os_info")
        exposure_score = self._calculate_exposure_score(open_ports)
        dangerous_services = self._detect_dangerous_services(open_ports)
        unexpected_services = self._detect_unexpected_services(open_ports, os_info)
        classification, classification_reason = self._classify_host(open_ports, os_info)
        verdict, verdict_reason = self._calculate_os_scan_verdict(
            open_ports, dangerous_services, exposure_score,
            result.get("status", HOST_DOWN), os_info, unexpected_services
        )
        recommended_actions = self._build_recommended_actions(dangerous_services, os_info=os_info)
        attack_surface = self._build_attack_surface_summary(
            result, open_ports, classification, dangerous_services, os_info
        )

        services = [
            p["service"] for p in ports
            if p.get("state") == PORT_OPEN and p.get("service")
        ]

        eol_warning = (
            "YES — immediate upgrade required"
            if os_info is not None and os_info.get("is_eol")
            else "No"
        )

        return {
            "NMAP_OS_Verdict":               str(verdict),
            "NMAP_OS_Verdict_Reason":        str(verdict_reason),
            "NMAP_OS_Host_Status":           str(result.get("status", "")),
            "NMAP_OS_Open_Port_Count":       str(len(open_ports)),
            "NMAP_OS_Open_Ports":            str(", ".join(str(p) for p in open_ports)),
            "NMAP_OS_Services":              str(", ".join(services)),
            "NMAP_OS_Dangerous_Services":    str(", ".join(f"{s['name']} ({s['port']})" for s in dangerous_services)),
            "NMAP_OS_Dangerous_Service_Count": str(len(dangerous_services)),
            "NMAP_OS_Exposure_Score":        str(f"{exposure_score}/{EXPOSURE_MAX_SCORE}"),
            "NMAP_OS_Recommended_Actions":   str("\n".join(recommended_actions) if recommended_actions else "No actions required"),
            "NMAP_OS_Scan_Timestamp":        str(result.get("timestamp", "")),
            "NMAP_OS_Host_Classification":   str(classification),
            "NMAP_OS_Classification_Reason": str(classification_reason),
            "NMAP_OS_Family":                str(os_info.get("os_family", "Unknown") if os_info else "Unknown"),
            "NMAP_OS_Name":                  str(os_info.get("os_name", "Unknown") if os_info else "Unknown"),
            "NMAP_OS_Accuracy":              str(os_info.get("os_accuracy", "N/A") if os_info else "N/A"),
            "NMAP_OS_EOL_Warning":           str(eol_warning),
            "NMAP_OS_Unexpected_Services":   str("\n".join(unexpected_services) if unexpected_services else "None detected"),
            "NMAP_OS_Attack_Surface_Summary": str(attack_surface),
        }

    def _build_vuln_scan_enrichment(self, result: Dict[str, Any]) -> Dict[str, str]:
        """
        Build the flat string enrichment dict for a vulnerability scan result.

        Extends OS scan enrichment with vulnerability-specific fields including
        CVE lists, vulnerable port numbers, compliance violations, and
        vulnerability-aware recommended actions. All values are explicitly
        cast to str().

        Args:
            result: Full result dict from _parse_xml_output() with scan_type "vuln".

        Returns:
            Flat dict with NMAP_VS_ prefixed keys and string values only.
            Includes NMAP_VS_Vuln_Count, NMAP_VS_Critical_Vuln_Count,
            NMAP_VS_Likely_Vuln_Count, NMAP_VS_Critical_Vulns, NMAP_VS_All_Vulns,
            NMAP_VS_CVEs, NMAP_VS_Vulnerable_Ports, NMAP_VS_Compliance_Flags,
            NMAP_VS_Attack_Surface_Summary, and NMAP_VS_Recommended_Actions
            in addition to all base port, service, and OS enrichment fields.
        """
        ports = result.get("ports", [])
        open_ports = self._get_open_ports(ports)
        os_info: Optional[Dict[str, Any]] = result.get("os_info")
        exposure_score = self._calculate_exposure_score(open_ports)
        dangerous_services = self._detect_dangerous_services(open_ports)
        unexpected_services = self._detect_unexpected_services(open_ports, os_info)
        classification, classification_reason = self._classify_host(open_ports, os_info)
        compliance_flags = self._check_compliance(open_ports)

        # Collect all vulnerabilities across all ports into a flat list
        all_vulns: List[Dict[str, Any]] = []
        vulnerable_ports: List[int] = []
        for port in ports:
            port_vulns = port.get("vulnerabilities", [])
            if port_vulns:
                all_vulns.extend(port_vulns)
                if any(v.get("state") in (VULN_STATE_VULNERABLE, VULN_STATE_LIKELY) for v in port_vulns):
                    vulnerable_ports.append(port["portid"])

        critical_vulns = [v for v in all_vulns if v.get("state") == VULN_STATE_VULNERABLE]
        # Collect likely vulnerabilities separately so the action layer can read
        # the count directly without fragile arithmetic against the total vuln count.
        likely_vulns = [v for v in all_vulns if v.get("state") == VULN_STATE_LIKELY]
        all_cves: List[str] = []
        for v in all_vulns:
            all_cves.extend(v.get("cves", []))
        # Deduplicate CVEs while preserving order
        seen_cves: set = set()
        unique_cves: List[str] = []
        for cve in all_cves:
            if cve not in seen_cves:
                seen_cves.add(cve)
                unique_cves.append(cve)

        verdict, verdict_reason = self._calculate_vuln_scan_verdict(
            all_vulns, dangerous_services, exposure_score,
            result.get("status", HOST_DOWN), os_info
        )
        recommended_actions = self._build_recommended_actions(
            dangerous_services, vuln_list=all_vulns, os_info=os_info
        )
        attack_surface = self._build_attack_surface_summary(
            result, open_ports, classification, dangerous_services,
            os_info, vuln_count=len(critical_vulns)
        )

        services = [
            p["service"] for p in ports
            if p.get("state") == PORT_OPEN and p.get("service")
        ]

        eol_warning = (
            "YES — immediate upgrade required"
            if os_info is not None and os_info.get("is_eol")
            else "No"
        )

        return {
            "NMAP_VS_Verdict":               str(verdict),
            "NMAP_VS_Verdict_Reason":        str(verdict_reason),
            "NMAP_VS_Host_Status":           str(result.get("status", "")),
            "NMAP_VS_Open_Port_Count":       str(len(open_ports)),
            "NMAP_VS_Open_Ports":            str(", ".join(str(p) for p in open_ports)),
            "NMAP_VS_Services":              str(", ".join(services)),
            "NMAP_VS_Dangerous_Services":    str(", ".join(f"{s['name']} ({s['port']})" for s in dangerous_services)),
            "NMAP_VS_Dangerous_Service_Count": str(len(dangerous_services)),
            "NMAP_VS_Exposure_Score":        str(f"{exposure_score}/{EXPOSURE_MAX_SCORE}"),
            "NMAP_VS_Scan_Timestamp":        str(result.get("timestamp", "")),
            "NMAP_VS_Host_Classification":   str(classification),
            "NMAP_VS_Classification_Reason": str(classification_reason),
            # Prefixed with OS_ for consistency with the NMAP_{SCAN_TYPE}_{CATEGORY}_{FIELD}
            # naming pattern used throughout the integration. Inconsistent key names
            # would confuse analysts reading the SOAR case wall and break any
            # playbook conditions that reference these fields by name.
            "NMAP_VS_OS_Family":             str(os_info.get("os_family", "Unknown") if os_info else "Unknown"),
            "NMAP_VS_OS_Name":               str(os_info.get("os_name", "Unknown") if os_info else "Unknown"),
            "NMAP_VS_OS_Accuracy":           str(os_info.get("os_accuracy", "N/A") if os_info else "N/A"),
            "NMAP_VS_EOL_Warning":           str(eol_warning),
            "NMAP_VS_Unexpected_Services":   str("\n".join(unexpected_services) if unexpected_services else "None detected"),
            "NMAP_VS_Vuln_Count":            str(len(all_vulns)),
            "NMAP_VS_Critical_Vuln_Count":   str(len(critical_vulns)),
            # Separate count for LIKELY_VULNERABLE findings — read directly by
            # VulnerabilityScan.py to avoid fragile subtraction logic that breaks
            # when POSSIBLY_VULNERABLE findings are mixed in alongside LIKELY ones.
            "NMAP_VS_Likely_Vuln_Count":     str(len(likely_vulns)),
            "NMAP_VS_Critical_Vulns":        str(", ".join(v["script_id"] for v in critical_vulns)),
            "NMAP_VS_All_Vulns":             str(", ".join(v["script_id"] for v in all_vulns)),
            "NMAP_VS_CVEs":                  str(", ".join(unique_cves)),
            "NMAP_VS_Vulnerable_Ports":      str(", ".join(str(p) for p in sorted(vulnerable_ports))),
            "NMAP_VS_Compliance_Flags":      str("\n".join(compliance_flags) if compliance_flags else "None detected"),
            "NMAP_VS_Attack_Surface_Summary": str(attack_surface),
            "NMAP_VS_Recommended_Actions":   str("\n".join(recommended_actions) if recommended_actions else "No actions required"),
        }

    # -----------------------------------------------------------------------
    # Public scan methods
    # -----------------------------------------------------------------------

    def quick_scan(
        self,
        target: str,
        additional_options: str = "",
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """
        Execute a quick scan of the top 100 most common ports on the target.

        Scans the 100 most common ports with service version detection using
        aggressive timing. Designed for fast IR triage — typically completes
        in under 2 minutes on a reachable LAN host.

        When MOCK_MODE is True, returns pre-built mock results without
        executing any real Nmap command or sending any network traffic.

        Args:
            target:             IP address or hostname to scan. Validated
                                before use — raises ValueError if invalid.
            additional_options: Optional extra Nmap flags as a space-separated
                                string. Sanitised by _parse_additional_options
                                before being added to the command.

        Returns:
            Tuple of:
                result     (Dict[str, Any]):  Full structured scan result.
                enrichment (Dict[str, str]):  Flat SOAR-compatible enrichment dict.

        Raises:
            ValueError: If the target fails validation.
            Exception:  If Nmap execution or XML parsing fails.
        """
        is_valid, error_message = self._validate_target(target.strip())
        if not is_valid:
            raise ValueError(error_message)

        if MOCK_MODE:
            warnings.warn(
                "MOCK_MODE IS ENABLED — NmapManager.quick_scan() IS RETURNING MOCK DATA. "
                "NO REAL NMAP COMMAND HAS BEEN EXECUTED. "
                "SET MOCK_MODE = False IN manager.py BEFORE DEPLOYING TO PRODUCTION.",
                stacklevel=2,
            )
            result = self._parse_xml_output(MOCK_QUICK_SCAN_XML, "quick")
            enrichment = self._build_quick_scan_enrichment(result)
            return (result, enrichment)

        extra_flags = self._parse_additional_options(additional_options)
        command = self._build_command(QUICK_SCAN_FLAGS, target, extra_flags)
        xml_output = self._run_nmap(command, QUICK_SCAN_TIMEOUT)
        result = self._parse_xml_output(xml_output, "quick")
        enrichment = self._build_quick_scan_enrichment(result)
        return (result, enrichment)

    def os_scan(
        self,
        target: str,
        additional_options: str = "",
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """
        Execute an OS detection scan on the target.

        Combines port scanning with TCP/IP fingerprinting to identify the
        operating system. OS detection requires elevated privileges (root on
        Linux, Administrator on Windows) on the Remote Agent. If privileges
        are insufficient, Nmap will still return port data but os_info will
        be None — the enrichment handles this gracefully.

        When MOCK_MODE is True, returns pre-built mock results without
        executing any real Nmap command.

        Args:
            target:             IP address or hostname to scan.
            additional_options: Optional extra Nmap flags as a space-separated string.

        Returns:
            Tuple of (result, enrichment). os_info in result may be None if
            OS detection was not possible due to insufficient privileges.

        Raises:
            ValueError: If the target fails validation.
            Exception:  If Nmap execution or XML parsing fails.
        """
        is_valid, error_message = self._validate_target(target.strip())
        if not is_valid:
            raise ValueError(error_message)

        if MOCK_MODE:
            warnings.warn(
                "MOCK_MODE IS ENABLED — NmapManager.os_scan() IS RETURNING MOCK DATA. "
                "NO REAL NMAP COMMAND HAS BEEN EXECUTED. "
                "SET MOCK_MODE = False IN manager.py BEFORE DEPLOYING TO PRODUCTION.",
                stacklevel=2,
            )
            result = self._parse_xml_output(MOCK_OS_SCAN_XML, "os")
            enrichment = self._build_os_scan_enrichment(result)
            return (result, enrichment)

        extra_flags = self._parse_additional_options(additional_options)
        command = self._build_command(OS_SCAN_FLAGS, target, extra_flags)
        xml_output = self._run_nmap(command, OS_SCAN_TIMEOUT)
        result = self._parse_xml_output(xml_output, "os")
        enrichment = self._build_os_scan_enrichment(result)
        return (result, enrichment)

    def vulnerability_scan(
        self,
        target: str,
        additional_options: str = "",
    ) -> Tuple[Dict[str, Any], Dict[str, str]]:
        """
        Execute a vulnerability scan using Nmap NSE scripts on the target.

        Runs the NSE "vuln" script category against all detected services.
        NSE scripts probe each service individually and check against known
        CVEs and vulnerability patterns. This scan can take up to 15 minutes
        on a host with many open services.

        IMPORTANT: The SOAR playbook action timeout must be configured to at
        least 20 minutes to prevent premature termination of this action.
        Do not run this scan against large port ranges without careful
        consideration of scan duration.

        When MOCK_MODE is True, returns pre-built mock results without
        executing any real Nmap command.

        Args:
            target:             IP address or hostname to scan.
            additional_options: Optional extra Nmap flags as a space-separated string.

        Returns:
            Tuple of (result, enrichment). Each port dict in result["ports"]
            includes a "vulnerabilities" key with NSE script findings.

        Raises:
            ValueError: If the target fails validation.
            Exception:  If Nmap execution or XML parsing fails.
        """
        is_valid, error_message = self._validate_target(target.strip())
        if not is_valid:
            raise ValueError(error_message)

        if MOCK_MODE:
            warnings.warn(
                "MOCK_MODE IS ENABLED — NmapManager.vulnerability_scan() IS RETURNING MOCK DATA. "
                "NO REAL NMAP COMMAND HAS BEEN EXECUTED. "
                "SET MOCK_MODE = False IN manager.py BEFORE DEPLOYING TO PRODUCTION.",
                stacklevel=2,
            )
            result = self._parse_xml_output(MOCK_VULN_SCAN_XML, "vuln")
            enrichment = self._build_vuln_scan_enrichment(result)
            return (result, enrichment)

        extra_flags = self._parse_additional_options(additional_options)
        command = self._build_command(VULN_SCAN_FLAGS, target, extra_flags)
        xml_output = self._run_nmap(command, VULN_SCAN_TIMEOUT)
        result = self._parse_xml_output(xml_output, "vuln")
        enrichment = self._build_vuln_scan_enrichment(result)
        return (result, enrichment)
