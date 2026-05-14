"""
Single source of truth for all constants used across the Nmap Chronicle SOAR
integration. Centralising constants here prevents magic numbers and strings from
being scattered across files and ensures that any change to a shared value only
needs to be made in one place.
"""

# Standard library
import re


# ---------------------------------------------------------------------------
# Integration identity
# ---------------------------------------------------------------------------

INTEGRATION_NAME = "Nmap"

# Assumes Nmap is installed and available on the PATH of the Remote Agent.
# If Nmap is installed to a non-standard location, update this value to the
# absolute path (e.g. "/usr/bin/nmap") rather than modifying any other file.
NMAP_EXECUTABLE = "nmap"


# ---------------------------------------------------------------------------
# Scan flag lists
# ---------------------------------------------------------------------------

# Quick scan flags — designed for fast triage of the top 100 most common ports.
# -F   : Fast mode — scan only the top 100 most common ports instead of all 65535
# -sV  : Service version detection — identifies the software running on each open port
# -T4  : Aggressive timing template — reduces scan time at the cost of slightly higher
#        network noise; acceptable for internal IR triage
# -v   : Verbose output — provides richer detail in the XML for service identification
# -oX  : Output format XML
# -    : Write XML output to stdout so the manager can capture it via subprocess pipe
QUICK_SCAN_FLAGS = ["-F", "-sV", "-T4", "-v", "-oX", "-"]

# OS scan flags — extends quick scan with operating system fingerprinting.
# -O   : Enable OS detection via TCP/IP stack fingerprinting; requires elevated
#        privileges (root/Administrator) on some systems — degrades gracefully
#        if privileges are insufficient, returning port data without OS info
# -sV  : Service version detection
# -T4  : Aggressive timing template
# -v   : Verbose output
# -oX  : Output format XML
# -    : Write XML output to stdout
OS_SCAN_FLAGS = ["-O", "-sV", "-T4", "-v", "-oX", "-"]

# Vulnerability scan flags — runs NSE scripts against detected services.
# -sV       : Service version detection — required for NSE scripts to target correctly
# --script  : Activate a named script category or specific script
# vuln      : The built-in NSE "vuln" category — checks services against known CVEs
#             and common vulnerability patterns using the Nmap Script Engine
# -T4       : Aggressive timing template
# -v        : Verbose output
# -oX       : Output format XML
# -         : Write XML output to stdout
VULN_SCAN_FLAGS = ["-sV", "--script", "vuln", "-T4", "-v", "-oX", "-"]


# ---------------------------------------------------------------------------
# Scan timeouts (seconds)
# ---------------------------------------------------------------------------

# Quick scan covers only the top 100 ports with aggressive timing — 2 minutes
# is sufficient for the vast majority of reachable hosts on a LAN or VPN.
QUICK_SCAN_TIMEOUT = 120

# OS fingerprinting sends additional TCP/IP probes beyond port scanning and
# requires more round-trips to build a reliable fingerprint — 5 minutes allows
# for slower or more distant hosts without risking playbook timeout.
OS_SCAN_TIMEOUT = 300

# NSE vulnerability scripts are thorough: they probe each service individually,
# attempt safe exploit checks, and query external CVE databases where configured.
# 15 minutes is the recommended minimum — playbook action timeout should be 20+.
VULN_SCAN_TIMEOUT = 900


# ---------------------------------------------------------------------------
# Mock target
# ---------------------------------------------------------------------------

# RFC 5737 documentation address used in mock responses during development.
# This value is never sent to a real network when MOCK_MODE is True.
MOCK_TARGET = "192.168.1.1"


# ---------------------------------------------------------------------------
# Host status constants
# ---------------------------------------------------------------------------

HOST_UP = "up"      # Nmap confirmed the host responded to probes
HOST_DOWN = "down"  # Nmap received no response — host may be offline or filtered


# ---------------------------------------------------------------------------
# Port state constants
# ---------------------------------------------------------------------------

PORT_OPEN = "open"          # Port accepted a connection — service is listening
PORT_CLOSED = "closed"      # Port responded but no service is listening
PORT_FILTERED = "filtered"  # No response received — firewall or filter likely present


# ---------------------------------------------------------------------------
# Verdict constants — used across all three scan types
# ---------------------------------------------------------------------------

VERDICT_CRITICAL = "CRITICAL"  # Confirmed exploitable vulnerability present
VERDICT_HIGH = "HIGH"          # High-risk services or EOL OS detected
VERDICT_MEDIUM = "MEDIUM"      # Dangerous services or unexpected exposure
VERDICT_LOW = "LOW"            # Open ports but no high-risk indicators
VERDICT_CLEAN = "CLEAN"        # No significant findings
VERDICT_DOWN = "DOWN"          # Host did not respond to scan probes


# ---------------------------------------------------------------------------
# Risk port sets
# ---------------------------------------------------------------------------

# Ports that represent services commonly exploited in real-world attacks.
# Any open port in this set should trigger at minimum a MEDIUM verdict.
# FTP(21), Telnet(23), SMB(445), RDP(3389), Metasploit default(4444),
# VNC(5900), IRC C2(6667)
HIGH_RISK_PORTS = frozenset({21, 23, 445, 3389, 4444, 5900, 6667})

# Ports that represent sensitive infrastructure services which should not be
# exposed externally. Exposure warrants investigation but is not immediately
# critical without additional context.
# SSH(22), MySQL(3306), PostgreSQL(5432), MSSQL(1433),
# MongoDB(27017), Redis(6379), Elasticsearch(9200)
MEDIUM_RISK_PORTS = frozenset({22, 3306, 5432, 1433, 27017, 6379, 9200})


# ---------------------------------------------------------------------------
# Dangerous services — used for detection and recommendation generation
# ---------------------------------------------------------------------------

# Maps port number to a human-readable service name and the specific security
# reason it is considered dangerous. Used by the manager to build recommended
# actions and populate enrichment fields on the SOAR case entity.
DANGEROUS_SERVICES = {
    21:   {"name": "FTP",         "reason": "Transmits credentials in plaintext — replace with SFTP"},
    23:   {"name": "Telnet",      "reason": "Transmits all data in plaintext — replace with SSH"},
    445:  {"name": "SMB",         "reason": "Commonly exploited for lateral movement and ransomware"},
    3389: {"name": "RDP",         "reason": "Frequently targeted for brute force and RCE exploits"},
    5900: {"name": "VNC",         "reason": "Remote desktop protocol with historically weak authentication"},
    4444: {"name": "Metasploit",  "reason": "Default Metasploit listener port — likely malicious"},
    6667: {"name": "IRC",         "reason": "Commonly used by malware for C2 communication"},
}


# ---------------------------------------------------------------------------
# End-of-life operating systems
# ---------------------------------------------------------------------------

# Hosts running EOL operating systems no longer receive security patches from
# their vendors. Any detection of an EOL OS should be flagged immediately and
# escalated — these hosts represent unmitigated risk in the environment.
EOL_OPERATING_SYSTEMS = [
    "Windows XP",
    "Windows Vista",
    "Windows 7",
    "Windows Server 2003",
    "Windows Server 2008",
    "Ubuntu 14",
    "Ubuntu 16",
    "CentOS 6",
    "CentOS 7",
    "Debian 8",
    "Debian 9",
]


# ---------------------------------------------------------------------------
# Host classification port mappings
# ---------------------------------------------------------------------------

# Maps a human-readable host classification label to the set of ports whose
# presence indicates that classification. The manager selects the classification
# with the largest intersection between this set and the host's open ports.
HOST_CLASSIFICATION_PORTS = {
    "Web Server":      frozenset({80, 443, 8080, 8443}),
    "Database Server": frozenset({3306, 5432, 1433, 27017, 6379, 9200}),
    "Mail Server":     frozenset({25, 587, 993, 143, 110}),
    "RDP Server":      frozenset({3389}),
    "Network Device":  frozenset({161, 162, 179}),
    "Management Host": frozenset({22}),
}


# ---------------------------------------------------------------------------
# Compliance rules
# ---------------------------------------------------------------------------

# Each rule maps an open port to a specific compliance framework requirement.
# When a port in this list is found open, the corresponding violation string
# is added to the enrichment and recommended actions for the analyst.
COMPLIANCE_RULES = [
    {
        "port": 23,
        "framework": "PCI-DSS",
        "requirement": "2.2.1",
        "description": "Telnet transmits data in plaintext — insecure protocol prohibited",
    },
    {
        "port": 21,
        "framework": "PCI-DSS",
        "requirement": "2.2.1",
        "description": "FTP transmits credentials in plaintext — insecure protocol prohibited",
    },
    {
        "port": 3389,
        "framework": "CIS",
        "requirement": "Control 4",
        "description": "RDP exposed externally — restrict administrative access",
    },
    {
        "port": 5900,
        "framework": "PCI-DSS",
        "requirement": "2.2.1",
        "description": "VNC exposed — insecure remote access protocol",
    },
    {
        "port": 445,
        "framework": "CIS",
        "requirement": "Control 9",
        "description": "SMB exposed — limit and control network ports",
    },
]


# ---------------------------------------------------------------------------
# XML tag and attribute constants
# ---------------------------------------------------------------------------

# Using named constants for every XML tag and attribute prevents hardcoded
# strings from being scattered through the parser. If Nmap ever changes an
# element name, only this section needs updating.

# Element tag names
XML_HOST       = "host"
XML_STATUS     = "status"
XML_ADDRESS    = "address"
XML_HOSTNAMES  = "hostnames"
XML_HOSTNAME   = "hostname"
XML_PORTS      = "ports"
XML_PORT       = "port"
XML_EXTRAPORTS = "extraports"
XML_STATE      = "state"
XML_SERVICE    = "service"
XML_OS         = "os"
XML_OSMATCH    = "osmatch"
XML_SCRIPT     = "script"
XML_ELEM       = "elem"
XML_TABLE      = "table"
XML_RUNSTATS   = "runstats"

# Attribute names
XML_ATTR_STATE     = "state"
XML_ATTR_ADDR      = "addr"
XML_ATTR_ADDRTYPE  = "addrtype"
XML_ATTR_NAME      = "name"
XML_ATTR_TYPE      = "type"
XML_ATTR_PORTID    = "portid"
XML_ATTR_PROTOCOL  = "protocol"
XML_ATTR_PRODUCT   = "product"
XML_ATTR_VERSION   = "version"
XML_ATTR_EXTRAINFO = "extrainfo"
XML_ATTR_ACCURACY  = "accuracy"
XML_ATTR_ID        = "id"
XML_ATTR_OUTPUT    = "output"


# ---------------------------------------------------------------------------
# Input validation
# ---------------------------------------------------------------------------

# Maximum length of a valid hostname per RFC 1035. Targets longer than this
# are rejected before they reach the subprocess layer.
MAX_TARGET_LENGTH = 253

# SECURITY REQUIREMENT: whitelist-only approach for target validation.
# Only characters that are legitimately present in IP addresses (dots, colons,
# brackets for IPv6) and hostnames (alphanumeric, hyphens) are permitted.
# This regex is the primary defence against OS command injection via the target
# parameter. A blacklist approach is explicitly avoided — blacklists are
# incomplete by definition and can be bypassed with encoding tricks.
ALLOWED_TARGET_PATTERN = re.compile(r"^[a-zA-Z0-9.\-:/\[\]]+$")


# ---------------------------------------------------------------------------
# Exposure score weights
# ---------------------------------------------------------------------------

EXPOSURE_WEIGHT_PER_PORT      = 5    # Each open port adds 5 points to the exposure score
EXPOSURE_WEIGHT_HIGH_RISK_PORT   = 20   # Each open high-risk port adds an additional 20 points
EXPOSURE_WEIGHT_MEDIUM_RISK_PORT = 10   # Each open medium-risk port adds an additional 10 points
EXPOSURE_MAX_SCORE            = 100  # Score is capped at 100 — prevents runaway values on dense hosts


# ---------------------------------------------------------------------------
# Vulnerability state constants — mirrors NSE script output states
# ---------------------------------------------------------------------------

VULN_STATE_VULNERABLE = "VULNERABLE"          # Script confirmed the vulnerability is present
VULN_STATE_LIKELY     = "LIKELY_VULNERABLE"   # Script found strong indicators but could not confirm
VULN_STATE_POSSIBLY   = "POSSIBLY_VULNERABLE" # Script found weak indicators — manual review needed
VULN_STATE_NOT        = "NOT_VULNERABLE"      # Script ran and confirmed the vulnerability is absent
