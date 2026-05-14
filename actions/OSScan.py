"""
Chronicle SOAR action — Nmap OSScan.

Performs OS detection combined with port and service scanning. OS detection
uses TCP/IP stack fingerprinting (-O flag) to identify the operating system
running on the target host.

Important: OS detection requires elevated privileges on the Remote Agent
(root on Linux, Administrator on Windows). If the Remote Agent lacks these
privileges, Nmap will still return port and service data but os_info will be
None. This action degrades gracefully — it always returns port data even when
OS detection is inconclusive.

Typical playbook position:
  QuickScan (HIGH verdict) → OSScan → branch on verdict →
    EOL OS detected → immediate escalation
    Unexpected services → analyst investigation
    Classification known → route to asset-specific playbook

This file contains zero business logic. All scan execution, XML parsing,
enrichment calculation, and verdict determination are handled exclusively
by NmapManager in core/manager.py.
"""

# Standard library
from typing import Tuple

# Third-party
from SiemplifyAction import SiemplifyAction
from SiemplifyUtils import output_handler
from TIPCommon import extract_script_param

# Local
from ..core.auth import get_configuration
from ..core.manager import NmapManager
from ..core.constants import ALLOWED_TARGET_PATTERN, MAX_TARGET_LENGTH


INTEGRATION_NAME = "Nmap"
ACTION_NAME = "OSScan"


def _validate_target(target: str) -> Tuple[bool, str]:
    """
    Validate the scan target at the action layer before passing it to the manager.

    DEFENCE IN DEPTH: Validation is performed at both the action layer (here)
    and the manager layer (_validate_target in NmapManager). A compromised or
    malformed playbook input must be rejected before it reaches the subprocess.
    Relying solely on manager-layer validation would allow an attacker who can
    influence playbook parameters to reach the command-building layer.

    Args:
        target: The raw target string, already stripped of whitespace.

    Returns:
        Tuple of (bool, str):
            (True, "")               — target is safe to use.
            (False, "<error message>") — target failed a check.
    """
    if not target:
        return (False, "Target cannot be empty — provide an IP address or hostname")

    if len(target) > MAX_TARGET_LENGTH:
        return (
            False,
            f"Target exceeds maximum allowed length of {MAX_TARGET_LENGTH} "
            "characters per RFC 1035",
        )

    # SECURITY CRITICAL: Whitelist regex — only characters valid in IP addresses
    # and hostnames are permitted. This is the primary injection prevention gate
    # at the action layer. The manager applies the same check as a second line
    # of defence. Never replace this with a blacklist approach.
    if not ALLOWED_TARGET_PATTERN.match(target):
        return (
            False,
            "Target contains invalid characters. Only alphanumeric characters, "
            "dots, hyphens, colons, and brackets are permitted — this is a "
            "security requirement to prevent command injection",
        )

    return (True, "")


@output_handler
def main() -> None:
    """
    Chronicle SOAR entry point for the Nmap OSScan action.

    Reads the Target and Additional Options parameters from the playbook,
    validates the target, delegates execution to NmapManager.os_scan(),
    attaches enrichment to matching SOAR entities, and ends the action with
    the risk verdict.

    Human-readable message variants:
      - OS detected:     includes OS name, confidence percentage, and classification.
      - OS inconclusive: notes that elevated privileges may be required.
      - Host down:       notes the host did not respond.

    The second argument to siemplify.end() is the verdict string used by the
    playbook for branching. On any failure, ends with "false".
    """
    siemplify = SiemplifyAction()
    siemplify.script_name = ACTION_NAME

    siemplify.LOGGER.info(f"===== Action {ACTION_NAME} started =====")

    config = get_configuration(siemplify)
    siemplify.LOGGER.info("Configuration loaded successfully")

    target: str = extract_script_param(
        siemplify=siemplify,
        input_dictionary=siemplify.parameters,
        param_name="Target",
        is_mandatory=True,
        print_value=True,
    )

    additional_options: str = extract_script_param(
        siemplify=siemplify,
        input_dictionary=siemplify.parameters,
        param_name="Additional Options",
        is_mandatory=False,
        print_value=True,
        default_value="",
    )

    target = target.strip()

    # Validate at the action layer — defence in depth.
    is_valid, error_message = _validate_target(target)
    if not is_valid:
        siemplify.LOGGER.error(f"Target validation failed: {error_message}")
        siemplify.end(f"OSScan failed: {error_message}", "false")
        return

    try:
        manager = NmapManager(config)
        result, enrichment = manager.os_scan(target, additional_options)

        host_status: str = result.get("status", "")
        open_port_count: str = enrichment.get("NMAP_OS_Open_Port_Count", "0")
        os_name: str = enrichment.get("NMAP_OS_Name", "Unknown")
        os_accuracy: str = enrichment.get("NMAP_OS_Accuracy", "N/A")
        classification: str = enrichment.get("NMAP_OS_Host_Classification", "Unknown")

        # Build the human-readable message based on what OS detection returned.
        # os_info being None (OS detection inconclusive) is handled gracefully —
        # the enrichment will contain "Unknown" for OS fields in that case.
        if host_status == "up":
            if os_name != "Unknown":
                human_readable = (
                    f"✅ OS scan of {target} complete — {open_port_count} open ports. "
                    f"OS: {os_name} ({os_accuracy}% confidence). "
                    f"Classification: {classification}."
                )
            else:
                human_readable = (
                    f"✅ OS scan of {target} complete — {open_port_count} open ports. "
                    "OS detection inconclusive — elevated privileges may be required "
                    "on the Remote Agent."
                )
        else:
            human_readable = (
                f"⚠️ OS scan of {target} complete — host appears to be down or unreachable."
            )

        siemplify.LOGGER.info(
            f"OSScan completed for {target} — status: {host_status}, "
            f"OS: {os_name}, verdict: {enrichment.get('NMAP_OS_Verdict', 'N/A')}"
        )

        siemplify.result.add_result_json(result)

        # Attach enrichment to every SOAR entity whose identifier matches the
        # scanned target. This writes the enrichment fields directly onto the
        # entity card on the SOAR case wall, making findings immediately visible
        # to analysts without requiring them to open the action result JSON.
        for entity in siemplify.target_entities:
            if entity.identifier.strip().lower() == target.lower():
                siemplify.result.add_entity_enrichment(entity.identifier, enrichment)
                siemplify.LOGGER.info(
                    f"Enrichment attached to entity: {entity.identifier}"
                )

        # The second argument is what the playbook branches on.
        siemplify.end(human_readable, enrichment.get("NMAP_OS_Verdict", "false"))

    except Exception as exc:
        siemplify.LOGGER.error(f"OSScan encountered an error for target {target}: {str(exc)}")
        siemplify.end(f"OSScan failed for target {target}: {str(exc)}", "false")

    finally:
        siemplify.LOGGER.info(f"===== Action {ACTION_NAME} finished =====")


if __name__ == "__main__":
    main()
