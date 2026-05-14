"""
Chronicle SOAR action — Nmap QuickScan.

This is the first action to run in a typical IR playbook when a suspicious
host is identified. It answers the question "is this host alive and what is
exposed?" in under 2 minutes by scanning the top 100 most common ports with
service version detection.

Typical playbook position:
  Alert received → QuickScan → branch on verdict →
    CLEAN/LOW  → log and close
    MEDIUM     → notify analyst
    HIGH       → escalate and run OSScan
    DOWN       → verify host reachability via alternate method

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
ACTION_NAME = "QuickScan"


def _validate_target(target: str) -> Tuple[bool, str]:
    """
    Validate the scan target at the action layer before passing it to the manager.

    DEFENCE IN DEPTH: Validation is performed at both the action layer (here)
    and the manager layer (_validate_target in NmapManager). A compromised or
    malformed playbook input must be rejected before it reaches the subprocess.
    Relying solely on manager-layer validation would allow an attacker who can
    influence playbook parameters to reach the command-building layer.

    Applies the same three checks as NmapManager._validate_target:
      1. Empty check.
      2. RFC 1035 length check.
      3. Whitelist regex check — the critical injection prevention gate.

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
    Chronicle SOAR entry point for the Nmap QuickScan action.

    Reads the Target and Additional Options parameters from the playbook,
    validates the target, delegates execution to NmapManager, attaches
    enrichment to matching SOAR entities, and ends the action with the
    risk verdict so the playbook can branch accordingly.

    The second argument to siemplify.end() is the verdict string
    (CRITICAL / HIGH / MEDIUM / LOW / CLEAN / DOWN / false). The playbook
    uses this value to route to the appropriate next step.

    On any failure, ends with result "false" so the playbook can route to
    an error-handling branch rather than silently continuing.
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
    # The manager will validate again before building the subprocess command.
    is_valid, error_message = _validate_target(target)
    if not is_valid:
        siemplify.LOGGER.error(f"Target validation failed: {error_message}")
        siemplify.end(f"QuickScan failed: {error_message}", "false")
        return

    try:
        manager = NmapManager(config)
        result, enrichment = manager.quick_scan(target, additional_options)

        host_status: str = result.get("status", "")
        open_port_count: str = enrichment.get("NMAP_QS_Open_Port_Count", "0")
        services: str = enrichment.get("NMAP_QS_Services", "")

        if host_status == "up":
            human_readable = (
                f"✅ Quick scan of {target} complete — {open_port_count} open ports found. "
                f"Services: {services if services else 'none detected'}."
            )
        else:
            human_readable = (
                f"⚠️ Quick scan of {target} complete — host appears to be down or unreachable."
            )

        siemplify.LOGGER.info(
            f"QuickScan completed for {target} — status: {host_status}, "
            f"verdict: {enrichment.get('NMAP_QS_Verdict', 'N/A')}"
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
        # Using the verdict allows the playbook to route based on risk level:
        # CRITICAL/HIGH → escalate, MEDIUM → investigate, LOW/CLEAN → log, DOWN → check reachability.
        siemplify.end(human_readable, enrichment.get("NMAP_QS_Verdict", "false"))

    except Exception as exc:
        siemplify.LOGGER.error(f"QuickScan encountered an error for target {target}: {str(exc)}")
        # Surface a sanitised message — never expose raw stack traces to the
        # SOAR case timeline as they may contain internal paths or system details.
        siemplify.end(f"QuickScan failed for target {target}: {str(exc)}", "false")

    finally:
        # Guarantees a closing log entry in every execution regardless of outcome.
        siemplify.LOGGER.info(f"===== Action {ACTION_NAME} finished =====")


if __name__ == "__main__":
    main()
