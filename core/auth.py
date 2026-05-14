"""
Configuration loader for the Nmap Chronicle SOAR integration.

Nmap requires no authentication credentials since it is a locally installed
command-line tool executed directly on the Remote Agent. This file exists for
architectural consistency with other integrations in the platform (e.g. Cuckoo,
Jira) and to allow future configuration parameters — such as a custom Nmap path
or scan profile presets — to be added without restructuring the integration.
"""

# Standard library
from dataclasses import dataclass, field

# Third-party
from TIPCommon import extract_script_param


@dataclass
class NmapConfiguration:
    """
    Typed container for Nmap integration configuration parameters.

    Nmap itself requires no credentials. This dataclass holds any optional
    analyst-supplied configuration that modifies scan behaviour at the
    integration level rather than the individual action level.

    Fields:
        additional_options: A string of extra Nmap flags that analysts can
                            configure on the SOAR integration settings page.
                            These are appended to every scan command after the
                            action-specific flags and before the target.
                            Dangerous shell characters are filtered by the
                            manager before these flags reach the subprocess.
    """

    # Allows analysts to append custom Nmap flags through the SOAR integration
    # configuration page if needed for advanced use cases — for example,
    # "--max-retries 2" to reduce scan duration on unreliable networks, or
    # "--source-port 53" to bypass certain firewall rules. The manager's
    # _parse_additional_options method sanitises this value before use.
    additional_options: str = field(default="")


def get_configuration(siemplify) -> NmapConfiguration:
    """
    Extract Nmap integration configuration from the Chronicle SOAR global
    configuration page and return it as a typed NmapConfiguration dataclass.

    This function is called once at the start of each action. Because Nmap
    requires no credentials, the only configurable parameter is an optional
    string of additional flags. The value is stripped of leading/trailing
    whitespace before storage to prevent accidental spaces from causing
    command-building issues downstream.

    Args:
        siemplify: The SiemplifyAction instance provided by the SOAR framework.
                   Its .parameters dict holds values from the integration
                   configuration page.

    Returns:
        NmapConfiguration populated with the additional_options value from
        the SOAR integration configuration, or an empty string if not set.
    """
    additional_options: str = extract_script_param(
        siemplify=siemplify,
        input_dictionary=siemplify.parameters,
        param_name="Additional Options",
        is_mandatory=False,
        print_value=True,   # Safe to log — contains no credentials or secrets
        default_value="",   # Empty string means no extra flags are appended
    )

    return NmapConfiguration(
        additional_options=additional_options.strip(),
    )
