"""Safe BPF capture filter presets and validation."""

import re

from app.capture.exceptions import InvalidFilterError

BPF_PRESETS: dict[str, str] = {
    "all_ip": "ip or ip6",
    "tcp_only": "tcp",
    "udp_only": "udp",
    "dns_only": "port 53",
    "icmp_only": "icmp or icmp6",
}

_SAFE_BPF_PATTERN = re.compile(r"^[a-zA-Z0-9\s\.\:\-\(\)\/]+$")


def validate_bpf_filter(bpf_filter: str | None) -> str | None:
    """Validate and normalize an optional BPF filter string."""
    if bpf_filter is None:
        return None
    cleaned = bpf_filter.strip()
    if not cleaned:
        return None
    if len(cleaned) > 200:
        raise InvalidFilterError("BPF filter exceeds maximum length of 200 characters.")
    if not _SAFE_BPF_PATTERN.match(cleaned):
        raise InvalidFilterError("BPF filter contains unsupported characters.")
    return cleaned
