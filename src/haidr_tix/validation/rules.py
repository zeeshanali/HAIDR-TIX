"""Observable validation rules.

``validate_observable`` normalises a value and attaches *flags* that later layers
(confidence, eligibility, platform adapters) act on. Hard failures (malformed,
over-broad CIDR, trivially benign hashes) produce ``ok=False``.

Flags (stable names, see ``FLAGS``):

- ``non_routable``: private, loopback, link-local, multicast, reserved or unspecified.
- ``documentation_address``: RFC 5737 / RFC 3849 ranges.
- ``reserved_name``: RFC 2606 / RFC 6761 names (example.com, .test, .invalid, .localhost, .example).
- ``cidr``: the value is a range, not a single address.
- ``cidr_requires_review``: a range that an analyst must explicitly review.
- ``protected``: overlaps protected infrastructure (configurable; never enforce).
- ``shared_infrastructure``: CDN, shared hosting, tunnelling or paste services.
- ``generic_user_agent``: common tooling UA such as curl/ or python-requests/.
- ``legitimate_scanner``: known research or commercial scanner.
- ``complex_pattern``: a STIX pattern that is not a single observable (hunting only).
- ``prefix_match``: a user agent with a trailing ``*``.
"""

from __future__ import annotations

import ipaddress
import re
from functools import cached_property

from pydantic import BaseModel, ConfigDict, Field

from haidr_tix.domain import Observable, ObservableType, ValidationResult
from haidr_tix.normalization.observables import NormalizationError, normalize_observable

FLAGS = (
    "non_routable",
    "documentation_address",
    "reserved_name",
    "cidr",
    "cidr_requires_review",
    "protected",
    "shared_infrastructure",
    "generic_user_agent",
    "legitimate_scanner",
    "complex_pattern",
    "prefix_match",
)

#: Flags that make an indicator ineligible for any network-enforcement package.
ENFORCEMENT_BLOCKING_FLAGS = frozenset(
    {
        "non_routable",
        "documentation_address",
        "reserved_name",
        "cidr_requires_review",
        "protected",
        "shared_infrastructure",
        "generic_user_agent",
        "legitimate_scanner",
        "complex_pattern",
    }
)

_DOC_NETS = [
    ipaddress.ip_network(n) for n in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
]
_RESERVED_SUFFIXES = ("example.com", "example.net", "example.org", "example", "test", "invalid", "localhost")

_EMPTY_HASHES = {
    "d41d8cd98f00b204e9800998ecf8427e",  # md5("")
    "da39a3ee5e6b4b0d3255bfef95601890afd80709",  # sha1("")
    "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",  # sha256("")
    "cf83e1357eefb8bdf1542850d66d8007d620e4050b5715dc83f4a921d36ce9ce"
    "47d0d13c5d85f2b0ff8318d2877eec2f63b931bd47417a81a538327af927da3e",  # sha512("")
}

# Conservative built-in defaults. Deployments extend them in exclusions.yaml.
DEFAULT_PROTECTED_NETWORKS = [
    "1.1.1.1/32", "1.0.0.1/32", "8.8.8.8/32", "8.8.4.4/32", "9.9.9.9/32", "149.112.112.112/32",
    "208.67.222.222/32", "208.67.220.220/32", "2606:4700:4700::1111/128", "2001:4860:4860::8888/128",
    "168.63.129.16/32",  # Azure platform (wireserver / DNS)
    "169.254.169.254/32",  # cloud instance metadata
]  # fmt: skip
DEFAULT_PROTECTED_DOMAINS = [
    "microsoft.com", "windows.net", "azure.com", "office.com", "office365.com", "live.com",
    "microsoftonline.com", "google.com", "googleapis.com", "gstatic.com", "amazonaws.com", "aws.amazon.com",
    "apple.com", "icloud.com", "github.com", "githubusercontent.com", "cloudflare.com", "akamai.com",
    "mitre.org", "cisa.gov", "haidr.net",
]  # fmt: skip
DEFAULT_SHARED_INFRASTRUCTURE_DOMAINS = [
    "cloudfront.net", "azureedge.net", "azurefd.net", "azurewebsites.net", "blob.core.windows.net",
    "akamaized.net", "fastly.net", "edgekey.net", "cdn.cloudflare.net", "workers.dev", "pages.dev",
    "trycloudflare.com", "ngrok.io", "ngrok-free.app", "ngrok.app", "loca.lt", "serveo.net",
    "webhook.site", "requestbin.net", "pipedream.net", "interact.sh", "oast.fun", "oast.pro", "oast.live",
    "burpcollaborator.net", "pastebin.com", "paste.ee", "transfer.sh", "file.io", "github.io",
    "vercel.app", "netlify.app", "herokuapp.com", "onrender.com", "glitch.me", "duckdns.org", "no-ip.com",
    "ddns.net", "discord.com", "discordapp.com", "telegram.org", "t.me", "dropbox.com", "drive.google.com",
    "sharepoint.com", "onedrive.live.com",
]  # fmt: skip
DEFAULT_GENERIC_USER_AGENTS = [
    r"^curl/[\d.]+$", r"^Wget/", r"^python-requests/", r"^Python-urllib/", r"^python-httpx/",
    r"^aiohttp/", r"^Go-http-client/", r"^okhttp/", r"^Java/", r"^Apache-HttpClient/", r"^axios/",
    r"^node-fetch", r"^PostmanRuntime/", r"^Mozilla/5\.0$", r"^Mozilla/4\.0$", r"^-$",
    r"^HeadlessChrome", r"^libwww-perl/", r"^PowerShell/",
]  # fmt: skip
DEFAULT_SCANNER_USER_AGENTS = [
    r"CensysInspect", r"Expanse", r"Shodan", r"zgrab", r"masscan", r"Nmap Scripting Engine",
    r"Qualys", r"Nessus", r"Tenable", r"Rapid7", r"InternetMeasurement", r"Palo Alto Networks",
    r"ModatScanner", r"LeakIX", r"Detectify", r"BitSightBot", r"SecurityScorecard",
]  # fmt: skip


class ValidationPolicy(BaseModel):
    """Validation thresholds and exclusion lists (``exclusions.yaml`` / policy)."""

    model_config = ConfigDict(extra="forbid")

    min_ipv4_prefix: int = Field(default=24, ge=8, le=32, description="Broader IPv4 ranges are rejected")
    min_ipv6_prefix: int = Field(default=48, ge=16, le=128, description="Broader IPv6 ranges are rejected")
    protected_networks: list[str] = Field(default_factory=lambda: list(DEFAULT_PROTECTED_NETWORKS))
    protected_domains: list[str] = Field(default_factory=lambda: list(DEFAULT_PROTECTED_DOMAINS))
    shared_infrastructure_networks: list[str] = Field(default_factory=list)
    shared_infrastructure_domains: list[str] = Field(
        default_factory=lambda: list(DEFAULT_SHARED_INFRASTRUCTURE_DOMAINS)
    )
    generic_user_agents: list[str] = Field(default_factory=lambda: list(DEFAULT_GENERIC_USER_AGENTS))
    scanner_user_agents: list[str] = Field(default_factory=lambda: list(DEFAULT_SCANNER_USER_AGENTS))
    allow_reserved_for_tests: bool = Field(
        default=False,
        description="Test-only: do not flag documentation ranges / reserved names. Never in production.",
    )

    @cached_property
    def _protected_nets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(n, strict=False) for n in self.protected_networks]

    @cached_property
    def _shared_nets(self) -> list[ipaddress.IPv4Network | ipaddress.IPv6Network]:
        return [ipaddress.ip_network(n, strict=False) for n in self.shared_infrastructure_networks]

    @cached_property
    def _generic_ua(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.generic_user_agents]

    @cached_property
    def _scanner_ua(self) -> list[re.Pattern[str]]:
        return [re.compile(p, re.IGNORECASE) for p in self.scanner_user_agents]


def _domain_matches(domain: str, suffixes: list[str] | tuple[str, ...]) -> bool:
    return any(domain == s or domain.endswith("." + s) for s in suffixes)


def _check_ip(obs: Observable, policy: ValidationPolicy, res: ValidationResult) -> None:
    net = ipaddress.ip_network(obs.value, strict=False)
    if net.num_addresses > 1:
        res.flags.append("cidr")
        min_prefix = policy.min_ipv4_prefix if net.version == 4 else policy.min_ipv6_prefix
        if net.prefixlen < min_prefix:
            res.errors.append(f"overly broad range /{net.prefixlen} (minimum /{min_prefix})")
            return
        res.flags.append("cidr_requires_review")
    addr = net.network_address
    is_doc = any(net.subnet_of(d) for d in _DOC_NETS if d.version == net.version)  # type: ignore[arg-type]
    if is_doc:
        if not policy.allow_reserved_for_tests:
            res.flags.append("documentation_address")
    elif (
        addr.is_private
        or addr.is_loopback
        or addr.is_link_local
        or addr.is_multicast
        or addr.is_reserved
        or addr.is_unspecified
        or not addr.is_global
    ):
        res.flags.append("non_routable")
    if any(net.overlaps(p) for p in policy._protected_nets if p.version == net.version):  # type: ignore[arg-type]
        res.flags.append("protected")
    if any(net.overlaps(s) for s in policy._shared_nets if s.version == net.version):  # type: ignore[arg-type]
        res.flags.append("shared_infrastructure")


def _check_domain(domain: str, policy: ValidationPolicy, res: ValidationResult) -> None:
    if _domain_matches(domain, _RESERVED_SUFFIXES) and not policy.allow_reserved_for_tests:
        res.flags.append("reserved_name")
    if _domain_matches(domain, policy.protected_domains):
        res.flags.append("protected")
    if _domain_matches(domain, policy.shared_infrastructure_domains):
        res.flags.append("shared_infrastructure")


def validate_observable(
    observable_type: ObservableType | str,
    value: str,
    policy: ValidationPolicy | None = None,
) -> ValidationResult:
    """Normalise and validate one observable. Never raises for bad input."""
    policy = policy or ValidationPolicy()
    try:
        obs = normalize_observable(observable_type, value)
    except NormalizationError as exc:
        return ValidationResult(ok=False, errors=[f"malformed: {exc}"])
    res = ValidationResult(ok=True, observable=obs)
    t = obs.type
    if t in (ObservableType.IPV4, ObservableType.IPV6):
        _check_ip(obs, policy, res)
    elif t is ObservableType.DOMAIN:
        _check_domain(obs.value, policy, res)
    elif t is ObservableType.URL:
        from urllib.parse import urlsplit

        host = urlsplit(obs.value).hostname or ""
        try:
            ipaddress.ip_address(host)
            ip_obs = Observable(type=ObservableType.IPV6 if ":" in host else ObservableType.IPV4, value=host)
            _check_ip(ip_obs, policy, res)
        except ValueError:
            _check_domain(host, policy, res)
        # A URL on shared infrastructure is still specific (path); keep the flag for scoring only.
    elif t.is_hash:
        if obs.value in _EMPTY_HASHES:
            res.errors.append("hash of an empty file is never an indicator")
    elif t is ObservableType.USER_AGENT:
        ua = obs.value.rstrip("*")
        if obs.value.endswith("*"):
            res.flags.append("prefix_match")
        if any(p.search(ua) for p in policy._generic_ua):
            res.flags.append("generic_user_agent")
        if any(p.search(ua) for p in policy._scanner_ua):
            res.flags.append("legitimate_scanner")
    else:
        res.flags.append("complex_pattern")
    res.flags = sorted(set(res.flags))
    res.ok = not res.errors
    if not res.ok:
        res.observable = obs  # keep for diagnostics; callers must check ``ok``
    return res
