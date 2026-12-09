"""Pure destination checks for HTTP research and provider adapters."""

import re
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from ipaddress import IPv4Address, IPv4Network, IPv6Address, IPv6Network, ip_address
from urllib.parse import urlsplit

type Address = IPv4Address | IPv6Address
type Network = IPv4Network | IPv6Network

_DNS_LABEL = re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?")
_DEFAULT_PORTS = {"https": 443, "http": 80}
_AUTHORITY = re.compile(r"(?:\[[0-9a-fA-F:.]+\]|[A-Za-z0-9.-]+)(?::[0-9]+)?")


class DestinationDenied(PermissionError):
    """The URL or its resolved addresses violate the outbound policy."""


@dataclass(frozen=True, slots=True)
class HttpOrigin:
    scheme: str
    host: str
    port: int

    @classmethod
    def from_url(cls, url: str) -> "HttpOrigin":
        if any(char.isspace() or ord(char) < 32 or ord(char) == 127 for char in url):
            raise DestinationDenied("Unsafe characters in HTTP destination")
        if "\\" in url or "#" in url:
            raise DestinationDenied("Unsafe characters in HTTP destination")
        host: str | None = None
        port: int | None = None
        try:
            parsed = urlsplit(url)
            host = parsed.hostname
            port = parsed.port
        except ValueError:
            # Parsing errors can contain the supplied URL.
            parsed = None
        if (
            parsed is None
            or parsed.scheme not in _DEFAULT_PORTS
            or host is None
            or port == 0
            or not _AUTHORITY.fullmatch(parsed.netloc)
        ):
            raise DestinationDenied("Invalid HTTP origin")

        address = _parse_address(host)
        if address is not None:
            if parsed.netloc.startswith("[") != isinstance(address, IPv6Address):
                raise DestinationDenied("Invalid HTTP address")
            host = address.compressed
        else:
            if parsed.netloc.startswith("["):
                raise DestinationDenied("Invalid HTTP address")
            host = host.removesuffix(".")
            labels = host.split(".")
            if len(host) > 253 or not all(
                _DNS_LABEL.fullmatch(label) for label in labels
            ):
                raise DestinationDenied("Invalid DNS hostname")
            # A numeric final label can be interpreted as a non-canonical IPv4 address.
            last = labels[-1]
            if last.isdigit() or re.fullmatch(r"0x[0-9a-f]+", last):
                raise DestinationDenied("Ambiguous HTTP address")
        return cls(
            parsed.scheme,
            host,
            port if port is not None else _DEFAULT_PORTS[parsed.scheme],
        )


def _parse_address(host: str) -> Address | None:
    try:
        return ip_address(host)
    except ValueError:
        return None


def _normalize_address(address: Address) -> Address:
    if isinstance(address, IPv6Address):
        return address.ipv4_mapped or address
    return address


class OutboundPolicy:
    """Use exact origins for public requests and bound trusted private connections."""

    def __init__(
        self,
        public_origins: frozenset[HttpOrigin],
        trusted_networks: Mapping[HttpOrigin, tuple[Network, ...]] | None = None,
    ) -> None:
        if any(origin.scheme != "https" for origin in public_origins):
            raise ValueError("Public outbound origins must use HTTPS")
        self._public_origins = public_origins
        self._trusted_networks = dict(trusted_networks or {})

    def authorize_url(
        self, url: str, *, trusted_origin: HttpOrigin | None = None
    ) -> HttpOrigin:
        """Check the destination before DNS. Trusted origin comes from application config."""
        origin = HttpOrigin.from_url(url)
        self._allowed_networks(origin, trusted_origin)
        return origin

    def authorize_addresses(
        self,
        origin: HttpOrigin,
        resolved: Sequence[Address],
        *,
        trusted_origin: HttpOrigin | None = None,
    ) -> tuple[Address, ...]:
        """Check every answer. A transport must connect to a returned address directly."""
        networks = self._allowed_networks(origin, trusted_origin)
        if not resolved:
            raise DestinationDenied("The HTTP destination has no address")
        addresses = tuple(
            dict.fromkeys(_normalize_address(address) for address in resolved)
        )
        literal = _parse_address(origin.host)
        if literal is not None and addresses != (_normalize_address(literal),):
            raise DestinationDenied("The HTTP destination does not match its address")
        for address in addresses:
            if (
                address.is_unspecified
                or address.is_multicast
                or address.is_link_local
                or address.is_reserved
                or (
                    isinstance(address, IPv6Address)
                    and (address.sixtofour or address.teredo)
                )
            ):
                raise DestinationDenied("The HTTP destination has a prohibited address")
            if networks is not None:
                if not any(address in network for network in networks):
                    raise DestinationDenied(
                        "The HTTP address is outside the trusted network"
                    )
            elif not address.is_global or (
                isinstance(address, IPv6Address) and address.is_site_local
            ):
                raise DestinationDenied(
                    "The public HTTP destination must have a global address"
                )
        return addresses

    def _allowed_networks(
        self, origin: HttpOrigin, trusted_origin: HttpOrigin | None
    ) -> tuple[Network, ...] | None:
        if trusted_origin is not None:
            if origin != trusted_origin or not self._trusted_networks.get(origin):
                raise DestinationDenied(
                    "The destination does not match the trusted connection"
                )
            return self._trusted_networks[origin]
        if origin not in self._public_origins:
            raise DestinationDenied("The public HTTP origin is not authorized")
        return None
