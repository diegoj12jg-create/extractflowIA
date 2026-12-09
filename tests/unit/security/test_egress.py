from ipaddress import IPv4Address, ip_address, ip_network

import pytest

from extractflowia.security.egress import DestinationDenied, HttpOrigin, OutboundPolicy

PUBLIC = HttpOrigin.from_url("https://research.example")
LOCAL = HttpOrigin.from_url("http://localhost:8000")
POLICY = OutboundPolicy(frozenset({PUBLIC}), {LOCAL: (ip_network("127.0.0.1/32"),)})


def test_public_policy_authorizes_exact_https_origin_and_global_addresses() -> None:
    origin = POLICY.authorize_url("HTTPS://RESEARCH.EXAMPLE.:443/page?term=sample")
    addresses = [ip_address("93.184.216.34"), ip_address("2606:4700::1111")]
    assert origin == PUBLIC
    assert POLICY.authorize_addresses(origin, addresses) == tuple(addresses)


@pytest.mark.parametrize(
    "url",
    [
        "http://research.example",
        "https://research.example:444/",
        "https://research.example.other.example/",
        "https://research.example@other.example/",
        "https://research.example\\@other.example/",
        "https://research.example\n/",
        "https://%72esearch.example/",
        "https://research.example:/",
        "https://research.example/#fragment",
        "https://2130706433/",
        "https://0x7f000001/",
        "https://127.1/",
        "https://[v1.research.example]/",
        "file:///etc/hosts",
    ],
)
def test_untrusted_urls_outside_exact_origin_are_rejected(url: str) -> None:
    with pytest.raises(DestinationDenied):
        POLICY.authorize_url(url)


@pytest.mark.parametrize(
    "address",
    [
        "127.0.0.1",
        "::ffff:127.0.0.1",
        "10.1.2.3",
        "169.254.169.254",
        "100.64.0.1",
        "224.0.0.1",
        "fe80::1",
        "2002:7f00:1::",
    ],
)
def test_one_unsafe_dns_answer_rejects_entire_public_destination(address: str) -> None:
    with pytest.raises(DestinationDenied):
        POLICY.authorize_addresses(
            PUBLIC, [ip_address("93.184.216.34"), ip_address(address)]
        )


def test_private_addresses_require_trusted_context_and_matching_network() -> None:
    with pytest.raises(DestinationDenied):
        POLICY.authorize_url("http://localhost:8000")
    assert POLICY.authorize_url("http://localhost:8000", trusted_origin=LOCAL) == LOCAL
    with pytest.raises(DestinationDenied):
        POLICY.authorize_url("https://research.example", trusted_origin=LOCAL)
    with pytest.raises(DestinationDenied):
        POLICY.authorize_addresses(
            LOCAL, [ip_address("127.0.0.2")], trusted_origin=LOCAL
        )
    assert POLICY.authorize_addresses(
        LOCAL, [ip_address("127.0.0.1")], trusted_origin=LOCAL
    ) == (IPv4Address("127.0.0.1"),)


def test_link_local_is_rejected_even_in_trusted_network() -> None:
    trusted = HttpOrigin.from_url("http://private.example")
    policy = OutboundPolicy(frozenset(), {trusted: (ip_network("169.254.0.0/16"),)})
    with pytest.raises(DestinationDenied):
        policy.authorize_addresses(
            trusted, [ip_address("169.254.169.254")], trusted_origin=trusted
        )


def test_ip_literal_requires_the_same_destination_address() -> None:
    literal = HttpOrigin.from_url("https://[2606:4700::1111]/")
    policy = OutboundPolicy(frozenset({literal}))
    assert policy.authorize_addresses(literal, [ip_address("2606:4700::1111")])
    with pytest.raises(DestinationDenied, match="Invalid HTTP origin"):
        policy.authorize_url("https://[2606:4700::1111]suffix/")
    with pytest.raises(DestinationDenied):
        policy.authorize_addresses(literal, [ip_address("2606:4700::1112")])


def test_empty_dns_answers_are_rejected() -> None:
    with pytest.raises(DestinationDenied):
        POLICY.authorize_addresses(PUBLIC, [])
