"""Brands that lookalike and page-text checks compare against.

The list is short on purpose and is not a list of every domain a brand owns.
A real brand domain missing from it can raise a false alarm.
"""

from typing import NamedTuple


class Brand(NamedTuple):
    name: str                      # as it appears in a domain label
    domains: tuple                 # registrable domains the brand uses
    words: tuple = ()              # as it appears in page text; empty: too ambiguous


def _brand(name, domains, words=None):
    return Brand(name, tuple(domains.split()), (name,) if words is None else words)


BRANDS = (
    _brand("paypal", "paypal.com paypal.me paypalobjects.com"),
    _brand("apple", "apple.com icloud.com", ()),
    _brand("icloud", "icloud.com apple.com"),
    _brand("google", "google.com google.co.uk google.de youtube.com"),
    _brand("gmail", "gmail.com google.com"),
    _brand("microsoft", "microsoft.com microsoftonline.com live.com office.com azure.com"),
    _brand("office365", "office365.com office.com microsoft.com", ("office365", "office 365")),
    _brand("outlook", "outlook.com live.com office.com microsoft.com", ()),
    _brand("amazon", "amazon.com amazon.co.uk amazon.de amazon.ca amazon.co.jp amazonaws.com"),
    _brand("netflix", "netflix.com"),
    _brand("facebook", "facebook.com fb.com meta.com"),
    _brand("instagram", "instagram.com"),
    _brand("whatsapp", "whatsapp.com whatsapp.net"),
    _brand("linkedin", "linkedin.com"),
    _brand("dropbox", "dropbox.com"),
    _brand("docusign", "docusign.com docusign.net"),
    _brand("adobe", "adobe.com"),
    _brand("chase", "chase.com", ()),
    _brand("wellsfargo", "wellsfargo.com", ("wellsfargo", "wells fargo")),
    _brand("bankofamerica", "bankofamerica.com", ("bankofamerica", "bank of america")),
    _brand("citibank", "citibank.com citi.com"),
    _brand("coinbase", "coinbase.com"),
    _brand("binance", "binance.com"),
    _brand("steamcommunity", "steamcommunity.com steampowered.com", ()),
    _brand("github", "github.com github.io"),
    _brand("yahoo", "yahoo.com"),
    _brand("fedex", "fedex.com"),
    _brand("usps", "usps.com"),
)
