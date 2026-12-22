"""Brands that lookalike and page-text checks compare against.

The list is short on purpose and is not a list of every domain a brand owns.
A real brand domain missing from it can raise a false alarm.

Where the country domains come from (checked December 2026):
- Google: https://www.google.com/supported_domains
- Amazon: the marketplace list in Amazon's Selling Partner API documentation
- PayPal, Apple, FedEx, Yahoo: a valid certificate naming the company, or
  nameservers on the company's own domain
The rest were checked one at a time against company-run sites or registry records.
"""

from typing import NamedTuple


class Brand(NamedTuple):
    name: str                      # as it appears in a domain label
    domains: tuple                 # registrable domains the brand uses
    words: tuple = ()              # as it appears in page text; empty: too ambiguous


def _brand(name, domains, words=None):
    return Brand(name, tuple(domains.split()), (name,) if words is None else words)


_GOOGLE = """
com ad ae com.af com.ag al am co.ao com.ar as at com.au az ba com.bd be bf bg com.bh
bi bj com.bn com.bo com.br bs bt co.bw by com.bz ca cd cf cg ch ci co.ck cl cm cn com.co
co.cr com.cu cv com.cy cz de dj dk dm com.do dz com.ec ee com.eg es com.et fi com.fj fm
fr ga ge gg com.gh com.gi gl gm gr com.gt gy com.hk hn hr ht hu co.id ie co.il im co.in
iq is it je com.jm jo co.jp co.ke com.kh ki kg co.kr com.kw kz la com.lb li lk co.ls lt
lu lv com.ly co.ma md me mg mk ml com.mm mn com.mt mu mv mw com.mx com.my co.mz com.na
com.ng com.ni ne nl no com.np nr nu co.nz com.om com.pa com.pe com.pg com.ph com.pk pl
pn com.pr ps pt com.py com.qa ro ru rw com.sa com.sb sc se com.sg sh si sk com.sl sn so
sm sr st com.sv td tg co.th com.tj tl tm tn to com.tr tt com.tw co.tz com.ua co.ug co.uk
com.uy co.uz com.vc co.ve co.vi com.vn vu ws rs co.za co.zm co.zw cat
""".split()

_AMAZON = """
com ca com.mx com.br ie es co.uk fr com.be nl de it se co.za pl eg com.tr sa ae in sg
com.au co.jp com.cn
""".split()

_PAYPAL = """
at be ca ch co co.in co.uk com com.au com.br com.hk com.mx com.sg de dk es fi fr ie in
it jp me net nl pl pt se
""".split()

_APPLE = """
at be ca ch co.in co.jp co.uk com com.au com.br com.cn com.mx com.sg de dk es fi fr ie
in it jp nl no pl pt se
""".split()

_FEDEX = """
ca co.in co.uk com com.au de fr it nl
""".split()

_YAHOO = """
ca co.in co.jp co.uk com com.au de es fr it nl
""".split()


def _on(name, ends, *others):
    return " ".join([f"{name}.{end}" for end in ends] + list(others))


BRANDS = (
    _brand("paypal", _on("paypal", _PAYPAL, "paypalobjects.com", "paypal-community.com")),
    _brand("apple", _on("apple", _APPLE, "icloud.com", "apple-cloudkit.com"), ()),
    _brand("icloud", "icloud.com apple.com"),
    _brand("google", _on("google", _GOOGLE, "google.org", "google-analytics.com", "youtube.com")),
    _brand("gmail", "gmail.com google.com"),
    _brand("microsoft", "microsoft.com microsoftonline.com live.com office.com azure.com"),
    _brand("office365", "office365.com office.com microsoft.com", ("office365", "office 365")),
    _brand("outlook", "outlook.com live.com office.com microsoft.com", ()),
    _brand("amazon", _on("amazon", _AMAZON, "amazon.science", "amazon-adsystem.com",
                        "amazonaws.com")),
    _brand("netflix", "netflix.com"),
    _brand("facebook", "facebook.com facebook.net fb.com meta.com"),
    _brand("instagram", "instagram.com instagram-engineering.com"),
    _brand("whatsapp", "whatsapp.com whatsapp.net"),
    _brand("linkedin", "linkedin.com linkedin.cn"),
    _brand("dropbox", "dropbox.com"),
    _brand("docusign", "docusign.com docusign.net"),
    _brand("adobe", "adobe.com adobe.io"),
    _brand("chase", "chase.com", ()),
    _brand("wellsfargo", "wellsfargo.com", ("wellsfargo", "wells fargo")),
    _brand("bankofamerica", "bankofamerica.com", ("bankofamerica", "bank of america")),
    _brand("citibank", "citibank.com citi.com"),
    _brand("coinbase", "coinbase.com"),
    _brand("binance", "binance.com binance.us"),
    _brand("steamcommunity", "steamcommunity.com steampowered.com", ()),
    _brand("github", "github.com github.io github.blog"),
    _brand("yahoo", _on("yahoo", _YAHOO)),
    _brand("fedex", _on("fedex", _FEDEX)),
    _brand("usps", "usps.com"),
)
