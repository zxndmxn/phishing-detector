# phishing-detector

**Takes a link apart and shows why it smells wrong, point by point.**

<img src="docs/hero.svg" width="480" alt="paypa1-secure spelled out in tiles, the digit 1 posing as the letter l">

Scores a link 0 to 100 and gives a reason for every point.

**A low score does not mean a link is safe.** It means the checks that ran found little.

## Try it

```
$ phishing-detector http://paypa1-secure.test:8081/login
http://paypa1-secure.test:8081/login
Score 60/100  SUSPICIOUS
  +45  'paypa1-secure' is made to look like 'paypal'
  +15  unusual port 8081 for http
  not checked: page and certificate (offline run; use --fetch)
```

## Install

Python 3.12+, no third-party packages.

```
git clone https://github.com/zxndmxn/phishing-detector
cd phishing-detector
python3 -m phishing_detector 'http://example.com'
```

`pipx install .` adds the `phishing-detector` command.

## Use

```
phishing-detector [--fetch] [--json] [--no-color] URL
```

Quote the URL. Without `--fetch` nothing touches the network.

**`--fetch` contacts the site.** Its owner sees your IP address and the time,
and your DNS resolver sees the name. A link made for one recipient may tell the
sender that it was opened. Use it only where you are authorized to.

## How well it does

`samples/` holds 26 made-up, labelled links and pages.
`python3 samples/evaluate.py` scores them:

| | Total | Wrong |
|---|---:|---:|
| Phishing samples | 14 | 3 missed |
| Benign samples | 12 | 3 false alarms |

These samples were written alongside the rules, so this shows behaviour, not real-world accuracy.

<details>
<summary><b>Exit codes</b></summary>

| Exit | Meaning |
|-----:|---------|
| 0 | low (score under 30) |
| 1 | suspicious (score 30 or more) |
| 2 | error (including output that cannot be written), or `--fetch` could not read the whole page and the score is low |

</details>

<details>
<summary><b>What is checked, and the points</b></summary>

Each check counts once. The score stops at 100: reasons found after that are
still listed, without points (`"points": 0` in JSON).

| Check | Points | Needs `--fetch` |
|-------|-------:|:---:|
| Host imitates a listed brand (lookalike characters, one typo, `i` for `l`, brand inside another domain or subdomain, joined with a sign-in word, its exact name on an unlisted ending, or a customer's name on shared hosting) | 30 to 45 | |
| `@` in front of the real host, more if it looks like a domain | 35 + 10 | |
| IP address as the host, more if disguised (`http://167772161/`) | 35 + 15 | |
| Punycode host, more if one label mixes alphabets | 20 + 25 | |
| Port other than 80 for http or 443 for https | 15 | |
| Long subdomain (four or more labels, or over 30 characters) | 15 | |
| Redirect to another domain | 10 | yes |
| Certificate does not verify | 30 | yes |
| Certificate under 7 days old, or under 30 | 15 or 10 | yes |
| Password field, more if the page is plain HTTP | 10 + 20 | yes |
| Form posts to another domain, more if it carries the password | 15 + 25 | yes |
| Title or heading names a listed brand, more with a password field | 15 + 20 | yes |
| Obfuscated inline JavaScript | 20 | yes |

Anything that could not be checked is listed as `not checked` with the reason.
Fetching only ever adds points to the offline score. With `--json`,
`page_checked` is true only when the whole intended page was read.

</details>

<details>
<summary><b>How fetching is limited</b></summary>

- Only public addresses. Loopback, private, link-local, carrier-grade NAT,
  multicast, reserved and cloud metadata addresses are refused, including
  IPv4-mapped and NAT64 forms. If any address for a name is refused, the name
  is refused.
- The connection goes to the exact address that was checked, so a second DNS
  answer cannot redirect it. The certificate is still checked against the name.
- Every redirect is checked again. At most 5 are followed.
- 10 seconds for the whole check, 1 MiB of page. The download gets 8 of them.
- Only the character sets in the web's Encoding Standard are used. Any other
  name a server gives is ignored, as a browser ignores it.
- A `Refresh` header or meta refresh is reported and not followed, so the page
  does not count as fully read.
- GET only. No cookies, credentials or referrer. No JavaScript is run, no form
  is submitted, and no script, image or stylesheet is downloaded.
- Proxy environment variables are ignored, so `--fetch` needs direct access.
- A page behind a certificate that does not verify is not requested.

Text from links and pages is stripped of control and formatting characters
before it is printed. Colour is used only on a terminal, and never when
`NO_COLOR` is set or `TERM=dumb`. The colors are made for dark terminals.

</details>

<details>
<summary><b>What it misses</b></summary>

Missed:

- a password form on an ordinary domain that posts to itself, with an old
  certificate and no brand name (scores 10)
- a page on a shared host that builds its form with JavaScript (0)
- a made-up "invoice" link with nothing unusual in its shape (0)

False alarms:

- a home router's admin page, because the host is an IP address (35)
- a site that signs in through a separate identity provider (50)
- a brand's own second domain that is not in the list (30)

I wrote these samples alongside the rules, so they show how the tool behaves,
not how accurate it is on real traffic. It has not been measured against live
or collected phishing data.

- A link nested inside another link (`?url=http://...`) is not read. Only the
  outer link is scored.
- Pages built on `sites.google.com` and similar share the company's own host
  name, so the address alone says nothing. The same is true of path-style
  storage links such as `s3.amazonaws.com/bucket/`.
- Known false alarm: a listed brand's name on an ending that is not in the list
  scores 30, even when the brand owns it, such as `netflix.de`. Brands own more
  domains than the list holds, and the address alone cannot tell them from
  `paypal.xyz`.
- The brand list is short (`phishing_detector/brands.py`). Unlisted brands are
  not recognised, and unlisted domains of listed brands can raise an alarm.
- "Another domain" uses a short built-in suffix list, not the full Public
  Suffix List, so some neighbouring sites can be treated as one owner.
- Only inline scripts are read. Sites may show this tool a different page from
  the one a browser gets.
- The score is a fixed set of weights chosen by judgment, not a probability.

</details>

<details>
<summary><b>Build and test</b></summary>

```
python3 -m unittest
```

Tests use made-up `.test` names and a local server, and need the `openssl`
command. The hook that lets them reach that server is a Python argument. No
flag, environment variable or config file sets it.

</details>

---

Use it only on systems you own or are authorized to test.

By [zxndmxn](https://github.com/zxndmxn) · [kamas.dev](https://kamas.dev) · [MIT](LICENSE)
