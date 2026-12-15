# phishing-detector

Score a URL or page for phishing signs.

**Language:** Python · **Interface:** CLI only · **Status:** planned

## MVP (v0.1)
- URL features (lookalike domain, punycode, IP host, long subdomains), cert age, form-to-foreign-domain
- Optional page fetch: brand keywords, password forms, obfuscated JS
- Score with reasons; JSON output

## Rules
- Small, single-purpose, works end to end before it grows.
- Tests for the core logic. No telemetry.
- Use only on systems you own or are authorized to test.
