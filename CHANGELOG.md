# Changelog

## 2.0.0 — 2026-11-28

A major release: much wider detection, fewer false positives, a CLI, and a
restore that survives the way chatbots actually rewrite placeholders.

### New detectors

- **SSN** — US Social Security numbers, with area/group/serial validation
  (900-xx, 666, 000 are rejected, so random 9-digit IDs are not masked).
- **UUID**, **IPv6**, **MAC address**, **UK postcode**.
- **Webhook URLs** — Slack, Discord and Teams webhook URLs, which are
  secrets: anyone holding one can post as you.
- **Basic auth** — `Authorization: Basic ...` masks only the base64 token,
  not the header name.
- **Internal hostnames** — `db.internal.acme.io`, `.local`, `.lan`,
  `.corp`, `.intranet`, `.home.arpa`. Public domains are left alone.
- **Random-looking strings** — long bare tokens no named detector knows,
  caught with a Shannon-entropy check plus a lowercase-run test. Hex-only
  strings (git hashes, SHA sums) and long camelCase identifiers are
  deliberately not flagged.
- More token formats: Hugging Face (`hf_`), Groq (`gsk_`), DigitalOcean
  (`dop_v1_`), Shopify (`shpat_`), Square (`sq0atp-`), xAI (`xai-`), and
  the full set of AWS access-key prefixes (`ABIA`, `ACCA`, `AGPA`, …),
  not just `AKIA`/`ASIA`. PGP private-key blocks are now caught too.

### Fewer false positives

- **IBAN** is now verified with the mod-97 check digits (ISO 13616), so a
  made-up IBAN is left alone and a real one is still caught.
- **Version numbers** (`Version 1.2.3.4`, `1.2.3.4.5`) are no longer
  mistaken for IP addresses.
- **Card numbers**: a bare 16-digit number after "order", "invoice" or
  "account" is treated as an order/account number that happens to pass
  Luhn, not a card.
- **Emails**: `logo@2x.png` and other retina image names are not emails.
- **Custom words** match whole words only — "Sara" no longer masks the
  Sara in "Sarasota", and "C++" no longer eats the C++ in "C++20".

### Fixes

- `password is hunter2hunter` (prose, no colon) is now caught; "the
  password is required" is not, via a small list of non-secret words.
- A secret followed by a sentence period or a closing paren no longer
  loses the punctuation, and no longer swallows the paren: `password:
  hunter2hunter.` masks to `[SECRET_1].`, and
  `login(password="abc123def")` keeps its closing paren. A trailing `!`
  stays part of the secret, as it should.
- An unterminated private key (truncated paste) no longer masks the rest
  of the log; it stops at the first blank line.
- A placeholder that already appears in the input is never reused: if the
  text contains a literal `[EMAIL_1]` and a real email, the email becomes
  `[EMAIL_2]`, so restoring cannot corrupt the original text.

### Restore

- Tolerates the ways chatbots rewrite placeholders: `\[EMAIL_1\]`,
  `[EMAIL 1]`, `[ EMAIL_1 ]`, `[email_1]`.
- `restore()` now also returns `unmatched`: placeholders in the answer
  that are not in the mapping, so a typo or a placeholder from another
  session is visible instead of silently left in place. The web UI warns
  about them.

### Web UI

- A "What was masked" list shows every placeholder next to its real
  value, so you can check every swap at a glance.
- Copy the mapping as JSON, or load a saved mapping file, to restore in
  another tab after a reload. The page itself still stores nothing — no
  localStorage, no cookies.
- Input is debounced (big pastes stay responsive), the character count is
  shown, detector chips are real keyboard-accessible buttons, and restored
  values highlight correctly even when one value contains another
  ("Sara" inside "Sara Mahmoud").

### Library and CLI

- `package.json` (finally): `npm install` works, `node test.js` is the
  test script, `version` is exported from the module.
- New `cli.js`: `hushpaste file --map-out map.json` masks to stdout, and
  `hushpaste --restore --map map.json answer.txt` puts the values back.
  The mapping never goes to stdout, so masked output stays safe to pipe.
  `--list` prints findings as JSON; `--custom` and `--disable` work as in
  the browser.

### Why 2.0.0, not 1.1.0

New detectors mask text v1 left untouched, restore accepts forms it used
to reject, and `restore()` returns a new field. Any of those alone would
be minor; together they change what comes out of the tool, so the major
version moves.

## 1.1.0 — 2026-11-26

- More detectors, fewer false positives, honest copy button, clearer label.

## 1.0.0 — 2026-11-26

- First release: mask and restore in the browser, zero dependencies.
