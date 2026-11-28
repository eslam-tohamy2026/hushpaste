# hushpaste

Mask secrets and personal data before you paste into ChatGPT or Claude. Paste the AI's answer back and get your real values restored.

![hushpaste masking a sample log](screenshot.png)

**Live demo:** https://eslam-tohamy2026.github.io/hushpaste/ (try the sample: add `#sample` to the URL)

## Why

Pasting a log, a config file or an email thread into an AI chat sends
everything in it to the provider — API keys, customer emails, internal
hostnames, the lot. Deleting the secrets by hand breaks the text: the AI
can't tell two redacted values apart, and its answer comes back with
`***` where your real values should be.

hushpaste swaps each value for a numbered placeholder — `[EMAIL_1]`,
`[AWS_KEY_1]` — so the same value always gets the same placeholder and
the AI can still reason about the text. Paste the answer back and the
placeholders turn into the real values again.

## What it catches

21 built-in detectors, each toggleable in the UI:

| Group | Detectors |
| --- | --- |
| Secrets | Private keys (RSA, OpenSSH, PGP), JWTs, Basic auth tokens, webhook URLs (Slack, Discord, Teams), URLs with embedded passwords, `password=` / `token:` / `api_key:` values — including `the password is …` in prose |
| API keys | AWS (all key prefixes), GitHub, GitLab, Stripe, OpenAI/Anthropic, Google, Slack, Telegram, SendGrid, npm, PyPI, Hugging Face, Groq, DigitalOcean, Shopify, Square, xAI |
| Personal data | Emails, phone numbers, SSNs (validated, so random 9-digit IDs are left alone), card numbers (Luhn-checked), IPv4 and IPv6, MAC addresses, UUIDs, IBANs (mod-97 checked), UK postcodes, internal hostnames (`*.internal`, `*.local`, `*.corp` …) |
| Anything else | Long random-looking strings, caught with an entropy check — git hashes and long variable names are deliberately not flagged |
| Your words | Names, company, project terms — matched whole-word only, so "Sara" never masks the Sara in "Sarasota" |

False positives are treated as bugs, not noise: version numbers
(`Version 1.2.3.4`) are not IPs, `logo@2x.png` is not an email, and a
16-digit order number that happens to pass Luhn is not a card.

## Use it

**In the browser.** Open the demo, paste, copy the masked text, paste
the AI's answer back to restore. The mapping between placeholders and
real values lives only in that tab's memory — close the tab and it is
gone. Nothing is uploaded: the page ships a Content-Security-Policy with
`connect-src 'none'`, so it cannot send anything out, and it stores
nothing — no localStorage, no cookies. You can copy the mapping as JSON
(or load a saved one) if you need to restore in another tab; the file
contains your real secrets, so keep it somewhere safe and delete it
when you are done.

**On the command line.** No install needed beyond Node 16+:

```
# Mask a file; the mapping goes to map.json, never to stdout
node cli.js app.log --map-out map.json | pbcopy

# Put the real values back into the AI's answer
node cli.js --restore --map map.json answer.txt

# Mask stdin, list findings as JSON, mask extra words, turn a detector off
cat .env | node cli.js --list
node cli.js --custom "Acme Corp,Project Falcon" notes.txt
node cli.js --disable PHONE app.log
```

**As a library.** Zero dependencies, works in Node and in the browser:

```js
const H = require('./hushpaste.js');
const { text, map } = H.mask('mail bob@acme.io, key AKIAIOSFODNN7EXAMPLE');
// text: "mail [EMAIL_1], key [AWS_KEY_1]"
H.restore('Write to [EMAIL_1]', map).text; // "Write to bob@acme.io"

// Restore tolerates the ways chatbots rewrite placeholders:
// \[EMAIL_1\], [EMAIL 1], [ EMAIL_1 ], [email_1]
const r = H.restore('mail [EMAIL 1] and [PHONE_2]', map);
r.unmatched; // ['[PHONE_2]'] — placeholders not in the map, reported, not lost
```

## How it compares

| | hushpaste | Microsoft Presidio | secret-redactor (npm) | Cloak / Privatiser |
| --- | --- | --- | --- | --- |
| Runs | Browser page + CLI, zero dependencies | Python library + spaCy model (~500 MB) | npm package + CLI | Browser extension / web app |
| Price / licence | Free, MIT | Free, MIT | Free, MIT | Freemium / closed source |
| Reversible placeholders | Yes, with restore | Only with the encrypt operator | Yes | Yes |
| Restore tolerates chatbot rewrites | Yes (`\[X\]`, spaces, case) | — | Yes | — |
| Mapping export / import | Yes | — | — | — |
| Per-type toggles + what-was-masked list | Yes | Config in code | Category switches | Toggles |
| Name / address detection (NER) | No — patterns only | Yes, with an NLP model | No | Some |

Presidio is the right choice when you need name and address detection
in a Python pipeline and can host a model. hushpaste is the right choice
when you want to paste something into a chat *right now*, in a browser,
with nothing installed and nothing leaving your machine. secret-redactor
is the closest sibling — a fine npm/CLI tool; hushpaste adds the web UI,
the mapping list, and the mapping export/import around a similar engine.

## Test

```
node test.js        # 84 tests, no dependencies
```

## Limits — read this before you trust it

Pattern matching misses things. It cannot find a person's name, a street
address, a date of birth, a passport number, or a free-form secret that
has no recognisable shape — use the custom-words box for names and
project terms, and **skim the masked text before you send it**. A
placeholder is not encryption: anyone who sees the masked text and the
mapping can recover the originals, so don't share the mapping. And
masking helps only with what you paste — it does not change what the AI
provider logs or retains. See [CHANGELOG.md](CHANGELOG.md) for what
changed in each version.

## Licence

MIT.
