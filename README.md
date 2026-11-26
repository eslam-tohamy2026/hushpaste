# hushpaste

Mask secrets and personal data before you paste into ChatGPT or Claude. Paste the AI's answer back and get your real values restored.

![hushpaste](screenshot.png)

**Live demo:** https://eslam-tohamy2026.github.io/hushpaste/ (try the sample: add `#sample` to the URL)

- Finds private keys, JWTs, AWS/GitHub/GitLab/Stripe/OpenAI-style keys, Slack and Telegram bot tokens, Google OAuth tokens, webhook secrets, `password=` style secrets, URLs with passwords, emails, IPs, phones, IBANs, and Luhn-valid card numbers
- Add your own words (names, company, project) to mask
- Same value gets the same placeholder (`[EMAIL_1]` stays `[EMAIL_1]`), so the AI can still reason about the text
- **Restore:** paste the AI's reply and placeholders turn back into the real values
- Runs fully in your browser. The page ships a Content-Security-Policy with `connect-src 'none'`, so it cannot send anything out. The mapping lives only in tab memory.
- Zero dependencies, about 150 lines of core logic, MIT

## Use as a library

```js
const H = require('./hushpaste.js');
const { text, map } = H.mask('mail bob@acme.io, key AKIAIOSFODNN7EXAMPLE');
// text: "mail [EMAIL_1], key [AWS_KEY_1]"
H.restore('Write to [EMAIL_1]', map).text; // "Write to bob@acme.io"
```

## Test

```
node test.js
```

## Limits

Pattern matching misses things (names, addresses, free-form secrets). Skim the masked text before you send it. Use the custom words box for names and project terms.
