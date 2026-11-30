<!--
SPDX-FileCopyrightText: 2026 Foundation Devices, Inc. <hello@foundation.xyz>
SPDX-License-Identifier: GPL-3.0-or-later
-->

# Demo Login Sites

Two local-only test pages for filming and testing the browser extension without
using a real website login form. They are deliberately plain, carry a "test
site" banner, and do not imitate any real brand, so automated tests and AI
agents using them don't look like phishing.

- Acme Notes: `http://127.0.0.1:8081`
- Acme Forum: `http://127.0.0.1:8082`

Run both:

```bash
node demo-sites/serve.js
```

Suggested Passport entries:

| Label | Website | Username |
|---|---|---|
| Acme Notes | `http://127.0.0.1:8081` | `alex@example.com` |
| Acme Forum | `http://127.0.0.1:8082` | `demo` |

Use any fake password. These pages prevent normal form submission and do not
send credentials to any server.

## Public practice sites

For tests that need a real website, use these well-known public practice login
pages. Their credentials are published on the pages themselves:

| Site | Username | Password |
|---|---|---|
| `https://practicetestautomation.com/practice-test-login/` | `student` | `Password123` |
| `https://the-internet.herokuapp.com/login` | `tomsmith` | `SuperSecretPassword!` |

Never point tests at look-alikes of real services or at real accounts.

## Import demo

`bitwarden-demo-export.csv` is a seven-entry, Bitwarden-compatible CSV
containing only fictional or publicly published test credentials. Copy it to
Passport Prime storage and choose **Import passwords** to demonstrate source
detection, conflict handling, and the import summary.
