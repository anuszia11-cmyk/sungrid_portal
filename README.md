# SunGrid Solar Customer Portal: Threat Model (Task 1)

- **Project:** Threat Model and Security Assessment for SunGrid Solar's Customer Portal (Ezitech · Cyber Security, Advanced)
- **Task 1 of 6:** Map SunGrid's portal and write the threat model with ranked STRIDE threats
- **Author:** Anas Zia · **Version:** 1.0 · **Date:** December 2026

> **Scope note.** This models a *sample* SunGrid customer portal that I designed for this project. All names, records and data are generated. No real SunGrid systems, accounts or customer data were used or contacted.

---

## Summary for SunGrid managers

The customer portal holds customers' names, home addresses, phone numbers, quotes and payment records, and the dates installer crews will be at each home. I mapped how that data moves between five zones, marked **five trust boundaries** (places where data crosses from a less-trusted part of the system into a more-trusted one), and checked each boundary with STRIDE. That produced **28 threats**, each scored on a 1–5 likelihood × 1–5 impact scale (5 Critical, 12 High, 11 Medium).

**Fix these five before the wider rollout:**

| # | Threat | Boundary | Score | Fix, in one line | How we prove the fix works |
|:-:|---|---|:-:|---|---|
| 1 | **T05** A customer can open other customers' quotes by changing the number in the URL (IDOR) | TB1 | 20 🟥 | Check ownership on every record lookup | Customer A requests B's records and gets 404 every time |
| 2 | **T01** Bots take over accounts using passwords leaked from other sites (credential stuffing) | TB1 | 16 🟥 | Rate limits, lockout, breached-password check, MFA option | 50 wrong passwords in a minute get blocked after 5 |
| 3 | **T09** Customers or installers reach staff-only pages by typing the URL | TB1 | 15 🟥 | Deny-by-default role checks on the server | Every route tested against every role |
| 4 | **T11** SQL injection through search and filter boxes | TB2 | 15 🟥 | Parameterised queries only | sqlmap and payload tests find nothing; DB unchanged |
| 5 | **T16** A phished staff password opens the admin console | TB3 | 15 🟥 | Admin console only via VPN/office IP, plus MFA | Outside IP gets 403; login without MFA code is refused |

Three of the five are access-control or injection flaws, which is what Task 3 will test and fix on the sample build.

---

## Contents

1. [Scope and assumptions](#1-scope-and-assumptions)
2. [Architecture, trust boundaries and data flows](#2-architecture-trust-boundaries-and-data-flows)
3. [Method: STRIDE and the scoring scale](#3-method-stride-and-the-scoring-scale)
4. [Threat table](#4-threat-table)
5. [Risk ranking](#5-risk-ranking)
6. [Top five: mitigations and proof](#6-top-five-mitigations-and-proof)
7. [How this feeds Tasks 2–6](#7-how-this-feeds-tasks-26)
8. [Repository layout](#8-repository-layout)
9. [References](#9-references)

---

## 1. Scope and assumptions

**What the portal does**

| User | What they do in the portal |
|---|---|
| Customer | Signs in, views quotes, accepts a quote, pays through the payment provider, follows installation status |
| Installer | Signs in, sees assigned jobs (address, date, panel spec), updates job status |
| SunGrid staff | Use the admin console to create quotes, assign installers, issue refunds, manage users and export reports |

**Assumed design** (matches the sample build planned for Task 2)

- Python **Flask** web app behind an **Nginx** reverse proxy that terminates TLS.
- **PostgreSQL** database (SQLite is acceptable for the sample build); nightly encrypted backups.
- Payments use a third-party **hosted checkout** with webhooks, so card numbers never reach SunGrid servers.
- Email and SMS go through a third-party notification provider.
- Three roles: `customer`, `installer`, `admin`.
- All test data is generated (for example with the Python `Faker` library).

**Out of scope:** the internal security of the payment and email providers; the hosting company's physical security; staff laptops and mailboxes, except where they reach the portal; native mobile apps.

---

## 2. Architecture, trust boundaries and data flows

![SunGrid portal data flow diagram with trust boundaries TB1 to TB5 and data flows DF1 to DF12](diagram/sungrid-portal-dfd.png)

Editable source: [`diagram/sungrid-portal-dfd.drawio`](diagram/sungrid-portal-dfd.drawio). Open it in draw.io or [app.diagrams.net](https://app.diagrams.net) (*File → Open from → Device*), and export with *File → Export as → PNG*.

### 2.1 Zones

| Zone | Contains | How much we trust it |
|---|---|---|
| Internet | Customer and installer browsers | **Untrusted.** Anyone can send any request. |
| SunGrid staff network / VPN | Staff browsers | Partly trusted. Staff are known, but passwords and laptops can be compromised. |
| Portal application zone | Nginx, Flask app, admin console, log store | Trusted code we control. |
| Data zone | Database, backups | Most sensitive. Reachable only from the application zone. |
| External services | Payment provider, email/SMS provider | Third parties: trusted to do their job, but every message from them must be verified. |

### 2.2 Trust boundaries

| ID | Boundary | What crosses it | Why it matters | Threats |
|---|---|---|---|---|
| **TB1** | Internet ↔ Portal | Customer and installer requests (DF1, DF2) | Everything arriving here is untrusted: users can change IDs, prices and cookies, or send requests by script. | T01–T10 |
| **TB2** | Portal ↔ Database | SQL from the Flask app and the admin console (DF4, DF6) | The database trusts every query it receives, so a flaw in the app becomes a flaw in the data. | T11–T15 |
| **TB3** | Admin boundary | Staff requests to the admin console (DF5), and customer-entered text shown inside it (DF6) | Highest privilege: one admin session can read every customer and move money. | T16–T20 |
| **TB4** | Portal ↔ Payment provider | Checkout requests (DF7) and payment webhooks (DF9) | Decisions about money depend on messages from outside; the API key carries financial power. DF8 goes from the browser straight to the provider, outside the portal. | T21–T25 |
| **TB5** | Portal ↔ Email/SMS provider | Notifications and password-reset links (DF10) | Reset links leave SunGrid's control, and email is easy to fake. | T26–T28 |

### 2.3 Data flows

| DF | From → To | Data | Protocol | Crosses |
|---|---|---|---|---|
| DF1 | Customer browser ↔ Reverse proxy | Login, quote views, quote acceptance, payment start, installation status | HTTPS | TB1 |
| DF2 | Installer browser ↔ Reverse proxy | Login, assigned jobs (address, date), job status updates | HTTPS | TB1 |
| DF3 | Reverse proxy ↔ Flask app | Proxied requests with session cookie | HTTP on the private host network | — |
| DF4 | Flask app ↔ Database | Customer data, quotes, schedules, payment records, password hashes | SQL over the private network | TB2 |
| DF5 | Staff browser ↔ Admin console | Quote creation, installer assignment, refunds, user management, CSV export | HTTPS over VPN | TB3 |
| DF6 | Admin console ↔ Database | Same records, including bulk reads and customer-entered notes shown to staff | SQL | TB3, TB2 |
| DF7 | Flask app ↔ Payment provider | Create checkout: quote reference, amount, currency; returns a checkout link | HTTPS API with secret key | TB4 |
| DF8 | Customer browser → Payment provider | Card details, typed on the provider's hosted page | HTTPS | Provider's own boundary (never touches the portal) |
| DF9 | Payment provider → Flask app | "Payment succeeded / failed" events | HTTPS webhook, signed | TB4 |
| DF10 | Flask app → Email/SMS provider | Quote-ready notices, installation dates, password-reset links | HTTPS API | TB5 |
| DF11 | Flask app → Log store | Login attempts, access denials, admin actions, payment events | Local log shipping | — |
| DF12 | Database → Backups | Nightly database dump | Encrypted, private storage | — |

### 2.4 What we are protecting

| Asset | Where it lives | Why it matters |
|---|---|---|
| Customer personal data (name, email, phone, home address) | Database, admin console, notifications | Privacy breach, regulatory reporting, loss of trust |
| Installation schedules | Database, installer view, notifications | Shows when crews and expensive equipment will be at a home |
| Quotes and pricing | Database, customer view | Commercial loss if tampered with or leaked |
| Payment records (status, amount, provider reference; no card numbers) | Database, payment provider | Fraud, disputes, unpaid installations |
| Credentials and sessions (password hashes, cookies, reset tokens, MFA secrets) | Database, browsers, emails | Account takeover |
| Secrets (payment API key, webhook signing secret, DB password, Flask `SECRET_KEY`) | Server environment | Whoever holds them can impersonate the portal |
| Admin capabilities (refunds, role changes, exports) | Admin console | Mass data loss or money moved |

---

## 3. Method: STRIDE and the scoring scale

### 3.1 STRIDE

For each trust boundary I took every data flow that crosses it and asked the six STRIDE questions. I wrote down each realistic answer for this portal, merged duplicates, and dropped ideas that do not apply to the design.

| | Threat type | Question asked at each boundary | Property it breaks |
|:-:|---|---|---|
| **S** | Spoofing | Can someone pretend to be a customer, staff member or service? | Authentication |
| **T** | Tampering | Can data be changed in the browser, in transit or in storage? | Integrity |
| **R** | Repudiation | Can someone deny doing something because there is no record? | Accountability |
| **I** | Information disclosure | Can data reach someone who should not see it? | Confidentiality |
| **D** | Denial of service | Can the portal be slowed down or stopped? | Availability |
| **E** | Elevation of privilege | Can someone get more rights than their role allows? | Authorisation |

### 3.2 Scoring scale

**Score = Likelihood × Impact** (1 to 25).

| Likelihood | Meaning for this portal |
|:-:|---|
| **1** Rare | Needs insider knowledge plus several failures at once |
| **2** Unlikely | Needs a skilled attacker or one specific mistake in setup |
| **3** Possible | Well-known attack with free tools; moderate skill |
| **4** Likely | Common, automated or low-skill; seen against most internet-facing portals |
| **5** Almost certain | Already happening, or happens constantly to any site like this |

| Impact | Meaning for SunGrid |
|:-:|---|
| **1** Negligible | No customer data involved; cosmetic |
| **2** Minor | One user inconvenienced; no sensitive data exposed |
| **3** Moderate | A few customers' data exposed, or the portal down for hours |
| **4** Major | Many customers' personal or payment data exposed, fraud, or real financial loss |
| **5** Severe | All customer data or full system control; reportable breach and serious damage to SunGrid's reputation |

| Score | Rating | What SunGrid should do |
|:-:|---|---|
| 15–25 | 🟥 Critical | Fix before wider rollout |
| 10–14 | 🟧 High | Fix in the first hardening cycle |
| 5–9 | 🟨 Medium | Plan a fix and monitor in the meantime |
| 1–4 | 🟩 Low | Accept and review each quarter |

The scores are my judgement for the sample design, not measurements. They should be reviewed once Task 3 has tested the real behaviour of the sample build.

---

## 4. Threat table

28 threats, grouped by boundary. **L** = likelihood, **I** = impact. Top-five threats are in **bold**.

| ID | Boundary | STRIDE | Flows | Threat (what could go wrong) | L | I | Score | Rating | Mitigation (summary) |
|---|---|---|---|---|:-:|:-:|:-:|---|---|
| **T01** | TB1 Internet ↔ Portal | S – Spoofing | DF1 | **Credential stuffing on customer login.** Bots try leaked email/password pairs on the login page and take over customer accounts. | 4 | 4 | 16 | 🟥 Critical | Rate limit and lock out per IP and per account; reject breached passwords; MFA option; alert on failed-login spikes. |
| T02 | TB1 Internet ↔ Portal | S – Spoofing | DF1, DF2 | **Session cookie theft or fixation.** A stolen or fixed session cookie lets an attacker act as the customer or installer (cookie missing Secure/HttpOnly/SameSite, not renewed at login). | 3 | 4 | 12 | 🟧 High | Secure, HttpOnly, SameSite=Lax cookies; new session ID at login; 30-min idle timeout; logout clears the session server-side. |
| T03 | TB1 Internet ↔ Portal | T – Tampering | DF1 | **Price or quote tampering at acceptance.** Customer edits hidden form fields (price, discount, quote ID) when accepting a quote, so they pay less or accept the wrong quote. | 3 | 4 | 12 | 🟧 High | Server re-reads price from the database and ignores client-sent amounts; quote is locked once accepted. |
| T04 | TB1 Internet ↔ Portal | R – Repudiation | DF1 | **Customer denies accepting or rescheduling.** Customer later says they never accepted a quote or changed the installation date, and the portal has no record of who did it and when. | 3 | 3 | 9 | 🟨 Medium | Append-only audit log (user, action, time, IP) for accept, reschedule and cancel; confirmation email for each. |
| **T05** | TB1 Internet ↔ Portal | I – Information disclosure | DF1 | **IDOR on quotes and installations.** A logged-in customer changes /quotes/1043 to /quotes/1044 and sees another customer's name, address, phone and price. Sequential IDs let one account scrape every record. | 4 | 5 | 20 | 🟥 Critical | Ownership check on every record lookup; 404 for records that aren't yours; random public IDs as an extra layer. |
| T06 | TB1 Internet ↔ Portal | I – Information disclosure | DF2 | **Installer sees jobs not assigned to them.** Installer job list returns addresses and dates for all jobs, revealing when homes will have crews and equipment on site. | 3 | 4 | 12 | 🟧 High | Filter jobs by the logged-in installer; show full address only for assigned jobs, close to the job date. |
| T07 | TB1 Internet ↔ Portal | I – Information disclosure | DF1 | **Account enumeration.** Login and reset pages say 'no account for this email', confirming who is a SunGrid customer. | 4 | 2 | 8 | 🟨 Medium | Same message and response time whether or not the account exists. |
| T08 | TB1 Internet ↔ Portal | D – Denial of service | DF1, DF2 | **Bot floods on public endpoints.** Automated requests to login, search and quote-request forms slow down or stop the portal. | 3 | 3 | 9 | 🟨 Medium | Rate limits at Nginx and in the app; request size limits; CAPTCHA on the public quote-request form. |
| **T09** | TB1 Internet ↔ Portal | E – Elevation of privilege | DF1, DF2 | **Customer or installer reaches staff pages.** A customer or installer opens /admin/... or /installer/... URLs directly, because role checks only hide menu links. | 3 | 5 | 15 | 🟥 Critical | Deny-by-default role checks on the server for every route; roles read from the server-side session, never from the request. |
| T10 | TB1 Internet ↔ Portal | I – Information disclosure | DF1, DF3 | **Debug mode or stack traces in production.** Flask debug mode or raw error pages reveal source code, configuration and the interactive Werkzeug console. | 2 | 5 | 10 | 🟧 High | DEBUG off in production (startup check fails if on); generic error pages; errors go to the log store only. |
| **T11** | TB2 Portal ↔ Database | T – Tampering | DF4 | **SQL injection in search and filters.** Search or filter input is pasted into SQL text, letting an attacker read or change any table. | 3 | 5 | 15 | 🟥 Critical | Parameterised queries / ORM only; allow-list for sort and filter columns; Bandit check in CI. |
| T12 | TB2 Portal ↔ Database | E – Elevation of privilege | DF4, DF6 | **Over-privileged database account.** The app connects as the database owner, so any app bug becomes full database control (drop or alter tables). | 2 | 4 | 8 | 🟨 Medium | Separate least-privilege DB user for the app; migrations run with a different account. |
| T13 | TB2 Portal ↔ Database | I – Information disclosure | DF4 | **Weak password storage.** Passwords stored in plain text or with fast hashes (MD5, SHA-1), so a database leak exposes passwords customers reuse elsewhere. | 2 | 4 | 8 | 🟨 Medium | Argon2id or bcrypt through a vetted library; never store or log plain passwords. |
| T14 | TB2 Portal ↔ Database | I – Information disclosure | DF4, DF12 | **Exposed database or backups.** Database port reachable from the internet, default password, or unencrypted backup files in shared storage. | 2 | 5 | 10 | 🟧 High | Database on the private network only; firewall rules; unique strong credentials; encrypted backups with restricted access. |
| T15 | TB2 Portal ↔ Database | T – Tampering | DF4, DF6 | **Silent changes to payments or quotes.** Payment status or quote amounts are edited directly in the database with no history of who changed what. | 2 | 4 | 8 | 🟨 Medium | Change-history table (trigger) for payments and quotes; no shared database logins. |
| **T16** | TB3 Admin boundary | S – Spoofing | DF5 | **Staff account takeover via phishing.** A phished staff password gives full admin console access, because the console is open to the whole internet with password-only login. | 3 | 5 | 15 | 🟥 Critical | Admin console only from office IP or VPN; MFA for all staff; short admin sessions; alert on new-location logins. |
| T17 | TB3 Admin boundary | E – Elevation of privilege | DF6 | **Stored XSS against staff.** A customer types a script into quote notes; it runs in a staff member's browser when they open the quote, with admin rights. | 3 | 4 | 12 | 🟧 High | Jinja2 autoescaping, never marking user input as safe; Content-Security-Policy; allow-list sanitiser for any rich text. |
| T18 | TB3 Admin boundary | R – Repudiation | DF5 | **Untraceable admin actions.** Refunds, discounts, role changes and installer reassignments are not logged, so misuse can't be proven or reversed with confidence. | 3 | 4 | 12 | 🟧 High | Append-only admin audit log shipped off the app server; monthly review of refunds and role changes. |
| T19 | TB3 Admin boundary | T – Tampering | DF5 | **CSRF on admin forms.** A staff member visits a malicious page that silently submits 'issue refund' or 'make user admin' forms. | 2 | 4 | 8 | 🟨 Medium | CSRF tokens on every state-changing form (Flask-WTF); SameSite cookies; re-authentication for sensitive actions. |
| T20 | TB3 Admin boundary | I – Information disclosure | DF5, DF6 | **Bulk export abuse.** Any staff role can export all customers to CSV, so one rogue or compromised account can leak everyone's data. | 2 | 4 | 8 | 🟨 Medium | Export limited to one role; exports logged and alerted; row limits. |
| T21 | TB4 Portal ↔ Payment | S – Spoofing | DF9 | **Forged payment webhook.** An attacker sends a fake 'payment succeeded' call to the webhook URL and gets an installation booked without paying. | 3 | 4 | 12 | 🟧 High | Verify the provider's signature and timestamp; confirm the payment with the provider's API before marking it paid. |
| T22 | TB4 Portal ↔ Payment | I – Information disclosure | DF7 | **Leaked payment API secret key.** The provider's secret key is hard-coded or committed to Git; whoever finds it can read payment data or issue refunds. | 3 | 4 | 12 | 🟧 High | Keys in environment variables or a secret store, never in code; secret scanning in pre-commit and CI; restricted keys; rotate on exposure. |
| T23 | TB4 Portal ↔ Payment | T – Tampering | DF9 | **Webhook replay or duplicate events.** The same valid event is processed twice, double-crediting a payment or flipping a status back. | 2 | 3 | 6 | 🟨 Medium | Store processed event IDs (idempotency); reject events with old timestamps. |
| T24 | TB4 Portal ↔ Payment | I – Information disclosure | DF1, DF7 | **Card data passes through the portal.** If the portal builds its own card form or logs request bodies, card numbers enter SunGrid systems (bigger breach impact, PCI DSS scope). | 2 | 5 | 10 | 🟧 High | Provider-hosted checkout only (DF8); never log request bodies on payment routes. |
| T25 | TB4 Portal ↔ Payment | D – Denial of service | DF7, DF9 | **Payment provider outage or webhook delay.** Customers can't pay and accepted jobs stay unconfirmed while the provider is down or webhooks are late. | 2 | 3 | 6 | 🟨 Medium | 'Payment pending' state; scheduled job that reconciles with the provider's API; clear message to the customer. |
| T26 | TB5 Portal ↔ Email/SMS | S – Spoofing | DF10 | **Weak password-reset links.** Reset tokens are guessable, long-lived or reusable, or the reset link is built from the request's Host header, letting an attacker take over accounts. | 3 | 4 | 12 | 🟧 High | 32-byte random single-use tokens, 30-min expiry, stored hashed; links built from a fixed SERVER_NAME. |
| T27 | TB5 Portal ↔ Email/SMS | S – Spoofing | DF10 | **Spoofed SunGrid emails (invoice fraud).** Attackers send fake 'SunGrid' emails asking customers to pay a deposit into the attacker's bank account. | 3 | 4 | 12 | 🟧 High | SPF, DKIM and DMARC (p=reject) on the sending domain; every email says payment is only taken inside the portal. |
| T28 | TB5 Portal ↔ Email/SMS | I – Information disclosure | DF10 | **Over-sharing in notifications.** Emails and SMS include full address, phone and install date, and go to outdated contact details. | 2 | 3 | 6 | 🟨 Medium | Minimal content plus a link to log in; confirm changes of email or phone. |

The same table, sorted by rank, is in [`docs/threats.csv`](docs/threats.csv) for spreadsheet use.

**Coverage**

| STRIDE category | Threats |
|---|:-:|
| S – Spoofing | 6 |
| T – Tampering | 5 |
| R – Repudiation | 2 |
| I – Information disclosure | 10 |
| D – Denial of service | 2 |
| E – Elevation of privilege | 3 |
| **Total** | **28** |

| Boundary | Threats | Highest score |
|---|:-:|:-:|
| TB1 Internet ↔ Portal | 10 | 20 |
| TB2 Portal ↔ Database | 5 | 15 |
| TB3 Admin boundary | 5 | 15 |
| TB4 Portal ↔ Payment | 5 | 12 |
| TB5 Portal ↔ Email/SMS | 3 | 12 |

---

## 5. Risk ranking

### 5.1 Heat map

Each cell lists the threats with that likelihood and impact; the number in brackets is the score. Top five in **bold**.

| Impact ↓ / Likelihood → | 1 Rare | 2 Unlikely | 3 Possible | 4 Likely | 5 Almost certain |
|---|---|---|---|---|---|
| **5 Severe** | · (5) | T10, T14, T24 (10) | **T09**, **T11**, **T16** (15) | **T05** (20) | · (25) |
| **4 Major** | · (4) | T12, T13, T15, T19, T20 (8) | T02, T03, T06, T17, T18, T21, T22, T26, T27 (12) | **T01** (16) | · (20) |
| **3 Moderate** | · (3) | T23, T25, T28 (6) | T04, T08 (9) | · (12) | · (15) |
| **2 Minor** | · (2) | · (4) | · (6) | T07 (8) | · (10) |
| **1 Negligible** | · (1) | · (2) | · (3) | · (4) | · (5) |

### 5.2 Ranked list

Sorted by score. Equal scores are ordered by higher impact first, then by ID. The top five end at score 15; the next threat scores 12, so no tie decides who is in the top five.

| Rank | ID | Threat | Boundary | L × I | Score | Rating |
|:-:|---|---|---|:-:|:-:|---|
| 1 | T05 | IDOR on quotes and installations | TB1 | 4 × 5 | 20 | 🟥 Critical |
| 2 | T01 | Credential stuffing on customer login | TB1 | 4 × 4 | 16 | 🟥 Critical |
| 3 | T09 | Customer or installer reaches staff pages | TB1 | 3 × 5 | 15 | 🟥 Critical |
| 4 | T11 | SQL injection in search and filters | TB2 | 3 × 5 | 15 | 🟥 Critical |
| 5 | T16 | Staff account takeover via phishing | TB3 | 3 × 5 | 15 | 🟥 Critical |
| 6 | T02 | Session cookie theft or fixation | TB1 | 3 × 4 | 12 | 🟧 High |
| 7 | T03 | Price or quote tampering at acceptance | TB1 | 3 × 4 | 12 | 🟧 High |
| 8 | T06 | Installer sees jobs not assigned to them | TB1 | 3 × 4 | 12 | 🟧 High |
| 9 | T17 | Stored XSS against staff | TB3 | 3 × 4 | 12 | 🟧 High |
| 10 | T18 | Untraceable admin actions | TB3 | 3 × 4 | 12 | 🟧 High |
| 11 | T21 | Forged payment webhook | TB4 | 3 × 4 | 12 | 🟧 High |
| 12 | T22 | Leaked payment API secret key | TB4 | 3 × 4 | 12 | 🟧 High |
| 13 | T26 | Weak password-reset links | TB5 | 3 × 4 | 12 | 🟧 High |
| 14 | T27 | Spoofed SunGrid emails (invoice fraud) | TB5 | 3 × 4 | 12 | 🟧 High |
| 15 | T10 | Debug mode or stack traces in production | TB1 | 2 × 5 | 10 | 🟧 High |
| 16 | T14 | Exposed database or backups | TB2 | 2 × 5 | 10 | 🟧 High |
| 17 | T24 | Card data passes through the portal | TB4 | 2 × 5 | 10 | 🟧 High |
| 18 | T04 | Customer denies accepting or rescheduling | TB1 | 3 × 3 | 9 | 🟨 Medium |
| 19 | T08 | Bot floods on public endpoints | TB1 | 3 × 3 | 9 | 🟨 Medium |
| 20 | T12 | Over-privileged database account | TB2 | 2 × 4 | 8 | 🟨 Medium |
| 21 | T13 | Weak password storage | TB2 | 2 × 4 | 8 | 🟨 Medium |
| 22 | T15 | Silent changes to payments or quotes | TB2 | 2 × 4 | 8 | 🟨 Medium |
| 23 | T19 | CSRF on admin forms | TB3 | 2 × 4 | 8 | 🟨 Medium |
| 24 | T20 | Bulk export abuse | TB3 | 2 × 4 | 8 | 🟨 Medium |
| 25 | T07 | Account enumeration | TB1 | 4 × 2 | 8 | 🟨 Medium |
| 26 | T23 | Webhook replay or duplicate events | TB4 | 2 × 3 | 6 | 🟨 Medium |
| 27 | T25 | Payment provider outage or webhook delay | TB4 | 2 × 3 | 6 | 🟨 Medium |
| 28 | T28 | Over-sharing in notifications | TB5 | 2 × 3 | 6 | 🟨 Medium |

---

## 6. Top five: mitigations and proof

Each mitigation below is concrete enough to build in the sample portal, and each has a test that shows whether it works. "Done when" is the pass condition a reviewer can check.

### 1. T05: IDOR on quotes and installations (score 20, L4 × I5)

**Why it ranks first.** It needs only a free customer account and a browser. With sequential IDs, one account can read every customer's name, address, phone number and price. Broken access control is #1 in the [OWASP Top 10:2025](https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/).

**Mitigation**
- Every lookup of a customer-owned record includes the owner, through one shared helper used by all routes (quotes, installations, invoices, documents):
  ```python
  quote = Quote.query.filter_by(id=quote_id, customer_id=current_user.id).first_or_404()
  ```
- Return **404** for "not yours", the same as "does not exist", so IDs cannot be probed.
- Use random public IDs (UUIDs) in URLs as an extra layer. They do not replace the ownership check.
- Log every 404 on record routes; this feeds the detection rule in Task 4.

**Proof**
- Automated test with two generated customers, A and B: signed in as A, request each of B's quote, installation and invoice URLs. Expect 404, and none of B's name or address anywhere in the response. Runs on every commit.
- Enumeration script: signed in as A, request IDs 1–500. Only A's own records return 200.
- Manual check: in Burp Suite or OWASP ZAP, replay A's request with B's ID.

**Done when:** all cross-customer requests return 404 and the enumeration script finds only A's records.

### 2. T01: Credential stuffing on customer login (score 16, L4 × I4)

**Why it ranks here.** Automated login attacks with leaked password lists hit almost every public login page, and many customers reuse passwords.

**Mitigation**
- Rate-limit login: 5 attempts per minute per IP, and a 15-minute lock after 10 failed attempts on one account (for example with `Flask-Limiter` plus a failed-attempt counter).
- Reject common and breached passwords at sign-up and password change (for example the Have I Been Pwned "Pwned Passwords" range API); minimum length 12.
- Offer MFA (authenticator app) to customers; require it for staff (see T16).
- Same error message for "unknown email" and "wrong password" (also fixes T07).
- Log every failed login with time, IP and account, for the Task 4 alert on spikes.

**Proof**
- Script sends 50 wrong passwords to one account within 60 seconds. After the limit, responses are HTTP 429 or "locked", and even the correct password is refused until the lock ends.
- Signing up with `Password123` or a known breached password is rejected.
- The log has one `login_failed` entry per attempt, and the alert fires once.

**Done when:** the attack script is blocked after the limit and every attempt is logged.

### 3. T09: Customer or installer reaches staff pages (score 15, L3 × I5)

**Why it ranks here.** Hiding a menu link is not access control. If a single admin route lacks a server-side check, any customer can use it, with severe impact.

**Mitigation**
- Deny by default: a `before_request` check on the `admin` and `installer` blueprints reads the role from the server-side session or database, and every route also carries an explicit `@role_required(...)` decorator.
- Never take the role from a form field, query string or editable cookie.
- Installers only see their own assigned jobs (also covers T06).

**Proof**
- Route-permission matrix test: loop over every route in `app.url_map` for each role (anonymous, customer, installer, admin) and compare the status code with an expected matrix (200, redirect to login, or 403). A new route without a rule fails the test.
- Example cases: signed in as a customer, `GET /admin/users` returns 403; `POST /admin/refunds` returns 403 and no refund row is created.

**Done when:** the matrix test passes for every route and role.

### 4. T11: SQL injection in search and filters (score 15, L3 × I5)

**Why it ranks here.** One injectable search box can expose or change every table. Quick builds often add one raw query for a "simple" search.

**Mitigation**
- All database access through the SQLAlchemy ORM or bound parameters, for example `text("SELECT ... WHERE postcode = :pc")`. No f-strings, `%` or `+` to build SQL.
- Sort and filter column names come from an allow-list, never straight from user input.
- Least-privilege database user (T12) limits the damage if a mistake slips through.
- [Bandit](https://bandit.readthedocs.io/) runs in CI and fails the build on string-built SQL (check B608).

**Proof**
- `sqlmap` against the search and filter endpoints, with a test session, reports no injectable parameters.
- Unit tests send `' OR '1'='1` and `1; DROP TABLE quotes;--`: the app returns a normal "no results" page and table row counts do not change.
- Bandit report shows zero B608 findings.

**Done when:** sqlmap, the payload tests and Bandit all come back clean.

### 5. T16: Staff account takeover via phishing (score 15, L3 × I5)

**Why it ranks here.** Phishing staff is a common, low-cost attack. If the admin console is open to the internet with password-only login, one phished password exposes every customer and allows refunds and exports.

**Mitigation**
- Admin console reachable only from the office IP or VPN (Nginx `allow` / `deny` rules on `/admin`).
- MFA for every staff account: authenticator app as a minimum, security keys (WebAuthn) preferred because they resist phishing.
- 15-minute idle timeout for admin sessions; re-enter password or MFA code before refunds, role changes and exports.
- Alert on admin sign-in from a new IP address or device.

**Proof**
- From an IP outside the allow-list, `curl -I https://<portal>/admin` returns 403.
- Staff sign-in with the correct password but no MFA code (or a wrong one) is refused and logged.
- After 16 idle minutes, the next admin action redirects to sign-in.
- A sign-in from a new IP produces an alert entry.

**Done when:** all four checks behave as described.

---

## 7. How this feeds Tasks 2–6

| Task | How this threat model is used |
|---|---|
| 2 · Build the sample portal | Build the design in the diagram with generated data. Leave one known weak spot from the top five on purpose (planned: T05 IDOR on `/quotes/<id>`). |
| 3 · Test and fix | Turn the proof tests for T05, T09 and T11 into the access-control and injection test suite; fix and re-run. |
| 4 · Detection | Alert rules for failed-login spikes (T01), bursts of 404s on record IDs (T05) and SQL keywords in parameters (T11); measure false positives. |
| 5 · Hardened deploy | TLS, secure cookies and headers (T02, T17), debug off (T10), secrets out of code (T22), admin restricted to VPN (T16), private database (T14). |
| 6 · Handover | Use the ranking to set runbook priorities and record decisions in the decision log. |

---

## 8. Repository layout

```
.
├── README.md                       ← this threat model
├── diagram/
│   ├── sungrid-portal-dfd.png      ← diagram image used above
│   ├── sungrid-portal-dfd.drawio   ← editable source (draw.io)
│   └── sungrid-portal-dfd.svg      ← vector version
├── docs/
│   └── threats.csv                 ← threat table sorted by rank
└── SUBMISSION_NOTE.md              ← short note for the mentor: what I did and why
```

---

## 9. References

- Microsoft, *Threat Modeling Tool threats (STRIDE)*: https://learn.microsoft.com/en-us/azure/security/develop/threat-modeling-tool-threats
- OWASP, *Threat Modeling Cheat Sheet*: https://cheatsheetseries.owasp.org/cheatsheets/Threat_Modeling_Cheat_Sheet.html
- OWASP, *Top 10:2025 – A01 Broken Access Control*: https://owasp.org/Top10/2025/A01_2025-Broken_Access_Control/
- OWASP, *Credential Stuffing Prevention Cheat Sheet*: https://cheatsheetseries.owasp.org/cheatsheets/Credential_Stuffing_Prevention_Cheat_Sheet.html
- OWASP, *SQL Injection Prevention Cheat Sheet*: https://cheatsheetseries.owasp.org/cheatsheets/SQL_Injection_Prevention_Cheat_Sheet.html
- OWASP, *Authorization Cheat Sheet*: https://cheatsheetseries.owasp.org/cheatsheets/Authorization_Cheat_Sheet.html
- OWASP, *Application Security Verification Standard (ASVS)*: https://owasp.org/www-project-application-security-verification-standard/
