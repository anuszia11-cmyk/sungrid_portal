# Submission note: Task 1 (SunGrid portal threat model)

**What I did**

- Designed a sample SunGrid customer portal (Flask app behind Nginx, PostgreSQL, a hosted payment checkout, an email/SMS provider, and a staff admin console) and drew it as a data flow diagram in draw.io.
- Marked five trust boundaries: Internet ↔ Portal, Portal ↔ Database, the Admin boundary, Portal ↔ Payment provider, and Portal ↔ Email/SMS provider. I numbered the 12 data flows that cross between zones.
- Walked every flow that crosses a boundary with STRIDE and recorded 28 threats, each mapped to its boundary and flows.
- Scored each threat with likelihood × impact on a 1–5 scale, defined in the README, and ranked them with a heat map and a sorted list.
- Wrote a concrete mitigation and a proof test for each of the top five: IDOR (T05), credential stuffing (T01), privilege escalation to staff pages (T09), SQL injection (T11) and staff phishing into the admin console (T16).

**Why I made these choices**

- **Boundaries before threats.** Most attacks happen where data moves from a less-trusted place to a more-trusted one, so walking each boundary keeps the list focused and complete.
- **Five boundaries, not four.** Password-reset links and invoice-fraud emails are real risks for a business that takes deposits, so the email/SMS provider got its own boundary.
- **Hosted payment checkout.** Keeping card numbers off SunGrid's servers removes a whole class of threats (T24) and reduces PCI DSS scope.
- **Simple 1–5 scale with written definitions.** A manager can read it, and a reviewer can challenge any single score.
- **A proof test for every top-five fix.** Each test can be run on the sample build, so Task 3 can show the fixes work, not just state them.

**Next:** Task 2 builds this design with generated data and one deliberate weak spot from the top five (planned: T05 IDOR).
