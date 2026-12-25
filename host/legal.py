"""The public terms, privacy notice and legal notice served at /legal.

Drafted for the closed beta: no paid orders, no billing switched on. It is
not legal advice; the privacy notice is pending review by a professional
before paid service opens.
"""

TERMS_VERSION = "2026-12-24"


def legal_html():
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Legal notice - CBOM Profile Check by Quantum Daemons</title>
<link rel="icon" href="/static/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/app.css">
<script src="/static/theme.js"></script></head>
<body>
<main id="main" tabindex="-1">
<h1>Legal notice</h1>
<p>Terms version: """ + TERMS_VERSION + """. The closed beta is invitation only and free of charge.
No paid orders are accepted and billing is switched off.</p>

<section aria-labelledby="terms">
<h2 id="terms">Terms of service</h2>
<ul>
<li>What is kept after a run: the SHA-256 of the CBOM and of the answers file when sent, the UTC date,
the tool commit, each tool's exit status and the counts read from its output. Uploaded files are deleted
once the run has been read. Evaluation history can be deleted by the account holder; the billing record
(counts, result type and account) remains and holds no CBOM, answers file or SHA-256.</li>
<li>Retention: history entries are kept for 365 days by default; an account may choose a shorter period.
The billing record is kept separately for the operator's tax and accounting needs.</li>
<li>The service reports the pinned pkic/cbom tools' output. It does not give migration advice, ranking or a
recommended order, and it does not assess security beyond what those tools report.</li>
<li>It is not endorsed by, or affiliated with, the PKI Consortium. Names of the tools and their licences
are given in NOTICE: pkic/cbom is MIT; the CycloneDX 2.0 schema is Apache-2.0.</li>
<li>Availability: an uptime target only. There is no individual response commitment or service-level
remedy for this closed beta.</li>
<li>Export control: the account holder confirms that the company is not on an applicable denied-party
or foreign user list, and that the purpose is not weapons of mass destruction or related conventional
weapon development. The operator does not rely on a merchant of record for this check.</li>
<li>Liability is limited to the amount paid for the service in the preceding twelve months, which is zero
during the free beta. The governing law is Japan.</li>
<li>Accounts: company name, location, country and purpose are asked at signup. The terms version and the
time of consent are recorded for each account. Foreign accounts cannot start until a latest-version check
against Japan's Foreign User List is recorded.</li>
</ul>
</section>

<section aria-labelledby="privacy">
<h2 id="privacy">Privacy notice (draft; review by a professional is pending)</h2>
<p>We keep the account name, company and contact details you give, consent version and time, plan and
credit balance, product names you create, evaluation history (SHA-256, date, tool commit, exit statuses
and counts) and the billing record (account, UTC time, random evaluation id, result type and credits used).
We do not keep the CBOM or answers content after a run. Your browser keeps a session cookie while you are logged
in and, if you choose a light or dark theme, that choice, which it does not send to us. We do not sell personal data or send it to third
parties; it is hosted on the operator's server and may be disclosed where law requires it. You can delete
evaluation history row by row, export it, shorten retention, revoke API tokens and close the account;
the billing record remains as described above.</p>
</section>

<section aria-labelledby="tokusho">
<h2 id="tokusho">Japan: legal notice for the closed beta</h2>
<dl>
<dt>Operator</dt><dd>Quantum Daemons (sole proprietorship), Japan</dd>
<dt>Price</dt><dd>Free during the closed beta, invitation only. No paid plan is offered.</dd>
<dt>Payment</dt><dd>None in the closed beta; no card, invoice or recurring charge is accepted. When paid plans
open, payment for customers in Japan and other countries goes through FastSpring as merchant of record;
this service does not take card details.</dd>
<dt>Delivery</dt><dd>Access to the hosted service after invitation and account setup.</dd>
<dt>Returns and cancellation</dt><dd>Close the account from the service or contact the operator; no charge
applies in the free beta.</dd>
<dt>Invoices</dt><dd>FastSpring handles receipts and any invoices for its sales; this service does not
issue invoices and shows no tax registration number. Nothing here is a tax invoice issued by the operator.</dd>
<dt>Contact</dt><dd>Use the contact channel given with the invitation.</dd>
</dl>
<p>Ordering is not open on this site; the order page states the same and links here.</p>
</section>
<p><a href="/">Back to the service</a></p>
</main>
</body>
</html>
"""


def order_html():
    return """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>Ordering - CBOM Profile Check by Quantum Daemons</title>
<link rel="icon" href="/static/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/app.css">
<script src="/static/theme.js"></script></head>
<body>
<main id="main" tabindex="-1">
<h1>Ordering</h1>
<p>The closed beta is invitation only and free. No paid orders are accepted and billing is switched off.
Price: free during the closed beta. Payment is not collected here. When paid plans open, payment goes
through FastSpring as merchant of record.</p>
<p>Read the <a href="/legal">terms, privacy notice and legal notice</a> before using the service.</p>
<p><a href="/">Back to the service</a></p>
</main>
</body>
</html>
"""
