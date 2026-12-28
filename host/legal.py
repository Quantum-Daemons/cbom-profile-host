"""The public terms, privacy notice and legal notice served at /legal.

Drafted for the closed beta: no paid orders, no billing switched on. It is
not legal advice; the privacy notice is pending review by a professional
before paid service opens.
"""

# Change it with the terms or the use of an account's data: each holder must then accept again. Else date a line in the notice.
TERMS_VERSION = "2026-12-26a"
SITE = "https://cbom-profile.daemons.jp"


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
<li>What the beta includes may change. If a paid plan opens, we tell each account holder at least 30 days before,
and nothing is charged unless you order it.</li>
<li>What is kept after a run: the SHA-256 of the CBOM, and of the answers file and your policy when sent, the UTC date,
the tool commit, each tool's exit status and the counts read from its output, also for each rule of the profile. Uploaded files are deleted
once the run has been read. Evaluation history can be deleted by the account holder; the billing record
(counts, result type and account) remains and holds no CBOM, answers file, policy or SHA-256.</li>
<li>If you share a check, anyone with its link can read the date, the SHA-256 of its CBOM and answers file, the rules'
version, whether it conforms and how many rules were not met, until you stop sharing it or its entry is deleted.
The page is not a certificate.</li>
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
<h2 id="privacy">Privacy notice</h2>
<p>Quantum Daemons, a sole proprietorship in Japan (Amon Koike), runs this service and decides how these data are
used. Contact: the <a href="/contact">contact form</a>.</p>
<p>Changed on 28 December 2026: contact is by form, and this notice says what the form keeps.</p>
<h3>What we keep, and why</h3>
<ul>
<li>Your account: the name you log in with, a scrypt hash of your password, the organization, place, country and
purpose, the version of the terms you accepted and when, your API tokens' labels and SHA-256, and the names of any
products you create. They let you log in and run checks. If we made the account for you, we filled in the details
from what you or your organization publish: correct them in the Account tab.</li>
<li>If you turn on two-step login, the key of your authenticator app, to check its codes.</li>
<li>While you are logged in, when you logged in and when you last used the page, for at most 8 hours while the service runs. This lets an update
of the service leave you logged in, and shows us a quiet moment for one. It is not in the daily copy.</li>
<li>For an organization outside Japan, the date and the result of our check against Japan's Foreign User List, which
we make for export control.</li>
<li>Your history: for each check, the SHA-256 of the files you sent, the date, the tool commit, the exit statuses, the
counts, also for each rule of the profile, and the result. It is there for you; you decide how long it is kept, up to 365 days.</li>
<li>The billing record: for each check, the account, the time, a random id, the result, the credit it used, any
Idempotency-Key you sent and the id of the API token used. It holds no file, SHA-256 or finding. It
stays when you delete your history or close the account, for our accounts.</li>
<li>If you use the contact form, with or without an account: the topic, your email address, whatever else you entered, the
time and a receipt number. We use them only to answer you and to handle your request, and delete them 12 months after we
receive them.</li>
<li>When you close the account, your login, details, history and tokens are deleted. For an organization outside Japan
each record of our check stays, with the name and country it was about, as evidence of that check.</li>
<li>A copy of all this is made every day and kept for 14 days on the same server, to restore the service after a
failure. What you delete is gone from the copies after 14 days.</li>
</ul>
<h3>What we do not keep</h3>
<ul>
<li>The content of the CBOM, the answers file and your own policy: they are deleted once the tools have read them.</li>
<li>A record of who visits: the service logs a request's method, path and status, not your IP address, and the web
server in front of it keeps no access log. An error entry of that server can contain an address.</li>
</ul>
<p>Your browser keeps a session cookie while you are logged in and, if you choose a light or dark theme, that choice,
which it does not send to us.</p>
<h3>Who else sees it</h3>
<p>The service runs on a server we rent from a hosting company in Japan. We do not sell personal data, use it for
advertising, load third-party analytics or pass it on, unless the law requires us to. A check that you share can be
read by anyone with its link, as the terms say; the page names neither you nor your organization.</p>
<h3>Your choices</h3>
<p>On the page you can correct your details, delete history entries, download the history, shorten how long it is
kept, revoke tokens and close the account. To ask what we hold about you, or to have it corrected or deleted, use the
<a href="/contact">contact form</a>; we answer within 30 days.</p>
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
<dt>Contact</dt><dd>The <a href="/contact">contact form</a>.</dd>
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
