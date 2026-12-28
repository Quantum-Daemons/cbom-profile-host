"""The public contact form at /contact, and the messages it keeps.

The form works without scripts and sets no cookie. A message is one JSON file
in <data dir>/contact (mode 600): a receipt number, when it was received, the
topic and what was entered; no IP address and no user agent. A new message is
<receipt>.new.json and a read one <receipt>.json, so counting the new ones
opens none of them:

    python -m host contact-count

prints how many are new, and nothing else. The operator's page (host.admin)
lists, opens, marks and deletes them; the service deletes each one 12 months
after it was received.

There is no login here and no address to count by, so three simple things hold
back automatic senders: a field that people do not see, the time between the
page and its answer, and a limit for all senders together. Only a filled hidden
field is refused without saying so: the sender sees the same page as for a
message that was kept, and the log says that it happened. Whoever is merely
fast gets the form back with its text, and is asked to press Send once more.
"""

import collections
import html
import json
import logging
import math
import os
import re
import secrets
import tempfile
import threading
import unicodedata
import urllib.parse

from .accounts import add_months
from .ledger import iso, parse_iso, utc_now
from .users import file_of

log = logging.getLogger("cbom-profile-host")

KEEP_MONTHS = 12
MAX_BODY = 64 * 1024     # 4,000 characters of any script, urlencoded, and the other fields
MAX_MESSAGE = 4000
MIN_SECONDS = 3
TOPICS = {"account": "A CBOM Profile Check account", "result": "A question about a result",
          "report": "Interest in a report", "data": "My personal data", "other": "Something else"}
FOR_ACCOUNT = "Needed if you ask for an account."
# The fields of one line: name, label, autocomplete, most characters, hint.
LINES = (("email", "Email (required)", "email", 254, "Used only to answer you."),
         ("name", "Name", "name", 100, ""),
         ("organization", "Organization", "organization", 200, FOR_ACCOUNT),
         ("country", "Country", "country-name", 100, FOR_ACCOUNT))
EMAIL = re.compile(r"""[^\s@<>()\[\],;:\\"]+@[^\s@<>()\[\],;:\\".]+(\.[^\s@<>()\[\],;:\\".]+)+""")
RECEIPT = re.compile(r"[a-z0-9]{4}-[a-z0-9]{4}")
FILE = re.compile(r"(%s)(\.new)?\.json" % RECEIPT.pattern)
SUFFIX = {"new": ".new", "read": ""}
REPORT = "https://github.com/Quantum-Daemons/cbom-profile-host/security/advisories/new"
ISSUES = "https://github.com/Quantum-Daemons/cbom-profile-host/issues"
LINKEDIN = "https://www.linkedin.com/in/amon-koike-826013300/"


def new_receipt():
    """Two groups of four, without the letters and digits that look alike."""
    text = "".join(secrets.choice("abcdefghjkmnpqrstuvwxyz23456789") for _ in range(8))
    return text[:4] + "-" + text[4:]


def _hidden(c):
    """A character that shows nothing or turns the text around it; not the two that join letters and emoji."""
    return c not in "\u200c\u200d" and unicodedata.category(c) in ("Cc", "Cf", "Cs", "Co", "Cn", "Zl", "Zp")


def visible(text):
    """The text for the operator's page: such a character as its number, so that it neither hides nor reorders."""
    return "".join("[U+%04X]" % ord(c) if _hidden(c) and c not in "\n\t" else c for c in text)


class Messages:
    """The files. Each change is one rename or unlink, so the service and the operator's page need no lock."""

    def __init__(self, data_dir, clock=utc_now):
        self.dir = os.path.join(data_dir, "contact")
        self.clock = clock

    def _path(self, receipt, state):
        return file_of(self.dir, receipt + SUFFIX[state])

    def add(self, fields):
        """Keep a new message. Returns its receipt number."""
        receipt = new_receipt()
        os.makedirs(self.dir, mode=0o700, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=self.dir, prefix=".contact-")     # mode 600
        try:
            with os.fdopen(fd, "w", encoding="ascii") as fh:
                json.dump({"receipt": receipt, "received": iso(self.clock()), **fields}, fh, indent=1)
                fh.write("\n")
                fh.flush()
                os.fsync(fh.fileno())
            os.replace(tmp, self._path(receipt, "new"))
        except BaseException:
            if os.path.exists(tmp):
                os.unlink(tmp)
            raise
        return receipt

    def _files(self):
        names = os.listdir(self.dir) if os.path.isdir(self.dir) else []
        return [m for m in map(FILE.fullmatch, names) if m]

    def count_new(self):
        return sum(1 for m in self._files() if m[2])

    def get(self, receipt):
        """A message with its state, or None."""
        for state in SUFFIX:
            try:
                with open(self._path(receipt, state), encoding="ascii") as fh:
                    return {**json.load(fh), "state": state}
            except FileNotFoundError:
                pass
        return None

    def list(self):
        """All messages, newest first."""
        found = [self.get(m[1]) for m in self._files()]
        return sorted((m for m in found if m), key=lambda m: m["received"], reverse=True)

    def mark_read(self, receipt):
        """False when there is no such message."""
        try:
            os.rename(self._path(receipt, "new"), self._path(receipt, "read"))
        except FileNotFoundError:
            return os.path.exists(self._path(receipt, "read"))
        return True

    def delete(self, receipt):
        """False when there is no such message."""
        for state in SUFFIX:
            try:
                os.unlink(self._path(receipt, state))
                return True
            except FileNotFoundError:
                pass
        return False

    def purge(self):
        """Delete what was received 12 months ago or earlier. Returns how many."""
        now = self.clock()
        return sum(self.delete(m["receipt"]) for m in self.list()
                   if add_months(parse_iso(m["received"]), KEEP_MONTHS) <= now)


def check(sent):
    """The fields as they would be kept, and for each one that the sender has to change, what to do."""
    values, errors = {"topic": sent.get("topic", "")}, {}
    if values["topic"] not in TOPICS:
        values["topic"], errors["topic"] = "", "Choose a topic."
    for key, _label, _auto, limit, _hint in LINES:
        typed = sent.get(key, "").strip()
        value = "".join(" " if c in "\r\n\t" else c for c in typed if c in "\r\n\t" or not _hidden(c)).strip()
        values[key] = value
        if value != typed:
            errors[key] = "There were line breaks or invisible characters here. We took them out: check the rest."
        elif len(value) > limit:
            errors[key] = "Shorten this to %d characters." % limit
        elif key == "email" and not EMAIL.fullmatch(value):
            errors[key] = "Enter an email address like name@example.com, so that we can answer."
        elif key in ("organization", "country") and values["topic"] == "account" and not value:
            errors[key] = "Enter your %s: we need it for an account." % key
    text = sent.get("message", "").replace("\r\n", "\n").replace("\r", "\n")
    text = "".join(c for c in text if c in "\n\t" or unicodedata.category(c) != "Cc").strip()
    values["message"] = text
    if not text:
        errors["message"] = "Write a message."
    elif len(text) > MAX_MESSAGE:
        errors["message"] = "Shorten the message to {:,} characters; it has {:,}.".format(MAX_MESSAGE, len(text))
    return values, errors


class Form:
    """The pages. Each method returns (status, headers, body)."""

    def __init__(self, messages, per_hour, per_day):
        self.messages = messages
        self.limits = ((per_hour, 3600), (per_day, 24 * 3600))
        # shortcut: the count is in memory, so a restart begins it again; read it from the files if restarts can be
        # caused from outside.
        self.times = collections.deque(maxlen=max(per_hour, per_day))
        self.lock = threading.Lock()

    def _now(self):
        return self.messages.clock().timestamp()

    def _wait(self, now):
        """How many seconds until another message can be taken; 0 or less when it can be now."""
        return max([0] + [self.times[-n] + seconds - now for n, seconds in self.limits if len(self.times) >= n])

    def post(self, raw):
        """What the browser sent, urlencoded."""
        try:
            sent = {k: v[-1] for k, v in urllib.parse.parse_qs(raw.decode("latin-1"), keep_blank_values=True,
                                                               max_num_fields=20).items()}
        except ValueError:
            return self.page(400, "The form did not arrive whole", "<p>Please fill it in again.</p>")
        if sent.get("website"):
            log.info("contact: a message was refused, and its sender not told: the hidden field is filled")
            return _see_sent(new_receipt())
        values, errors = check(sent)
        if errors:
            return self.page(422, "Your message was not sent yet", "", values, errors)
        now, made = self._now(), sent.get("made", "")
        if not re.fullmatch("[0-9]{1,15}", made) or now - int(made) / 1000 < MIN_SECONDS:
            return self.page(422, "Your message was not sent yet",
                             "<p>Please press Send once more: this helps us to keep out automatic senders.</p>", values)
        with self.lock:
            wait = self._wait(now)
            if wait > 0:
                return self.page(429, "We cannot take another message now",
                                 "<p>Too many have arrived. Your text is still here: copy it, or send it again later. You can "
                                 "also write to us on <a href=\"%s\">LinkedIn</a>, or in <a href=\"%s\">an issue on GitHub</a>, "
                                 "which everyone can read.</p>" % (LINKEDIN, ISSUES),
                                 values, headers=[("Retry-After", str(math.ceil(wait)))])
            try:
                receipt = self.messages.add(values)
            except OSError as exc:
                log.error("contact: a message could not be kept (%s)", type(exc).__name__)
                return self.page(503, "We could not keep your message",
                                 "<p>Something is wrong on our side. Your text is still here: please send it again later.</p>",
                                 values)
            self.times.append(now)
        return _see_sent(receipt)

    def refused(self, status, message):
        """For a request whose body was not read."""
        if status == 413:
            message = "It is longer than this form can take. Go back in your browser and shorten it."
        return self.page(status, "Your message was not sent", "<p>%s</p>" % html.escape(message))

    def page(self, status=200, problem="", about="", values=None, errors=None, headers=()):
        """The form. problem and about are ours, about in HTML; values and errors are what check() returned. A form that
        comes back carries a time that is old enough, so that it can be sent at once."""
        values, errors = values or {}, errors or {}
        top = ""
        if problem:
            links = "".join('<li><a href="#contact-%s">%s</a></li>' % (key, html.escape(errors[key]))
                            for key in ("topic", *(line[0] for line in LINES), "message") if key in errors)
            top = PROBLEM % (html.escape(problem), about, "<ul>%s</ul>" % links if links else "")
        options = "".join('<option value="%s"%s>%s</option>' % (key, " selected" if values.get("topic") == key else "", label)
                          for key, label in [("", "Choose one"), *TOPICS.items()])
        fields = [_field("topic", "Topic (required)", "", errors, "select", " required>" + options + "</select>")]
        for key, label, auto, _limit, hint in LINES:
            fields.append(_field(key, label, hint, errors, "input", ' type="%s" autocomplete="%s" value="%s"%s>' % (
                "email" if key == "email" else "text", auto, html.escape(values.get(key, "")),
                " required" if key == "email" else "")))
        fields.append(_field("message", "Message (required)", MESSAGE_HINT, errors, "textarea",
                             ' rows="8" required>' + html.escape(values.get("message", "")) + "</textarea>"))
        made = (self._now() - (MIN_SECONDS if problem else 0)) * 1000
        body = FORM % {"problem": top, "fields": "\n".join(fields), "made": made, "report": REPORT}
        return _html(status, ("Error: " if problem else "") + "Contact", body, headers)


def sent_page(query):
    """/contact/sent, or None without a receipt number."""
    receipt = urllib.parse.parse_qs(query).get("receipt", [""])[-1]
    return _html(200, "Message sent", SENT % receipt) if RECEIPT.fullmatch(receipt) else None


def _see_sent(receipt):
    return 303, [("Location", "/contact/sent?receipt=" + receipt)], b""


def _field(key, label, hint, errors, tag, rest):
    """A field with its hint and error; rest is the control's HTML after the attributes made here."""
    about = [("hint", hint)] if hint else []
    about += [("error", errors[key])] if key in errors else []
    control = '<%s id="contact-%s" name="%s"' % (tag, key, key)
    if about:
        control += ' aria-describedby="%s"' % " ".join("contact-%s-%s" % (key, kind) for kind, _ in about)
    if key in errors:
        control += ' aria-invalid="true"'
    texts = "".join('<p id="contact-%s-%s" class="%s">%s</p>\n' % (key, kind, kind, html.escape(text)) for kind, text in about)
    return '<div class="field">\n<label for="contact-%s">%s</label>\n%s%s\n</div>' % (key, label, texts, control + rest)


def _html(status, title, body, headers=()):
    return status, [("Content-Type", "text/html; charset=utf-8"), *headers], (PAGE % (title, body)).encode("utf-8", "replace")


PAGE = """<!doctype html>
<html lang="en">
<head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<title>%s - CBOM Profile Check by Quantum Daemons</title>
<link rel="icon" href="/static/icon.svg" type="image/svg+xml">
<link rel="stylesheet" href="/static/app.css">
<script src="/static/theme.js"></script></head>
<body>
<main id="main" tabindex="-1">
%s
<p><a href="/">To CBOM Profile Check</a></p>
</main>
</body>
</html>
"""

PROBLEM = """<div id="problem" class="box confirm" role="alert" tabindex="-1" autofocus>
<h2>%s</h2>
%s%s
</div>
"""

MESSAGE_HINT = "Up to 4,000 characters. For an account, say what you would use the service for."

FORM = """<h1>Contact</h1>
%(problem)s<p>This form reaches Quantum Daemons, who run CBOM Profile Check.</p>
<form method="post" action="/contact" class="stack" novalidate>
%(fields)s
<div class="trap"><label for="contact-website">Leave this field empty</label>
<input id="contact-website" name="website" type="text" tabindex="-1" autocomplete="off"></div>
<input type="hidden" name="made" value="%(made)d">
<div class="box">
<h2>What happens to what you enter</h2>
<p>Quantum Daemons (Amon Koike, sole proprietor, Japan) uses what you enter only to answer you and to handle your request,
not for advertising. Legal basis, where the GDPR applies: our legitimate interest in answering you, or steps you ask for
before a contract.</p>
<p>It is stored on a server we rent in Japan; the hosting company is the only other party involved in that. Our answer goes
by email. We delete what you entered 12 months after we receive it, and it is gone from our daily copies 14 days later.</p>
<p>Only the fields marked required are needed, and for an account also the organization and the country; without them we
cannot reply. No automated decisions are made. You may ask for access, correction, deletion, restriction or a copy, or
object, through this form, and may complain to your data protection authority. Our postal address is given without delay on
request.</p>
<p lang="ja">入力内容は、ご返信とご依頼への対応にだけ使い、広告には使いません。</p>
<p>Please do not send CBOM files, passwords or vulnerability reports here.
<a href="%(report)s">Report a vulnerability privately on GitHub</a>.</p>
</div>
<div><button type="submit" class="primary">Send</button></div>
</form>"""

SENT = """<h1>Message sent</h1>
<p>Your receipt number is <strong class="mono">%s</strong>. Please give it if you write again about the same thing.</p>
<p>The answer goes to the email address that you entered. It usually takes some days.</p>"""
