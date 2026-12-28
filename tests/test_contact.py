"""The contact form (host.contact): what it takes and refuses, what it keeps and for how long, and what the operator sees."""

import datetime
import html
import json
import logging
import os
import re
import stat
import subprocess
import sys
import unittest
import urllib.parse
from unittest import mock

import helpers
import test_admin
from host import backup, contact, server

GOOD = {"topic": "other", "email": "reader@example.com", "name": "", "organization": "", "country": "",
        "message": "Hello.\r\nA second line."}
# HTML, a quote, ESC and NUL, a right-to-left override, and a tag character that shows nothing.
HOSTILE = "</textarea><script>alert(1)</script>\"'&%s \x1b[31m\x00 \u202egnp.exe \U000e0041"


class ContactCase(test_admin.AdminCase):
    def setUp(self):
        super().setUp()
        self.time = datetime.datetime(2026, 12, 28, 9, 0, tzinfo=datetime.timezone.utc)
        self.messages = self.app.contact.messages
        self.messages.clock = lambda: self.time
        self.folder = os.path.join(self.cfg.data_dir, "contact")

    def later(self, **delta):
        self.time += datetime.timedelta(**delta)

    def made(self, page):
        """The time that a page carries."""
        return re.search(r'name="made" value="([^"]+)"', page)[1]

    def send(self, wait=10, **changes):
        """Open the page, wait, and send it. The status, the headers and the page as text."""
        made = self.made(self.request("GET", "/contact")[2].decode())
        self.later(seconds=wait)
        body = urllib.parse.urlencode({**GOOD, "website": "", "made": made, **changes})
        status, headers, page = self.request("POST", "/contact", raw=body.encode(),
                                             headers={"Content-Type": "application/x-www-form-urlencoded"})
        return status, headers, page.decode() if isinstance(page, bytes) else page

    def kept(self):
        return os.listdir(self.folder) if os.path.isdir(self.folder) else []


class FormTests(ContactCase):
    def test_the_page_has_its_headers_and_sets_no_cookie(self):
        for method, path in (("GET", "/contact"), ("GET", "/contact/sent?receipt=abcd-2345")):
            status, headers, page = self.request(method, path)
            self.assertEqual(status, 200)
            for name, value in server.COMMON_HEADERS:
                self.assertEqual(headers[name], value)
            self.assertIsNone(headers["Set-Cookie"])
        self.assertIn(b"abcd-2345", page)
        for query in ("", "?receipt=", "?receipt=%3Cb%3E", "?receipt=abcd-2345%0A"):
            self.assertEqual(self.request("GET", "/contact/sent" + query)[0], 404)
        self.assertEqual(self.request("DELETE", "/contact")[0], 405)

    def test_a_message_is_kept_with_its_receipt_and_nothing_else(self):
        status, headers, _ = self.send(name="  Zoë  ", organization="Example 株式会社")
        self.assertEqual((status, headers["Set-Cookie"]), (303, None))
        receipt = re.fullmatch(r"/contact/sent\?receipt=(.+)", headers["Location"])[1]
        self.assertEqual(self.kept(), [receipt + ".new.json"])
        path = os.path.join(self.folder, self.kept()[0])
        self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o600)
        self.assertEqual(json.loads(helpers.read_text(path)), {
            "receipt": receipt, "received": "2026-12-28T09:00:10.000000Z", "topic": "other", "email": "reader@example.com",
            "name": "Zoë", "organization": "Example 株式会社", "country": "", "message": "Hello.\nA second line."})
        self.assertIn(receipt.encode(), self.request("GET", headers["Location"])[2])

    def test_each_error_is_named_at_the_top_and_at_its_field_and_the_values_stay(self):
        status, headers, page = self.send(topic="", email="reader at example", message=" ", name="Ada")
        self.assertEqual((status, headers["Set-Cookie"], self.kept()), (422, None, []))
        for key in ("topic", "email", "message"):
            with self.subTest(key=key):
                text = re.search(r'<p id="contact-%s-error" class="error">(.+?)</p>' % key, page)[1]
                self.assertIn('<li><a href="#contact-%s">%s</a></li>' % (key, text), page)
                field = re.search(r'<\w+ id="contact-%s" [^>]*>' % key, page)[0]
                self.assertRegex(field, r'aria-describedby="[^"]*\bcontact-%s-error"' % key)
                self.assertIn('aria-invalid="true"', field)
        self.assertEqual(page.count("aria-invalid"), 3)
        self.assertIn('value="reader at example"', page)
        self.assertIn('value="Ada"', page)
        self.assertIn("<title>Error: ", page)

    def test_every_described_field_has_its_text(self):
        page = self.send(topic="account", email="")[2]
        described = " ".join(re.findall(r'aria-describedby="([^"]+)"', page)).split()
        self.assertEqual(len(described), len(set(described)))
        for name in described + re.findall(r'<label for="([^"]+)"', page):
            self.assertEqual(page.count('id="%s"' % name), 1, name)

    def test_only_an_account_needs_the_organization_and_the_country(self):
        page = self.send(topic="account")[2]
        self.assertIn("contact-organization-error", page)
        self.assertIn("contact-country-error", page)
        self.assertIn('<option value="account" selected>', page)
        self.assertEqual(self.send(topic="account", organization="Example", country="Japan")[0], 303)
        for topic in contact.TOPICS:
            if topic != "account":
                self.assertEqual(self.send(topic=topic)[0], 303, topic)

    def test_what_is_an_email_address(self):
        for good in ("a@example.com", "first.last+tag@mail.example.co.jp", "o'neil@example.com", "読者@例え.jp"):
            self.assertNotIn("email", contact.check({**GOOD, "email": good})[1], good)
        for bad in ("", "a", "a@", "@example.com", "a@example", "a@b@example.com", "a b@example.com", "a@example..com",
                    "a@example.com,b@example.com", "A <a@example.com>", "a@example.com\r\nBcc: b@example.com",
                    "a@example.com\u202e", "a" * 250 + "@example.com"):
            self.assertIn("email", contact.check({**GOOD, "email": bad})[1], bad)

    def test_one_line_fields_take_no_line_break_or_invisible_character(self):
        for key, _label, _auto, limit, _hint in contact.LINES[1:]:
            for bad in ("a\r\nb", "a\nb", "a\tb", "a\x00b", "a\x1bb", "a\u202eb", "a\u2028b", "a\u200bb"):
                values, errors = contact.check({**GOOD, key: bad})
                self.assertIn(key, errors, repr(bad))
                self.assertIn(values[key], ("ab", "a b", "a  b"))
                self.assertNotIn(key, contact.check({**GOOD, key: values[key]})[1])
            self.assertIn(key, contact.check({**GOOD, key: "x" * (limit + 1)})[1])
            self.assertNotIn(key, contact.check({**GOOD, key: "x" * limit})[1])
        # A joiner of Persian, and a variant of a Japanese name's character, are how the name is written.
        for good in ("می\u200cخواهم", "葛\U000e0100城"):
            self.assertEqual(contact.check({**GOOD, "name": good}), ({**contact.check(GOOD)[0], "name": good}, {}))

    def test_the_length_of_a_message(self):
        self.assertEqual(self.send(message="x\r\n" * 1999 + "xx")[0], 303)    # 4,000 with each line break as one
        status, _, page = self.send(message="x" * 4001)
        self.assertEqual(status, 422)
        self.assertIn("it has 4,001", page)
        long = "\U00020bb7"      # a character that takes twelve bytes as it is sent
        self.assertEqual(self.send(message=long * 4000, name=long * 100, organization=long * 200, country=long * 100,
                                   email=long * 240 + "@example.com")[0], 303)
        status, headers, page = self.send(message="x" * contact.MAX_BODY)
        self.assertEqual(status, 413)
        self.assertIn("text/html", headers["Content-Type"])
        self.assertIn("shorten it", page)

    def test_other_types_and_cross_site_requests_are_refused(self):
        self.assertEqual(self.request("POST", "/contact", GOOD)[0], 415)
        form = {"Content-Type": "application/x-www-form-urlencoded"}
        self.assertEqual(self.request("POST", "/contact", raw=b"a=1", headers={**form, "Sec-Fetch-Site": "cross-site"})[0], 403)
        self.assertEqual(self.request("POST", "/contact", raw=b"&".join(b"a%d=1" % i for i in range(21)), headers=form)[0], 400)
        self.assertEqual(self.kept(), [])

    def test_hostile_text_comes_back_as_text(self):
        for word in (HOSTILE, "w" * 3000):
            page = self.send(topic="", name=word, organization=word[:150], message=word)[2]
            self.assertEqual(page.count("<script"), 1)      # the theme's
            self.assertEqual(page.count("</textarea>"), 1)
            self.assertIsNone(re.search(r"[\x00-\x08\x0b-\x1f\x7f]", page))
            values = contact.check({**GOOD, "name": word, "message": word})[0]
            self.assertIn('value="%s"' % html.escape(values["name"]), page)
            self.assertIn(">%s</textarea>" % html.escape(values["message"]), page)


class SenderTests(ContactCase):
    def test_a_filled_hidden_field_is_refused_without_saying_so(self):
        with self.assertLogs("cbom-profile-host", "INFO") as logs:
            status, headers, _ = self.send(website="http://example.com", topic="", wait=0)
        self.assertEqual((status, self.kept()), (303, []))
        self.assertRegex(headers["Location"], r"^/contact/sent\?receipt=[a-z2-9]{4}-[a-z2-9]{4}$")
        self.assertIn("refused, and its sender not told", "\n".join(logs.output))

    def test_a_fast_form_or_one_without_a_time_comes_back_and_the_second_press_works(self):
        for n, changes in enumerate((dict(wait=0), dict(wait=2.9), dict(wait=-60), dict(made=""), dict(made="x"), dict(made="１2"),
                                     dict(made="9" * 16), dict(made="-5"))):
            with self.subTest(changes=changes):
                status, _, page = self.send(message="Not lost.", **changes)
                self.assertEqual((status, len(self.kept())), (422, n))
                self.assertIn("Please press Send once more", page)
                self.assertIn(">Not lost.</textarea>", page)
                self.assertNotIn("aria-invalid", page)
                self.send(wait=0, made=self.made(page))
                self.assertEqual(len(self.kept()), n + 1)

    def test_a_corrected_form_can_be_sent_at_once(self):
        page = self.send(email="", wait=0)[2]
        self.assertNotIn("Please press Send once more", page)
        self.send(wait=0, made=self.made(page))
        self.assertEqual(len(self.kept()), 1)

    def test_a_page_open_for_three_seconds_or_a_month_is_taken(self):
        self.send(wait=3)
        self.send(wait=30 * 24 * 3600)
        self.assertEqual(len(self.kept()), 2)

    def test_a_full_disk_keeps_the_text_on_the_page(self):
        with mock.patch.object(contact.tempfile, "mkstemp", side_effect=OSError(28, "no space")):
            status, _, page = self.send(message="Not lost.")
        self.assertEqual(status, 503)
        self.assertIn(">Not lost.</textarea>", page)


class LimitTests(ContactCase):
    config_overrides = {"contact_per_hour": 2, "contact_per_day": 3}

    def test_the_limits_are_for_everyone_together_and_count_only_what_is_kept(self):
        self.send(email="")
        self.send(website="x")
        self.assertEqual([self.send()[0] for _ in range(2)], [303, 303])
        status, headers, page = self.send(message="Not lost.")
        self.assertEqual((status, len(self.kept())), (429, 2))
        self.assertIn(">Not lost.</textarea>", page)
        self.assertIn("LinkedIn", page)
        self.assertIn("GitHub", page)
        self.assertEqual(int(headers["Retry-After"]), 3600 - 20)
        self.later(seconds=3600)
        self.assertEqual(self.send()[0], 303)
        self.later(seconds=3600)
        self.assertEqual(self.send()[0], 429)       # the day's
        self.later(days=1)
        self.assertEqual(self.send()[0], 303)

    def test_the_defaults(self):
        cfg = helpers.config.from_env({})
        self.assertEqual((cfg.contact_per_hour, cfg.contact_per_day), (20, 100))


class KeepingTests(ContactCase):
    def test_a_message_is_deleted_twelve_months_after_it_was_received(self):
        self.send()
        self.send()
        self.messages.mark_read(self.messages.list()[0]["receipt"])     # read or not
        self.time = datetime.datetime(2027, 12, 28, 8, 59, tzinfo=datetime.timezone.utc)
        server.purge(self.app)
        self.assertEqual(len(self.kept()), 2)
        self.later(minutes=2)
        with self.assertLogs("cbom-profile-host", "INFO") as logs:
            server.purge(self.app)
        self.assertEqual(self.kept(), [])
        self.assertIn("contact: 2 messages past 12 months removed", "\n".join(logs.output))

    def test_neither_the_address_nor_the_text_is_in_a_log_or_a_header(self):
        marks = {"name": "MARK-name", "organization": "MARK-org", "country": "MARK-country", "message": "MARK-text",
                 "email": "mark@example.com"}
        headers = []
        with self.assertLogs(level=logging.DEBUG) as logs:
            for changes in ({}, {"topic": ""}, {"website": "MARK-trap"}, {"wait": 1}):
                headers += self.send(**{**marks, **changes})[1].items()
            with mock.patch.object(contact.tempfile, "mkstemp", side_effect=OSError(28, "MARK")):
                self.send(**marks)
            with mock.patch.object(self.messages, "add", side_effect=ValueError("MARK")):
                self.assertEqual(self.send(**marks)[0], 500)
        text = "\n".join(logs.output) + str(headers)
        self.assertIn("POST /contact 303", text)
        self.assertNotIn("mark", text.lower())
        self.assertNotIn("127.0.0.1", text)
        for name in self.kept():
            self.assertNotIn("127.0.0.1", helpers.read_text(os.path.join(self.folder, name)))

    def test_the_count_prints_a_number_and_nothing_else(self):
        def count(*args):
            return subprocess.run([sys.executable, "-B", "-m", "host", *args], cwd=helpers.REPO, text=True, capture_output=True,
                                  timeout=60, env=dict(os.environ, CBOM_HOST_DATA_DIR=self.cfg.data_dir))
        self.assertEqual((count("contact-count").stdout, count("contact-count").stderr), ("0\n", ""))
        self.send()
        self.send()
        self.assertEqual(count("contact-count").stdout, "2\n")
        self.messages.mark_read(self.messages.list()[0]["receipt"])
        self.assertEqual(count("contact-count").stdout, "1\n")
        self.assertNotEqual(count("contact-cuont").returncode, 0)

    def test_the_daily_copy_holds_the_messages(self):
        self.send()
        archive, new = os.path.join(self.root, "copy.tar.gz"), os.path.join(self.root, "restored")
        backup.backup(self.cfg.data_dir, archive)
        backup.restore(archive, new)
        self.assertEqual(contact.Messages(new).list(), self.messages.list())


class OperatorTests(ContactCase):
    def test_the_list_a_message_read_and_deleted(self):
        self.send(topic="data", message="First.")
        self.send(message="Second.")
        rows = self.call("GET", "/api/messages")[1]["messages"]
        self.assertEqual([set(r) for r in rows], [{"receipt", "received", "topic", "state"}] * 2)
        self.assertEqual([(r["topic"], r["state"]) for r in rows], [("Something else", "new"), ("My personal data", "new")])
        path = "/api/messages/" + rows[1]["receipt"]
        self.assertEqual(self.call("GET", path)[1]["message"]["message"], "First.")
        self.assertEqual(self.messages.count_new(), 2)      # opening it does not mark it
        for _ in range(2):
            self.assertEqual(self.call("POST", path + "/read", {})[0], 200)
        self.assertEqual([r["state"] for r in self.call("GET", "/api/messages")[1]["messages"]], ["new", "read"])
        self.assertEqual(self.call("DELETE", path)[0], 200)
        self.assertEqual(len(self.kept()), 1)
        for method, end in (("GET", ""), ("DELETE", ""), ("POST", "/read")):
            self.assertEqual(self.call(method, path + end)[0], 404)

    def test_only_the_operator_s_session_reads_them(self):
        self.send()
        path = "/api/messages/" + self.messages.list()[0]["receipt"]
        for method, p in (("GET", "/api/messages"), ("GET", path), ("POST", path + "/read"), ("DELETE", path)):
            self.assertEqual(self.call(method, p, session=None)[0], 401)
            self.assertIn(self.request(method, p, cookie=self.login())[0], (404, 405))
        self.assertEqual(self.messages.count_new(), 1)

    def test_no_name_reaches_another_file(self):
        self.send()
        for name in ("..", "..%2fusers", self.kept()[0], self.kept()[0][:-5], "abcd-2345"):
            for method, end in (("GET", ""), ("DELETE", ""), ("POST", "/read")):
                self.assertEqual(self.call(method, "/api/messages/" + name + end)[0], 404, name)
        self.assertEqual(len(self.kept()), 1)

    def test_hostile_text_is_shown_as_text_with_its_hidden_characters_named(self):
        self.send(message=HOSTILE)
        shown = self.call("GET", "/api/messages/" + self.messages.list()[0]["receipt"])[1]["message"]["message"]
        self.assertTrue(shown.startswith("</textarea><script>"))     # admin.js sets textContent
        self.assertIn("[U+202E]gnp.exe [U+E0041]", shown)
        self.assertEqual(contact.visible("a\tb\nc 👩\u200d💻 ❤\ufe0f"), "a\tb\nc 👩\u200d💻 ❤\ufe0f")
        script = helpers.read_text(os.path.join(server.STATIC, "admin.js"))
        for needle in ("innerHTML", "insertAdjacentHTML", "outerHTML", "document.write", "mailto:"):
            self.assertNotIn(needle, script)


if __name__ == "__main__":
    unittest.main()
