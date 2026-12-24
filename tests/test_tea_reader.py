"""The TEA reader (tea/reader.py): a client-side command, kept apart from the
service.

Most tests run it against a plain-HTTP server on 127.0.0.1 with
--insecure-local-test, serving tests/fixtures/tea/ (shaped as the examples
and schemas of the pinned TEA openapi.yaml). The HTTPS rules (public
addresses only, every redirect checked) are tested with a fake resolver and a
fake transport, so that nothing leaves this machine.
"""

import ast
import contextlib
import copy
import email.message
import hashlib
import http.server
import io
import ipaddress
import json
import os
import socket
import ssl
import subprocess
import sys
import tempfile
import threading
import time
import unittest
import urllib.parse
from unittest import mock

import helpers

from host import server as service
from tea import reader

TEA = os.path.join(helpers.FIXTURES, "tea")
CBOM = helpers.read_bytes(helpers.CBOM_17)
SBOM = helpers.read_bytes(os.path.join(TEA, "sbom-no-crypto.cdx-1.6.json"))
TEI = "tei://vendor.example.com/uuid/47f51950-b0e2-11f1-adc2-1a52914d44b2"
PRODUCT = "09e8c73b-ac45-4475-acac-33e6a7314e6d"
PRODUCT_RELEASE = "123e4567-e89b-12d3-a456-426614174000"
COMPONENT_RELEASE = "da89e38e-95e7-44ca-aa7d-f3b6b34c7fab"
CBOM_ARTIFACT = "c42e1160-c068-4fc4-81e2-45603c2c850c"
API = "/tea/v1.0.0"
DOWNLOAD = "%s/artifact/%s/1/download" % (API, CBOM_ARTIFACT)


def fixture(name):
    with open(os.path.join(TEA, name), encoding="utf-8") as fh:
        return fh.read()


class Reply:
    def __init__(self, status=200, body=b"", headers=None, length=True, delay=0, chunks=None):
        self.status, self.body, self.headers = status, body, dict(headers or {})
        self.length, self.delay, self.chunks = length, delay, chunks


def json_reply(obj, status=200):
    body = obj if isinstance(obj, bytes) else json.dumps(obj).encode()
    return Reply(status, body, {"Content-Type": "application/json"})


class TeaServer:
    """A plain-HTTP TEA server on 127.0.0.1 that serves the fixtures."""

    def __init__(self):
        self.routes = {}
        self.requests = []
        outer = self

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                path, _, query = self.path.partition("?")
                outer.requests.append((path, urllib.parse.parse_qs(query), dict(self.headers)))
                reply = outer.routes.get(path)
                if callable(reply):
                    reply = reply(urllib.parse.parse_qs(query))
                if reply is None:
                    reply = json_reply({"message": "Not Found"}, 404)
                if reply.delay:
                    time.sleep(reply.delay)
                try:
                    self.send_response(reply.status)
                    for key, value in reply.headers.items():
                        self.send_header(key, value)
                    if reply.length:
                        self.send_header("Content-Length", str(len(reply.body)))
                    self.end_headers()
                    if reply.chunks:
                        for i in range(0, len(reply.body), reply.chunks[0]):
                            self.wfile.write(reply.body[i:i + reply.chunks[0]])
                            self.wfile.flush()
                            time.sleep(reply.chunks[1])
                    else:
                        self.wfile.write(reply.body)
                except OSError:
                    pass

            def log_message(self, *args):
                pass

        self.httpd = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
        self.httpd.daemon_threads = True
        self.httpd.block_on_close = False
        self.origin = "http://127.0.0.1:%d" % self.httpd.server_address[1]
        threading.Thread(target=self.httpd.serve_forever, kwargs={"poll_interval": 0.05},
                         daemon=True).start()

    def load(self, name):
        return json.loads(fixture(name).replace("__BASE__", self.origin))

    def stop(self):
        self.httpd.shutdown()
        self.httpd.server_close()

    def paths(self):
        return [p for p, _q, _h in self.requests]


class ReaderCase(unittest.TestCase):
    def setUp(self):
        self.server = TeaServer()
        self.addCleanup(self.server.stop)
        self.dir = tempfile.mkdtemp(prefix="cph-tea-")
        self.addCleanup(lambda: __import__("shutil").rmtree(self.dir, True))
        self.out = os.path.join(self.dir, "cbom.json")
        s = self.server
        self.well_known = s.load("well-known.json")
        self.discovery = s.load("discovery.json")
        self.product_release = s.load("product-release.json")
        self.component_release = s.load("component-release.json")
        s.routes.update({
            "/.well-known/tea": lambda q: json_reply(self.well_known),
            API + "/discovery": self.discover,
            "/mytea/v1.0.0/discovery": self.discover,
            "%s/productRelease/%s" % (API, PRODUCT_RELEASE):
                lambda q: json_reply(self.product_release),
            "%s/componentRelease/%s" % (API, COMPONENT_RELEASE):
                lambda q: json_reply(self.component_release),
            "%s/componentRelease/%s/collection/latest" % (API, COMPONENT_RELEASE):
                lambda q: json_reply(self.component_release["latestCollection"]),
            "%s/product/%s/releases" % (API, PRODUCT):
                lambda q: json_reply(s.load("product-releases.json")),
            DOWNLOAD: self.download,
        })
        self.payload = CBOM

    def discover(self, query):
        if query.get("tei") != [TEI]:
            return json_reply({"error": "OBJECT_UNKNOWN"}, 404)
        return json_reply(self.discovery)

    def download(self, query):
        if query.get("mediaType") != ["application/vnd.cyclonedx+json"]:
            return json_reply({"error": "NO_ACCEPTABLE_FORMAT"}, 406)
        return Reply(200, self.payload, {"Content-Type": "application/vnd.cyclonedx+json"})

    @property
    def cbom_format(self):
        arts = self.component_release["latestCollection"]["artifacts"]
        return next(a for a in arts if a["uuid"] == CBOM_ARTIFACT)["formats"][0]

    def run_reader(self, *args, local=True):
        argv = list(args)
        if "--list" not in argv and "--output" not in argv:
            argv += ["--output", self.out]
        if local:
            argv += ["--insecure-local-test", self.server.origin]
        argv += ["--retry-backoff", "0"]
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            code = reader.main(argv)
        return code, out.getvalue(), err.getvalue()

    def assertExit(self, result, code):
        self.assertEqual(result[0], code, "stdout:\n%s\nstderr:\n%s" % (result[1], result[2]))

    def assertNoOutput(self):
        self.assertFalse(os.path.exists(self.out))
        self.assertEqual([f for f in os.listdir(self.dir) if f.startswith(".tea-reader-")], [])


class HappyPathTests(ReaderCase):
    def test_from_a_tei_to_the_file(self):
        result = self.run_reader(TEI)
        self.assertExit(result, 0)
        self.assertEqual(helpers.read_bytes(self.out), CBOM)
        self.assertEqual(os.stat(self.out).st_mode & 0o777, 0o600)
        self.assertEqual(self.server.paths(), [
            "/.well-known/tea", API + "/discovery",
            "%s/productRelease/%s" % (API, PRODUCT_RELEASE),
            "%s/componentRelease/%s" % (API, COMPONENT_RELEASE), DOWNLOAD])
        out = result[1]
        for text in (reader.TEA_COMMIT, reader.TEA_SPEC_SHA256,
                     "GET %s/.well-known/tea -> 200" % self.server.origin,
                     "GET %s%s?mediaType=application%%2Fvnd.cyclonedx%%2Bjson -> 200, %d bytes"
                     % (self.server.origin, DOWNLOAD, len(CBOM)),
                     "checksum SHA-256 %s: matches" % hashlib.sha256(CBOM).hexdigest(),
                     "checksum SHA-1 %s: matches" % hashlib.sha1(CBOM).hexdigest(),
                     "CycloneDX 1.7, 12 component(s) of type cryptographic-asset",
                     "wrote %s (%d bytes" % (self.out, len(CBOM)),
                     "1 component reference(s)"):
            self.assertIn(text, out)
        # The TEI goes to /discovery as given, query-encoded once.
        _path, query, headers = self.server.requests[1]
        self.assertEqual(query["tei"], [TEI])
        self.assertEqual(headers["Accept-Encoding"], "identity")
        self.assertNotIn("Authorization", headers)

    def test_from_a_product_release_url(self):
        result = self.run_reader("%s%s/productRelease/%s"
                                 % (self.server.origin, API, PRODUCT_RELEASE))
        self.assertExit(result, 0)
        self.assertNotIn("/.well-known/tea", self.server.paths())
        self.assertEqual(helpers.read_bytes(self.out), CBOM)

    def test_from_a_collection_url(self):
        result = self.run_reader("%s%s/componentRelease/%s/collection/latest"
                                 % (self.server.origin, API, COMPONENT_RELEASE))
        self.assertExit(result, 0)
        self.assertEqual(self.server.paths()[0],
                         "%s/componentRelease/%s/collection/latest" % (API, COMPONENT_RELEASE))

    def test_an_external_url_is_fetched_when_the_format_has_one(self):
        self.cbom_format["url"] = self.server.origin + "/files/cbom.json"
        self.server.routes["/files/cbom.json"] = Reply(200, CBOM, {"Content-Type": "text/plain"})
        result = self.run_reader(TEI)
        self.assertExit(result, 0)
        self.assertNotIn(DOWNLOAD, self.server.paths())
        self.assertIn("from its external url", result[1])
        self.assertIn("Content-Type text/plain", result[1])

    def test_the_list_mode_downloads_nothing(self):
        result = self.run_reader(TEI, "--list")
        self.assertExit(result, 0)
        self.assertNotIn(DOWNLOAD, self.server.paths())
        self.assertIn("candidate: artifact %s revision 1" % CBOM_ARTIFACT, result[1])
        self.assertIn("application/vnd.cyclonedx+xml: external https://repo.maven.apache.org",
                      result[1])
        self.assertNoOutput()

    def test_a_redirect_from_the_download_endpoint_is_followed(self):
        self.server.routes[DOWNLOAD] = Reply(302, b"", {"Location": "/blobs/1"})
        self.server.routes["/blobs/1"] = Reply(302, b"", {"Location": "/blobs/2"})
        self.server.routes["/blobs/2"] = Reply(307, b"",
                                               {"Location": self.server.origin + "/blobs/3"})
        self.server.routes["/blobs/3"] = Reply(200, CBOM)
        self.assertExit(self.run_reader(TEI), 0)
        self.assertEqual(helpers.read_bytes(self.out), CBOM)

    def test_the_command_line_under_python_isolated_mode(self):
        proc = subprocess.run(
            [sys.executable, "-I", "-B", os.path.join(helpers.REPO, "tea", "reader.py"), TEI,
             "--output", self.out, "--insecure-local-test", self.server.origin,
             "--retry-backoff", "0"], capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertEqual(helpers.read_bytes(self.out), CBOM)
        proc = subprocess.run([sys.executable, "-B", "-m", "tea", "--help"], cwd=helpers.REPO,
                              capture_output=True, text=True, timeout=60)
        self.assertEqual(proc.returncode, 0, proc.stderr)
        self.assertIn(reader.TEA_COMMIT[:12], proc.stdout)


class ChecksumTests(ReaderCase):
    def test_a_mismatch_is_refused_and_nothing_is_written(self):
        self.payload = CBOM.replace(b"x25519", b"X25519", 1)
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_CHECKSUM)
        self.assertIn("checksum SHA-256 mismatch", result[2])
        self.assertNoOutput()

    def test_no_checksum_is_refused_unless_allowed(self):
        del self.cbom_format["checksums"]
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_CHECKSUM)
        self.assertIn("--allow-no-checksum", result[2])
        self.assertNoOutput()
        result = self.run_reader(TEI, "--allow-no-checksum")
        self.assertExit(result, 0)
        self.assertIn("WARNING: the format has no checksum", result[1])

    def test_an_external_url_without_a_checksum_is_called_non_conforming(self):
        del self.cbom_format["checksums"]
        self.cbom_format["url"] = self.server.origin + "/files/cbom.json"
        self.server.routes["/files/cbom.json"] = Reply(200, CBOM)
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_CHECKSUM)
        self.assertIn("it does not conform", result[2])

    def test_sha1_alone_is_not_enough(self):
        self.cbom_format["checksums"] = [c for c in self.cbom_format["checksums"]
                                         if c["algType"] == "SHA-1"]
        self.assertExit(self.run_reader(TEI), reader.EXIT_CHECKSUM)
        self.assertNoOutput()

    def test_blake3_alone_cannot_be_checked(self):
        self.cbom_format["checksums"] = [{"algType": "BLAKE3", "algValue": "ab" * 32}]
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_CHECKSUM)
        self.assertIn("not checked (Python's standard library has no BLAKE3)", result[1])

    def test_every_checkable_checksum_must_match(self):
        self.cbom_format["checksums"].append({"algType": "SHA-512", "algValue": "0" * 128})
        self.assertExit(self.run_reader(TEI), reader.EXIT_CHECKSUM)

    def test_other_algorithms(self):
        self.cbom_format["checksums"] = [
            {"algType": "SHA3-384", "algValue": hashlib.sha3_384(CBOM).hexdigest()},
            {"algType": "BLAKE2b-256",
             "algValue": hashlib.blake2b(CBOM, digest_size=32).hexdigest()}]
        self.assertExit(self.run_reader(TEI), 0)

    def test_a_malformed_checksum_value_is_refused(self):
        self.cbom_format["checksums"][0]["algValue"] = hashlib.sha256(CBOM).hexdigest().upper()
        self.assertExit(self.run_reader(TEI), reader.EXIT_RESPONSE)


class SelectionTests(ReaderCase):
    def test_no_cbom_artifact(self):
        arts = self.component_release["latestCollection"]["artifacts"]
        arts[:] = [a for a in arts if a["uuid"] != CBOM_ARTIFACT]
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_NOT_FOUND)
        self.assertIn("TEA has no CBOM type", result[2])
        self.assertNotIn(DOWNLOAD, self.server.paths())

    def test_a_bom_in_xml_only_is_not_a_candidate(self):
        self.cbom_format["mediaType"] = "application/vnd.cyclonedx+xml"
        self.assertExit(self.run_reader(TEI), reader.EXIT_NOT_FOUND)

    def test_media_type_parameters_and_case(self):
        self.cbom_format["mediaType"] = "Application/VND.CycloneDX+JSON; version=1.7"
        self.server.routes[DOWNLOAD] = lambda q: Reply(200, CBOM) if q.get("mediaType") == [
            "Application/VND.CycloneDX+JSON; version=1.7"] else json_reply({"error": "x"}, 406)
        self.assertExit(self.run_reader(TEI), 0)

    def test_several_candidates_need_a_choice(self):
        other = copy.deepcopy(self.component_release["latestCollection"]["artifacts"][1])
        other["uuid"] = "3c8f5d2a-6b1e-4f7a-9c0d-2e5b8a1f4c93"
        self.product_release["latestCollection"]["artifacts"].append(other)
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_CHOOSE)
        self.assertIn("choose one with --artifact", result[2])
        self.assertNotIn(DOWNLOAD, self.server.paths())
        self.assertExit(self.run_reader(TEI, "--artifact", CBOM_ARTIFACT), 0)

    def test_the_same_artifact_in_two_collections_is_one_candidate(self):
        same = copy.deepcopy(self.component_release["latestCollection"]["artifacts"][1])
        self.product_release["latestCollection"]["artifacts"].append(same)
        self.assertExit(self.run_reader(TEI), 0)

    def test_two_json_formats_need_a_media_type(self):
        self.component_release["latestCollection"]["artifacts"][1]["formats"].append(
            dict(self.cbom_format, mediaType="application/vnd.cyclonedx+json; version=1.6"))
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_CHOOSE)
        self.assertIn("--media-type", result[2])
        self.assertExit(self.run_reader(TEI, "--media-type", "application/vnd.cyclonedx+json"), 0)

    def test_a_bom_without_cryptographic_assets_is_not_written(self):
        self.payload = SBOM
        self.cbom_format["checksums"] = [{"algType": "SHA-256",
                                          "algValue": hashlib.sha256(SBOM).hexdigest()}]
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_NOT_CBOM)
        self.assertIn("no component of type cryptographic-asset", result[2])
        self.assertNoOutput()

    def test_a_cyclonedx_2_inventory_counts(self):
        doc = {"specFormat": "CycloneDX", "specVersion": "2.0", "inventories": [
            {"components": [{"type": "library", "components": [
                {"type": "cryptographic-asset"}]}, {"type": "cryptographic-asset"}]}]}
        self.assertEqual(reader.check_cbom(json.dumps(doc).encode()), ("2.0", 2))
        with self.assertRaises(reader.NotACbom):
            reader.check_cbom(json.dumps(dict(doc, specVersion="1.5")).encode())

    def test_a_product_url_lists_the_releases(self):
        url = "%s%s/product/%s" % (self.server.origin, API, PRODUCT)
        result = self.run_reader(url)
        self.assertExit(result, reader.EXIT_CHOOSE)
        self.assertIn("%s%s/productRelease/%s  version 2.24.3" % (self.server.origin, API,
                                                                  PRODUCT_RELEASE), result[1])
        _p, query, _h = self.server.requests[-1]
        self.assertEqual(query["sortOrder"], ["desc"])
        self.assertExit(self.run_reader(url, "--list"), 0)

    def test_unpinned_components_are_not_guessed(self):
        for ref in self.product_release["components"]:
            ref.pop("release", None)
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_NOT_FOUND)
        self.assertIn("2 component reference(s)", result[1])


class OutputTests(ReaderCase):
    def test_an_existing_file_is_kept_unless_forced(self):
        with open(self.out, "w") as fh:
            fh.write("mine")
        self.assertExit(self.run_reader(TEI), reader.EXIT_OUTPUT)
        self.assertEqual(helpers.read_text(self.out), "mine")
        self.assertExit(self.run_reader(TEI, "--force"), 0)
        self.assertEqual(helpers.read_bytes(self.out), CBOM)

    def test_text_from_the_server_is_printed_escaped(self):
        self.product_release["version"] = "2.24.3\x1b[2J\r\nforged line"
        result = self.run_reader(TEI)
        self.assertExit(result, 0)
        self.assertNotIn("\x1b", result[1])
        self.assertIn("2.24.3\\x1b[2J\\r\\nforged line", result[1])


class ResponseTests(ReaderCase):
    def test_malformed_json(self):
        self.server.routes["%s/productRelease/%s" % (API, PRODUCT_RELEASE)] = json_reply(
            b'{"uuid": "123e4567-')
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_RESPONSE)
        self.assertIn("not JSON", result[2])

    def test_repeated_keys_and_nan_are_refused(self):
        path = "%s/productRelease/%s" % (API, PRODUCT_RELEASE)
        for raw in (b'{"uuid": "a", "uuid": "b"}', b'{"version": NaN}'):
            with self.subTest(raw=raw):
                self.server.routes[path] = json_reply(raw)
                self.assertExit(self.run_reader(TEI), reader.EXIT_RESPONSE)

    def test_a_collection_of_another_release_is_refused(self):
        self.component_release["latestCollection"]["uuid"] = PRODUCT_RELEASE
        self.assertExit(self.run_reader(TEI), reader.EXIT_RESPONSE)

    def test_a_well_known_document_outside_the_schema(self):
        for change in ({"schemaVersion": 2}, {"extra": True},
                       {"endpoints": [{"url": self.server.origin + "/tea/",
                                       "versions": ["1.0.0"]}]},
                       {"endpoints": [{"url": self.server.origin + "/tea", "versions": ["v1"]}]}):
            with self.subTest(change=change):
                self.well_known = dict(self.server.load("well-known.json"), **change)
                result = self.run_reader(TEI)
                self.assertExit(result, reader.EXIT_RESPONSE)
                self.assertIn("well-known stage", result[2])

    def test_no_endpoint_with_a_supported_version(self):
        for e in self.well_known["endpoints"]:
            e["versions"] = ["2.0.0"]
        self.assertExit(self.run_reader(TEI), reader.EXIT_RESPONSE)

    def test_a_content_coding_is_refused(self):
        self.server.routes[DOWNLOAD] = Reply(200, CBOM, {"Content-Encoding": "gzip"})
        self.assertExit(self.run_reader(TEI), reader.EXIT_RESPONSE)
        self.assertNoOutput()

    def test_authentication_is_not_attempted(self):
        self.server.routes["%s/productRelease/%s" % (API, PRODUCT_RELEASE)] = Reply(
            401, b"", {"WWW-Authenticate": 'Bearer realm="tea"'})
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_AUTH)
        self.assertIn("does not obtain TEA access tokens", result[2])
        self.assertNotIn("/token", " ".join(self.server.paths()))


class DiscoveryTests(ReaderCase):
    def test_a_failed_attempt_moves_to_the_next_endpoint(self):
        self.server.routes[API + "/discovery"] = json_reply({"message": "limit"}, 503)
        result = self.run_reader(TEI)
        self.assertExit(result, 0)
        self.assertEqual(self.server.paths()[1:3], [API + "/discovery", "/mytea/v1.0.0/discovery"])
        self.assertIn("attempt failed", result[1])

    def test_a_404_that_is_not_a_tea_error_moves_on_too(self):
        self.server.routes[API + "/discovery"] = Reply(404, b"<html>not here</html>",
                                                       {"Content-Type": "text/html"})
        self.assertExit(self.run_reader(TEI), 0)

    def test_a_tea_error_404_stops_discovery(self):
        self.server.routes[API + "/discovery"] = json_reply({"error": "OBJECT_UNKNOWN"}, 404)
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_NOT_FOUND)
        self.assertIn("TEA error OBJECT_UNKNOWN", result[2])
        self.assertNotIn("/mytea/v1.0.0/discovery", self.server.paths())

    def test_both_endpoints_failing(self):
        busy = json_reply({"message": "limit"}, 503)
        self.server.routes[API + "/discovery"] = busy
        self.server.routes["/mytea/v1.0.0/discovery"] = busy
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_NETWORK)
        self.assertIn("API discovery stage", result[2])

    def test_an_empty_discovery_answer_is_not_a_success(self):
        self.discovery = []
        self.server.routes["/mytea/v1.0.0/discovery"] = json_reply([])
        self.assertExit(self.run_reader(TEI), reader.EXIT_NETWORK)

    def test_endpoint_choice(self):
        entries = [{"url": "https://a.example", "versions": ["1.0.0"], "priority": 0.2},
                   {"url": "https://b.example", "versions": ["0.1.0-beta.1", "2.0.0"]},
                   {"url": "https://c.example", "versions": ["1.0.0+build.5"]},
                   {"url": "https://d.example/x", "versions": ["1.0.0"], "priority": 0.9}]
        self.assertEqual(reader.choose_bases(entries, "url"),
                         ["https://c.example/v1.0.0+build.5", "https://d.example/x/v1.0.0",
                          "https://a.example/v1.0.0"])
        self.assertLess(reader._semver_key("1.0.0-beta.2"), reader._semver_key("1.0.0"))
        self.assertLess(reader._semver_key("1.0.0-beta.2"), reader._semver_key("1.0.0-beta.11"))
        self.assertLess(reader._semver_key("1.0.0-alpha"), reader._semver_key("1.0.0-alpha.1"))

    def test_tei_syntax(self):
        for good in ("tei://example.com/purl/cGtnOm1hdmVuL2NvbW1vbnMtaW8vY29tbW9ucy1pb0AyLjIyLjA",
                     "tei://example.com/hash/SHA-256:"
                     "fd44efd601f651c8865acf0dfeacb0df19a2b50ec69ead0262096fd2f67197b9",
                     "tei://example.com/uuid/d4d9f54a-abcf-11ee-ac79-1a52914d44b1",
                     "tei://example.com/eanupc/1234567890128",
                     "tei://example.com/gtin/0234567890129",
                     "tei://example.com/asin/B07FZ8S74R",
                     "tei://example.com/udi/00123456789012", TEI):
            with self.subTest(good=good):
                self.assertEqual(reader.parse_tei(good).text, good)
        for bad in ("tei://example.com:8443/uuid/x", "tei://example.com/uuid/a%2Fb",
                    "tei://example.com/uuid/a/b", "tei://example.com/UUID/x",
                    "tei://example.com/9uuid/x", "tei://127.0.0.1/uuid/x",
                    "tei://[::1]/uuid/x", "tei://user@example.com/uuid/x",
                    "tei://example.com/uuid/x?y", "tei://example.com/uuid/",
                    "tei://exa mple/uuid/x",
                    "tei://exämple.com/uuid/x", "tea://example.com/uuid/x"):
            with self.subTest(bad=bad):
                with self.assertRaises(reader.UsageError):
                    reader.parse_tei(bad)

    def test_api_urls(self):
        parsed = reader.parse_api_url("https://api2.example.com/mytea/v1.0.0/productRelease/"
                                      + PRODUCT_RELEASE + "/collection/3")
        self.assertEqual(parsed, ("https://api2.example.com/mytea/v1.0.0", "productRelease",
                                  PRODUCT_RELEASE, "3"))
        for bad in ("https://api.example.com/v2.0.0/productRelease/" + PRODUCT_RELEASE,
                    "https://api.example.com/v1.0.0/productRelease/" + PRODUCT_RELEASE + "?x=1",
                    "https://api.example.com/v1.0.0/artifact/" + PRODUCT_RELEASE,
                    "https://api.example.com/v1.0.0/productRelease/NOT-A-UUID"):
            with self.subTest(bad=bad):
                with self.assertRaises(reader.UsageError):
                    reader.parse_api_url(bad)


class LimitTests(ReaderCase):
    def test_an_artifact_over_the_limit_with_a_length(self):
        result = self.run_reader(TEI, "--max-bytes", "1000")
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("over the limit of 1000 bytes", result[2])
        self.assertNoOutput()

    def test_an_artifact_over_the_limit_without_a_length(self):
        self.server.routes[DOWNLOAD] = Reply(200, CBOM, length=False)
        result = self.run_reader(TEI, "--max-bytes", "1000")
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("over the limit of 1000 bytes", result[2])

    def test_a_json_response_over_its_limit(self):
        self.assertExit(self.run_reader(TEI, "--max-json-bytes", "100"), reader.EXIT_POLICY)

    def test_the_limits_can_only_be_lowered(self):
        for option, value in (("--max-bytes", str(16 * 1024 * 1024 + 1)),
                              ("--max-json-bytes", str(4 * 1024 * 1024 + 1)),
                              ("--timeout", "0"), ("--deadline", "100000")):
            with self.subTest(option=option):
                with contextlib.redirect_stderr(io.StringIO()):
                    with self.assertRaises(SystemExit) as cm:
                        reader.main([TEI, "--output", self.out, option, value])
                self.assertEqual(cm.exception.code, 2)

    def test_a_server_that_does_not_answer_in_time(self):
        self.server.routes["/.well-known/tea"] = Reply(200, b"{}", delay=2)
        started = time.monotonic()
        result = self.run_reader(TEI, "--timeout", "0.5")
        self.assertExit(result, reader.EXIT_NETWORK)
        self.assertLess(time.monotonic() - started, 1.9)

    def test_a_slow_trickle_is_cut_by_the_deadline(self):
        self.server.routes[DOWNLOAD] = Reply(200, CBOM, length=False, chunks=(64, 0.1))
        result = self.run_reader(TEI, "--deadline", "1")
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("deadline", result[2])
        self.assertNoOutput()

    def test_the_request_budget(self):
        args = reader.parser().parse_args([TEI, "--output", self.out])
        args.retry_backoff = 0
        fetcher = reader.Fetcher(reader.NetworkPolicy(self.server.origin), max_requests=2,
                                 log=lambda *a: None)
        with self.assertRaises(reader.RunLimit):
            reader.run(args, fetcher, log=lambda *a: None)


class RedirectTests(ReaderCase):
    def test_more_than_three_redirects_are_refused(self):
        self.server.routes[DOWNLOAD] = Reply(302, b"", {"Location": "/r1"})
        for i in (1, 2, 3):
            self.server.routes["/r%d" % i] = Reply(302, b"", {"Location": "/r%d" % (i + 1)})
        self.server.routes["/r4"] = Reply(200, CBOM)
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("more than 3 redirects", result[2])
        self.assertNotIn("/r4", self.server.paths())

    def test_a_redirect_to_a_private_address_is_refused(self):
        self.server.routes[DOWNLOAD] = Reply(302, b"", {"Location": "http://10.0.0.1/blob"})
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("refused http://10.0.0.1/blob", result[2])
        self.assertNoOutput()

    def test_a_redirect_to_another_scheme_is_refused(self):
        self.server.routes[DOWNLOAD] = Reply(302, b"", {
            "Location": self.server.origin.replace("http:", "https:") + "/blob"})
        result = self.run_reader(TEI)
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("the scheme changes", result[2])

    def test_plain_http_needs_the_test_flag(self):
        result = self.run_reader("%s%s/productRelease/%s" % (self.server.origin, API,
                                                             PRODUCT_RELEASE), local=False)
        self.assertExit(result, reader.EXIT_POLICY)
        self.assertIn("only https URLs are fetched", result[2])
        self.assertEqual(self.server.requests, [])

    def test_the_test_flag_takes_a_loopback_origin_only(self):
        for origin in ("http://10.0.0.1:8080", "http://localhost:8080", "https://127.0.0.1:1",
                       "http://127.0.0.1", "http://127.0.0.1:8080/tea"):
            with self.subTest(origin=origin):
                result = self.run_reader(TEI, "--insecure-local-test", origin, local=False)
                self.assertExit(result, reader.EXIT_USAGE)


# ------------------------------------------------- HTTPS, with a fake network

PUBLIC = {"vendor.example.com": ["93.184.215.14"], "tea.vendor.example": ["2606:4700::6810:1"],
          "cdn.vendor.example": ["151.101.1.69"]}


def fake_resolve(table):
    def resolve(host, port, type=0, proto=0):
        if host not in table:
            raise socket.gaierror(socket.EAI_NONAME, "unknown in the test")
        out = []
        for addr in table[host]:
            if ":" in addr:
                out.append((socket.AF_INET6, socket.SOCK_STREAM, 6, "", (addr, port, 0, 0)))
            else:
                out.append((socket.AF_INET, socket.SOCK_STREAM, 6, "", (addr, port)))
        return out
    return resolve


class FakeFetcher(reader.Fetcher):
    """The real Fetcher with the socket exchange replaced by a table of
    answers by (host, path): every policy check still runs."""

    def __init__(self, policy, answers, **kw):
        super().__init__(policy, log=lambda *a: None, **kw)
        self.answers = answers
        self.calls = []

    def _exchange(self, target, addresses, accept, limit):
        self.calls.append((target.scheme, target.host, target.path, addresses))
        status, headers, body = self.answers[(target.host, target.path)]
        msg = email.message.Message()
        for key, value in headers.items():
            msg[key] = value
        return status, msg, None if status in reader.REDIRECTS else body


class HttpsRuleTests(unittest.TestCase):
    def tree(self):
        base = "https://tea.vendor.example"

        def load(name):
            return json.loads(fixture(name).replace("__BASE__", base))
        pr = "%s/productRelease/%s" % (API, PRODUCT_RELEASE)
        cr = "%s/componentRelease/%s" % (API, COMPONENT_RELEASE)
        ok = {"Content-Type": "application/json"}
        well_known = load("well-known.json")
        answers = {
            ("vendor.example.com", "/.well-known/tea"): (200, ok, json.dumps(well_known).encode()),
            ("tea.vendor.example", API + "/discovery?tei=" + urllib.parse.quote(TEI, safe="")):
                (200, ok, json.dumps(load("discovery.json")).encode()),
            ("tea.vendor.example", pr):
                (200, ok, json.dumps(load("product-release.json")).encode()),
            ("tea.vendor.example", cr):
                (200, ok, json.dumps(load("component-release.json")).encode()),
            ("tea.vendor.example", DOWNLOAD + "?mediaType=application%2Fvnd.cyclonedx%2Bjson"):
                (200, {}, CBOM),
        }
        return answers

    def run_https(self, answers, table=None, **kw):
        out = tempfile.mkdtemp(prefix="cph-tea-https-")
        self.addCleanup(lambda: __import__("shutil").rmtree(out, True))
        args = reader.parser().parse_args([TEI, "--output", os.path.join(out, "cbom.json")])
        args.retry_backoff = 0
        policy = reader.NetworkPolicy(resolve=fake_resolve(table or PUBLIC))
        fetcher = FakeFetcher(policy, answers, **kw)
        try:
            code = reader.run(args, fetcher, log=lambda *a: None)
        except reader.ReaderError as exc:
            code = exc
        return code, fetcher, os.path.join(out, "cbom.json")

    def test_the_whole_path_over_https_to_public_addresses(self):
        code, fetcher, out = self.run_https(self.tree())
        self.assertEqual(code, 0)
        self.assertEqual(helpers.read_bytes(out), CBOM)
        self.assertEqual(fetcher.calls[0][:3], ("https", "vendor.example.com", "/.well-known/tea"))
        self.assertTrue(all(c[0] == "https" for c in fetcher.calls))
        self.assertEqual(fetcher.calls[1][3], [(socket.AF_INET6, ("2606:4700::6810:1", 443, 0, 0))])

    def test_a_redirect_to_a_name_with_a_private_address_is_refused_before_connecting(self):
        answers = self.tree()
        key = ("tea.vendor.example", DOWNLOAD + "?mediaType=application%2Fvnd.cyclonedx%2Bjson")
        answers[key] = (302, {"Location": "https://storage.internal.example/blob"}, b"")
        table = dict(PUBLIC, **{"storage.internal.example": ["10.20.30.40"]})
        code, fetcher, out = self.run_https(answers, table)
        self.assertIsInstance(code, reader.PolicyError)
        self.assertIn("resolves to 10.20.30.40, a private address", str(code))
        self.assertNotIn("storage.internal.example", [c[1] for c in fetcher.calls])
        self.assertFalse(os.path.exists(out))

    def test_one_private_address_among_public_ones_is_enough_to_refuse(self):
        table = dict(PUBLIC, **{"vendor.example.com": ["93.184.215.14", "169.254.169.254"]})
        code, fetcher, _out = self.run_https(self.tree(), table)
        self.assertIsInstance(code, reader.PolicyError)
        self.assertIn("169.254.169.254", str(code))
        self.assertEqual(fetcher.calls, [])

    def test_an_external_url_on_a_private_address_is_refused(self):
        answers = self.tree()
        key = ("tea.vendor.example", "%s/componentRelease/%s" % (API, COMPONENT_RELEASE))
        doc = json.loads(answers[key][2])
        doc["latestCollection"]["artifacts"][1]["formats"][0]["url"] = "https://[fd00:ec2::254]/x"
        answers[key] = (200, answers[key][1], json.dumps(doc).encode())
        code, fetcher, _out = self.run_https(answers)
        self.assertIsInstance(code, reader.PolicyError)
        self.assertIn("cloud metadata", str(code))

    def test_a_redirect_to_http_is_refused(self):
        answers = self.tree()
        key = ("tea.vendor.example", DOWNLOAD + "?mediaType=application%2Fvnd.cyclonedx%2Bjson")
        answers[key] = (301, {"Location": "http://cdn.vendor.example/blob"}, b"")
        code, fetcher, _out = self.run_https(answers)
        self.assertIsInstance(code, reader.PolicyError)
        self.assertIn("the scheme changes", str(code))
        self.assertNotIn("cdn.vendor.example", [c[1] for c in fetcher.calls])

    def test_an_http_base_learned_from_discovery_is_refused(self):
        answers = self.tree()
        key = ("vendor.example.com", "/.well-known/tea")
        doc = json.loads(answers[key][2])
        for e in doc["endpoints"]:
            e["url"] = e["url"].replace("https:", "http:")
        answers[key] = (200, answers[key][1], json.dumps(doc).encode())
        code, fetcher, _out = self.run_https(answers)
        self.assertIsInstance(code, reader.NetworkError)
        self.assertIn("only https URLs are fetched", str(code))
        self.assertEqual(len(fetcher.calls), 1)

    def test_addresses_that_are_not_public(self):
        for addr in ("10.0.0.1", "172.16.0.1", "192.168.1.1", "127.0.0.1", "127.255.0.1",
                     "0.0.0.0", "169.254.169.254", "100.64.0.1", "100.100.100.200",
                     "168.63.129.16", "192.0.0.192", "192.0.2.1", "198.18.0.1", "224.0.0.1",
                     "239.255.255.250", "240.0.0.1", "255.255.255.255", "::", "::1",
                     "fe80::1", "fc00::1", "fd00:ec2::254", "fec0::1", "ff02::1", "ff0e::1",
                     "::ffff:10.0.0.1", "::ffff:127.0.0.1", "64:ff9b::a00:1", "64:ff9b::7f00:1",
                     "2001:db8::1", "2002:a00:1::", "2001::1", "100::1"):
            with self.subTest(addr=addr):
                self.assertIsNotNone(reader.not_public(ipaddress.ip_address(addr)))
        for addr in ("93.184.215.14", "8.8.8.8", "2606:4700:4700::1111", "::ffff:8.8.8.8",
                     "64:ff9b::808:808"):
            with self.subTest(addr=addr):
                self.assertIsNone(reader.not_public(ipaddress.ip_address(addr)))

    def test_numeric_and_local_host_names_with_the_real_resolver(self):
        policy = reader.NetworkPolicy()
        # Each of these is numeric or in /etc/hosts: no DNS query is sent.
        for url in ("https://127.0.0.1/", "https://2130706433/", "https://0x7f.1/",
                    "https://127.1/", "https://[::1]/", "https://[::ffff:127.0.0.1]/",
                    "https://localhost/", "https://169.254.169.254/latest/meta-data/"):
            with self.subTest(url=url):
                target = policy.check(url)
                with self.assertRaises(reader.PolicyError):
                    policy.addresses(target.host, target.port)

    def test_urls_that_are_refused_outright(self):
        policy = reader.NetworkPolicy()
        for url in ("http://tea.vendor.example/", "ftp://tea.vendor.example/",
                    "https://user:pass@tea.vendor.example/", "https://tea.vendor.example\t/",
                    "https://tea.vendor.example/\r\nX-Injected: 1", "https://téa.example/",
                    "https://tea_vendor.example/", "https://tea.vendor.example:99999/",
                    "file:///etc/passwd", "//tea.vendor.example/"):
            with self.subTest(url=url):
                with self.assertRaises(reader.PolicyError):
                    policy.check(url)

    def test_the_tls_context_verifies_the_server(self):
        context = reader.tls_context()
        self.assertEqual(context.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(context.check_hostname)
        self.assertGreaterEqual(context.minimum_version, ssl.TLSVersion.TLSv1_2)

    def test_the_connection_goes_to_the_checked_address(self):
        srv = TeaServer()
        self.addCleanup(srv.stop)
        srv.routes["/x"] = Reply(200, b"ok")
        port = srv.httpd.server_address[1]
        # The name does not resolve; the connection must not try.
        with mock.patch.object(socket, "getaddrinfo", side_effect=AssertionError("resolved")):
            conn = reader.PinnedHTTPConnection("tea.invalid", port, socket.AF_INET,
                                               ("127.0.0.1", port), 5)
            conn.request("GET", "/x")
            self.assertEqual(conn.getresponse().read(), b"ok")
            conn.close()
        self.assertEqual(srv.requests[0][2]["Host"], "tea.invalid:%d" % port)


# ---------------------------------------- the service stays apart from it

class SeparationTests(unittest.TestCase):
    def test_the_service_does_not_import_the_reader(self):
        host_dir = os.path.join(helpers.REPO, "host")
        for name in sorted(os.listdir(host_dir)):
            if not name.endswith(".py"):
                continue
            with self.subTest(name):
                tree = ast.parse(helpers.read_text(os.path.join(host_dir, name)))
                for node in ast.walk(tree):
                    if isinstance(node, ast.Import):
                        names = [a.name for a in node.names]
                    elif isinstance(node, ast.ImportFrom):
                        names = [node.module or ""]
                    else:
                        continue
                    for n in names:
                        self.assertFalse(n == "tea" or n.startswith("tea."), n)

    def test_loading_the_service_loads_no_reader_module(self):
        code = ("import sys; sys.path.insert(0, %r)\n"
                "import host.server, host.tools, host.users, host.history, host.sessions, "
                "host.config, host.confine\n"
                "print(sorted(m for m in sys.modules if m == 'tea' or m.startswith('tea.')))"
                % helpers.REPO)
        proc = subprocess.run([sys.executable, "-I", "-B", "-c", code], capture_output=True,
                              text=True, timeout=60, check=True)
        self.assertEqual(proc.stdout.strip(), "[]")

    def test_the_image_does_not_carry_the_reader(self):
        ignore = helpers.read_text(os.path.join(helpers.REPO, ".dockerignore")).split()
        self.assertEqual(ignore[0], "*")
        self.assertFalse([line for line in ignore if line.startswith("!") and "tea" in line])
        dockerfile = helpers.read_text(os.path.join(helpers.REPO, "Dockerfile"))
        self.assertNotIn("tea/", dockerfile)

    def test_the_reader_uses_the_standard_library_and_evaluates_nothing(self):
        tree = ast.parse(helpers.read_text(os.path.join(helpers.REPO, "tea", "reader.py")))
        allowed = {"argparse", "hashlib", "http.client", "ipaddress", "json", "os", "re",
                   "socket", "ssl", "sys", "tempfile", "time", "urllib.parse", "collections"}
        imported = set()
        for node in ast.walk(tree):
            if isinstance(node, ast.Import):
                imported.update(a.name for a in node.names)
            elif isinstance(node, ast.ImportFrom):
                imported.add(node.module)
            elif isinstance(node, ast.Call) and isinstance(node.func, ast.Name):
                self.assertNotIn(node.func.id, ("eval", "exec", "compile", "__import__"))
            elif isinstance(node, ast.Attribute):
                self.assertNotIn(node.attr, ("system", "popen", "loads_pickle", "literal_eval"))
        self.assertLessEqual(imported, allowed)
        self.assertTrue(all(m in sys.stdlib_module_names for m in
                            {i.split(".")[0] for i in imported}))

    def test_the_cyclonedx_versions_are_those_the_service_reads(self):
        self.assertEqual(reader.SERVICE_SPEC_VERSIONS, service.SPEC_VERSIONS)

    def test_the_docs_name_the_pinned_tea_commit(self):
        self.assertRegex(reader.TEA_COMMIT, r"^[0-9a-f]{40}$")
        for name in ("README.md", "SECURITY.md", "NOTICE",
                     os.path.join("tests", "fixtures", "README.md")):
            with self.subTest(name):
                self.assertIn(reader.TEA_COMMIT,
                              helpers.read_text(os.path.join(helpers.REPO, name)))


if __name__ == "__main__":
    unittest.main()
