#!/usr/bin/env python3
"""Fetch your own CBOM from your own Transparency Exchange API (TEA) endpoint.

    python3 -I tea/reader.py <TEI or TEA URL> --output cbom.json
    python3 -I tea/reader.py <TEI or TEA URL> --list

A prototype command for your own machine. It is not part of the web service:
the service in host/ fetches nothing, does not import this file, and its
image does not contain it. You run this, check what it printed, and upload
the file it wrote on the service's page.

The specification
-----------------
TEA is a beta specification of Ecma TC54-TG1 (the OWASP CycloneDX project).
This reader follows CycloneDX/transparency-exchange-api at commit TEA_COMMIT
below (main, 10 November 2026): spec/openapi.yaml (OpenAPI 3.1, `info.version:
1.0.0`, SHA-256 TEA_SPEC_SHA256), discovery/readme.md and
discovery/tea-well-known.schema.json, tei-types/, tea-product/,
tea-component/ and tea-collection/ there. The latest tag, 0.1.0-beta.1 (22 May
2025), is 481 commits older and has a different API (no /discovery, /v1 base
paths, /release/{uuid}/collection); a server built to that tag does not work
with this reader. The README at TEA_COMMIT calls the standard "Beta 2" while
the OpenAPI document calls its version 1.0.0; the reader speaks 1.0.0 only.

What it does
------------
1. Input. One of:
   - a TEI, `tei://<domain-name>/<type>/<unique-identifier>` (discovery/readme.md,
     "TEI syntax"). The syntax is checked; the TEI is otherwise used exactly as
     given, as the spec requires ("shall not rewrite it"). The type is not
     checked against the registry in tei-types/: the registry may grow, and the
     server resolves the identifier.
   - a TEA URL of a product release, component release or collection:
     <API base>/v1.0.0/productRelease/{uuid}, .../componentRelease/{uuid}, or
     either followed by /collection/latest or /collection/{version}. A product
     or component URL (/product/{uuid}, /component/{uuid}) lists that object's
     releases (first page) and stops: the spec does not define which release
     is "the latest" for a client to pick (createdDate, releaseDate and
     version are all sort fields), so you choose one.
2. Discovery (TEI only, discovery/readme.md "Connecting to the API"):
   GET https://<domain-name>/.well-known/tea, checked against
   tea-well-known.schema.json; pick the endpoints that offer 1.0.0, by version
   and then `priority` (absent = 1); GET <url>/v1.0.0/discovery?tei=<TEI>; use
   the first `discovery-info` (array order is priority) and pick its
   `servers[]` entry by the same rules. Failover: a failed attempt (DNS, TLS,
   5xx, a 404 that is not a TEA error response, unusable or non-conforming
   JSON) moves to the next compatible well-known endpoint, with exponential
   backoff, at most MAX_DISCOVERY_ATTEMPTS attempts in both stages together. A
   TEA error 404 (`error`, typically OBJECT_UNKNOWN), 401 and 403 stop
   discovery there, as the spec says.
3. The release. A product release is read with GET /productRelease/{uuid}
   (the release with its `latestCollection`). Its component references that
   pin a release (`components[].release`) are read with GET
   /componentRelease/{uuid}, also with their latest collections. References
   without a release UUID are skipped: the spec says they do not select a
   component release (api-flow/consumer.md). A component release is read with
   GET /componentRelease/{uuid}; a collection URL is read as it is.
4. The artifact. TEA has no CBOM artifact type and no CBOM media type: a CBOM
   is a `BOM` (artifact-type), and README.md lists CBOM among the xBOMs. The
   service reads CycloneDX JSON, so the candidates are artifacts of type BOM
   with a format whose media type is application/vnd.cyclonedx+json (type and
   subtype compared case-insensitively, as the spec says for `mediaType`;
   parameters such as `version=1.6` are kept as published). Whether a BOM is a
   CBOM can only be seen in the document, so after the download the reader
   checks that it is CycloneDX 1.6, 1.7 or 2.0 (what the service reads) with at
   least one component of type `cryptographic-asset`. With more than one
   candidate it lists them and stops; choose one with --artifact (and
   --media-type when an artifact has two CycloneDX JSON formats).
5. The download. A format with `url` is fetched from that URL; one without is
   fetched from <API base>/artifact/{uuid}/{version}/download?mediaType=...
   (a 302 from there is followed). The reader asks for `Accept-Encoding:
   identity` and refuses a response with another content coding: the
   checksums are over the bytes before HTTP content coding, and this prototype
   does not decode. Every checksum of the format whose algorithm Python's
   standard library has (all of `checksum-type` but BLAKE3) must match, and at
   least one of them must be other than SHA-1; otherwise the download is
   refused (no checksum: unless --allow-no-checksum). A format with `url` and
   no checksums does not conform (the schema's dependentRequired), and is
   treated the same.
6. The file is written to --output (not over an existing file unless
   --force), mode 0600. The file name never comes from the server.

What it does not do (yet)
-------------------------
- Authentication. A 401 stops the run (exit 11): the reader does not obtain a
  TEA access token from /token and handles no credentials.
- Product and component listing beyond the first page, /products,
  /productReleases, /components and /componentReleases queries, discovery by
  PURL, CLE, signatures (`signatureUrl`, /signature/download), conditional
  requests, caching of discovery documents, HTTPS/SVCB records, proxies.
- Failover for requests after discovery: the spec defines failover for the
  discovery stages only; later requests go to the one API base chosen.

Where the specification leaves it open (what this reader does instead)
------------------------------------------------------------------------
- No CBOM artifact type or media type (above): BOM + CycloneDX JSON, then
  the document is checked for cryptographic assets.
- Which release of a product or component is "the latest": not defined for
  a client; a product or component URL lists the releases and stops.
- Which version a client of 1.0.0 may also use (1.0.1? 1.1.0?): not said;
  exactly 1.0.0, build metadata ignored. The README calls the standard "Beta
  2", the OpenAPI document calls its version 1.0.0.
- How the TEI is encoded in /discovery?tei=: openapi.yaml's examples
  percent-encode every "/" (tei%3A%2F%2F...), discovery/readme.md's keep
  them (tei%3A//...). Both decode to the same value after the one decoding
  step servers apply; this reader encodes every reserved character.
- Whether every published checksum must match, and whether SHA-1 alone is
  enough: not said; all that can be computed must match, and one other than
  SHA-1 is required.
- How many redirects a client follows: not said (only that targets use
  HTTPS); at most MAX_REDIRECTS.
- Whether an http base URL learned from discovery is a failed attempt or ends
  discovery: the spec says the client "shall reject" it; here it is a failed
  attempt, and the next endpoint is tried.
- An artifact with two CycloneDX JSON formats (media types differing in a
  parameter): the order of `formats` "has no significance", so the reader
  does not pick one; --media-type does.
- That `latestCollection` of /productRelease/{uuid} is the collection
  /productRelease/{uuid}/collection/latest returns is assumed (both are "the
  latest collection" in openapi.yaml).

Network rules (see SECURITY.md)
-------------------------------
- HTTPS only, with the certificate and host name verified (ssl's default
  context, TLS 1.2 or later); plain http only with --insecure-local-test
  http://127.0.0.1:<port>, which then allows that origin and nothing else.
- Every address a host name resolves to must be public: a host that resolves
  to any private, loopback, link-local, multicast, reserved, unspecified or
  otherwise non-global address, or to a cloud metadata address, is refused
  before any connection. The connection goes to an address checked this way,
  not to the name resolved again.
- At most MAX_REDIRECTS redirects, each to the same scheme, each target
  checked like the first URL. No proxy settings are read.
- Limits: the artifact (default and maximum 16 MiB), each JSON response
  (default and maximum 4 MiB), a timeout for each connect and read, a
  deadline for the whole run, and at most MAX_REQUESTS requests.
- Fetched content is parsed as JSON (duplicate keys and NaN/Infinity refused
  in TEA responses) or hashed; it is never executed or evaluated. Text from
  the server is printed with control characters escaped.

Exit codes: 0 done; 2 usage; 3 network or HTTP failure; 4 refused by the
network rules or a limit; 5 a response that is not usable or does not
conform; 6 not found (TEA error 404, no CBOM candidate); 7 a choice is needed
(several candidates, or a product or component URL); 8 checksum mismatch or
no usable checksum; 9 the document is not a CBOM the service reads; 10 the
output file; 11 authentication or authorization required.
"""

import argparse
import hashlib
import http.client
import ipaddress
import json
import os
import re
import socket
import ssl
import sys
import tempfile
import time
import urllib.parse
from collections import namedtuple

# The TEA specification this reader follows.
TEA_REPO = "CycloneDX/transparency-exchange-api"
TEA_COMMIT = "a338cc06a630fae7ce68538ddb1f52f30f0d722c"
TEA_COMMIT_DATE = "2026-11-10"
# SHA-256 of spec/openapi.yaml at TEA_COMMIT.
TEA_SPEC_SHA256 = "7144b2ac51896439c410148f5a8542bc0fe175ea8eb6acd6def192ab1cfefb68"
# The TEA API versions this reader speaks (openapi.yaml `info.version`). The
# spec does not say whether a client of 1.0.0 may use another patch or minor
# version, so only 1.0.0 is taken (build metadata ignored, SemVer 2.0.0 §10).
SUPPORTED_VERSIONS = ("1.0.0",)

CYCLONEDX_JSON = "application/vnd.cyclonedx+json"
# What the service reads (host/server.py SPEC_VERSIONS; a test keeps the two
# the same, without the service importing this file).
SERVICE_SPEC_VERSIONS = ("1.6", "1.7", "2.0")

MIB = 1024 * 1024
MAX_ARTIFACT_BYTES = 16 * MIB
MAX_JSON_BYTES = 4 * MIB
MAX_REDIRECTS = 3
MAX_REQUESTS = 64
MAX_COMPONENT_RELEASES = 32
MAX_DISCOVERY_ATTEMPTS = 4
DEFAULT_TIMEOUT = 20.0
DEFAULT_DEADLINE = 300.0
DEFAULT_BACKOFF = 0.5
REDIRECTS = (301, 302, 303, 307, 308)
USER_AGENT = "cbom-profile-host-tea-reader/0.1 (prototype; TEA %s)" % TEA_COMMIT[:12]

EXIT_OK = 0
EXIT_USAGE = 2
EXIT_NETWORK = 3
EXIT_POLICY = 4
EXIT_RESPONSE = 5
EXIT_NOT_FOUND = 6
EXIT_CHOOSE = 7
EXIT_CHECKSUM = 8
EXIT_NOT_CBOM = 9
EXIT_OUTPUT = 10
EXIT_AUTH = 11


class ReaderError(Exception):
    code = EXIT_RESPONSE


class UsageError(ReaderError):
    code = EXIT_USAGE


class NetworkError(ReaderError):
    """A connection, TLS, timeout or HTTP status failure."""
    code = EXIT_NETWORK


class PolicyError(ReaderError):
    """Refused by the reader's network rules or a size limit."""
    code = EXIT_POLICY


class RunLimit(ReaderError):
    """The run's deadline or request budget is used up (not a failover case)."""
    code = EXIT_POLICY


class ResponseError(ReaderError):
    """A response that is not usable JSON or does not conform to the spec."""
    code = EXIT_RESPONSE


class NotFound(ReaderError):
    code = EXIT_NOT_FOUND


class ChoiceNeeded(ReaderError):
    code = EXIT_CHOOSE


class ChecksumError(ReaderError):
    code = EXIT_CHECKSUM


class NotACbom(ReaderError):
    code = EXIT_NOT_CBOM


class OutputError(ReaderError):
    code = EXIT_OUTPUT


class AuthRequired(ReaderError):
    code = EXIT_AUTH


# ------------------------------------------------------------------ text

def safe(value, limit=300):
    """Text from the network, printable: control and non-ASCII characters
    escaped, and cut to `limit` characters."""
    text = value if isinstance(value, str) else repr(value)
    out = []
    for ch in text[:limit]:
        if " " <= ch <= "~":
            out.append(ch)
        else:
            out.append(ch.encode("unicode_escape").decode("ascii"))
    return "".join(out) + ("..." if len(text) > limit else "")


def _printable_ascii(text):
    return isinstance(text, str) and text.isascii() and all(" " < c < "\x7f" for c in text)


# ------------------------------------------------------------------ JSON

class _Strict(ValueError):
    pass


def _unique_keys(pairs):
    seen = set()
    for key, _value in pairs:
        if key in seen:
            raise _Strict("the key %s appears twice in one object" % safe(json.dumps(key), 80))
        seen.add(key)
    return dict(pairs)


def _no_constant(name):
    raise _Strict("%s is not JSON" % name)


def parse_json(raw, what):
    """A TEA response body as JSON, strictly: UTF-8, no repeated key in an
    object, no NaN or Infinity. The size was limited when it was read."""
    try:
        return json.loads(raw.decode("utf-8"), object_pairs_hook=_unique_keys,
                          parse_constant=_no_constant)
    except _Strict as exc:
        raise ResponseError("%s: %s" % (what, exc)) from None
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise ResponseError("%s: not JSON in UTF-8" % what) from None


UUID_RE = re.compile(r"[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}")
# openapi.yaml, server-info.rootUrl, and tea-well-known.schema.json, endpoint.url.
BASE_URL_RE = re.compile(r"https?://[^/?#@]+(/[^?#\s]*[^/?#\s])?")
# SemVer 2.0.0, as in openapi.yaml server-info.versions (ASCII digits only).
SEMVER = (r"(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)"
          r"(?:-((?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*)"
          r"(?:\.(?:0|[1-9][0-9]*|[0-9]*[a-zA-Z-][0-9a-zA-Z-]*))*))?"
          r"(?:\+([0-9a-zA-Z-]+(?:\.[0-9a-zA-Z-]+)*))?")
SEMVER_RE = re.compile(SEMVER)
ARTIFACT_TYPES = ("ATTESTATION", "BOM", "BUILD_META", "CERTIFICATION", "FORMULATION", "LICENSE",
                  "RELEASE_NOTES", "SECURITY_TXT", "THREAT_MODEL", "VULNERABILITIES", "OTHER")
BELONGS_TO = ("COMPONENT_RELEASE", "PRODUCT_RELEASE")


def _need(obj, key, kinds, what, required=True):
    if not isinstance(obj, dict):
        raise ResponseError("%s: not a JSON object" % what)
    if key not in obj:
        if required:
            raise ResponseError("%s: no %s" % (what, key))
        return None
    value = obj[key]
    ok = {
        "str": isinstance(value, str),
        "int": isinstance(value, int) and not isinstance(value, bool),
        "num": isinstance(value, (int, float)) and not isinstance(value, bool),
        "list": isinstance(value, list),
        "dict": isinstance(value, dict),
        "bool": isinstance(value, bool),
    }[kinds]
    if not ok:
        raise ResponseError("%s: %s is not a %s" % (what, key, {"str": "string", "int": "integer",
                            "num": "number", "list": "list", "dict": "JSON object",
                            "bool": "boolean"}[kinds]))
    return value


def _uuid(obj, key, what, required=True):
    value = _need(obj, key, "str", what, required)
    if value is not None and not UUID_RE.fullmatch(value):
        raise ResponseError("%s: %s is not a lowercase UUID: %s" % (what, key, safe(value, 60)))
    return value


def _only(obj, keys, what):
    extra = sorted(set(obj) - set(keys))
    if extra:
        # These objects have additionalProperties: false in the pinned schema.
        raise ResponseError("%s: properties the schema does not allow: %s"
                            % (what, safe(", ".join(extra), 120)))


def _endpoints(entries, url_key, what):
    """Check `.well-known/tea` endpoints or discovery `servers[]` (the two
    schemas differ only in the name of the URL property)."""
    if not isinstance(entries, list) or not entries:
        raise ResponseError("%s: not a non-empty list" % what)
    for i, entry in enumerate(entries):
        w = "%s[%d]" % (what, i)
        if not isinstance(entry, dict):
            raise ResponseError("%s: not a JSON object" % w)
        _only(entry, (url_key, "versions", "priority"), w)
        url = _need(entry, url_key, "str", w)
        if not BASE_URL_RE.fullmatch(url):
            raise ResponseError("%s: %s is not an API base URL: %s" % (w, url_key, safe(url, 120)))
        versions = _need(entry, "versions", "list", w)
        if not versions or not all(isinstance(v, str) and SEMVER_RE.fullmatch(v) for v in versions):
            raise ResponseError("%s: versions is not a non-empty list of SemVer strings" % w)
        priority = _need(entry, "priority", "num", w, required=False)
        if priority is not None and not 0 <= priority <= 1:
            raise ResponseError("%s: priority is not between 0 and 1" % w)


def check_well_known(doc):
    what = ".well-known/tea"
    if not isinstance(doc, dict):
        raise ResponseError("%s: not a JSON object" % what)
    _only(doc, ("schemaVersion", "endpoints"), what)
    if _need(doc, "schemaVersion", "int", what) != 1:
        raise ResponseError("%s: schemaVersion is not 1" % what)
    _endpoints(_need(doc, "endpoints", "list", what), "url", what + " endpoints")


def check_discovery(doc, what):
    if not isinstance(doc, list) or not doc:
        raise ResponseError("%s: not a non-empty JSON array" % what)
    for i, info in enumerate(doc):
        w = "%s[%d]" % (what, i)
        if not isinstance(info, dict):
            raise ResponseError("%s: not a JSON object" % w)
        _only(info, ("productReleaseUuid", "servers"), w)
        _uuid(info, "productReleaseUuid", w)
        _endpoints(_need(info, "servers", "list", w), "rootUrl", w + ".servers")


def check_collection(coll, what, belongs_to=None, uuid=None):
    _uuid(coll, "uuid", what)
    if _need(coll, "version", "int", what) < 1:
        raise ResponseError("%s: version is below 1" % what)
    _need(coll, "createdDate", "str", what)
    owner = _need(coll, "belongsTo", "str", what)
    if owner not in BELONGS_TO:
        raise ResponseError("%s: belongsTo is not one of %s" % (what, ", ".join(BELONGS_TO)))
    if belongs_to and owner != belongs_to:
        raise ResponseError("%s: belongsTo is %s, not %s" % (what, owner, belongs_to))
    # "A TEA Collection shall use the same UUID as its parent Product Release
    # or Component Release" (openapi.yaml, collection.uuid).
    if uuid and coll["uuid"] != uuid:
        raise ResponseError("%s: its uuid %s is not that of its release, %s"
                            % (what, coll["uuid"], uuid))
    _need(_need(coll, "updateReason", "dict", what), "type", "str", what + ".updateReason")
    for i, art in enumerate(_need(coll, "artifacts", "list", what)):
        w = "%s.artifacts[%d]" % (what, i)
        _uuid(art, "uuid", w)
        if _need(art, "version", "int", w) < 1:
            raise ResponseError("%s: version is below 1" % w)
        _need(art, "type", "str", w)
        _need(art, "createdDate", "str", w)
        _need(art, "name", "str", w, required=False)
        formats = _need(art, "formats", "list", w)
        if not formats:
            raise ResponseError("%s: formats is empty" % w)
        for j, fmt in enumerate(formats):
            fw = "%s.formats[%d]" % (w, j)
            _need(fmt, "mediaType", "str", fw)
            _need(fmt, "url", "str", fw, required=False)
            _need(fmt, "checksums", "list", fw, required=False)
    return coll


def check_release(doc, kind, uuid, what):
    """A product-release-with-collection or component-release-with-collection."""
    _uuid(doc, "uuid", what)
    if doc["uuid"] != uuid:
        raise ResponseError("%s: the server answered with release %s" % (what, doc["uuid"]))
    _need(doc, "version", "str", what)
    _need(doc, "createdDate", "str", what)
    if kind == "productRelease":
        _uuid(doc, "product", what)
        for i, ref in enumerate(_need(doc, "components", "list", what)):
            _uuid(ref, "uuid", "%s.components[%d]" % (what, i))
            _uuid(ref, "release", "%s.components[%d]" % (what, i), required=False)
        belongs = "PRODUCT_RELEASE"
    else:
        _uuid(doc, "component", what)
        belongs = "COMPONENT_RELEASE"
    check_collection(_need(doc, "latestCollection", "dict", what), what + ".latestCollection",
                     belongs, uuid)
    return doc


# ---------------------------------------------------------------- SemVer

def _semver_key(version):
    """SemVer 2.0.0 precedence (§11), build metadata ignored (§10)."""
    m = SEMVER_RE.fullmatch(version)
    major, minor, patch, pre = int(m.group(1)), int(m.group(2)), int(m.group(3)), m.group(4)
    if pre is None:
        return (major, minor, patch, 1, ())
    ids = tuple((0, int(p), "") if p.isdigit() else (1, 0, p) for p in pre.split("."))
    return (major, minor, patch, 0, ids)


def _without_build(version):
    return version.split("+", 1)[0]


def choose_bases(entries, url_key):
    """The API bases (url + /v + version) of the entries that offer a version
    this reader speaks, best first: highest mutually supported version, then
    highest `priority` (absent: 1), then the order given."""
    ranked = []
    for index, entry in enumerate(entries):
        offered = [v for v in entry["versions"] if _without_build(v) in SUPPORTED_VERSIONS]
        if not offered:
            continue
        # With several build-metadata spellings of the best version, the spec
        # lets the client take any; this takes the first listed.
        best = max(offered, key=_semver_key)
        best = next(v for v in offered if _semver_key(v) == _semver_key(best))
        priority = entry.get("priority", 1)
        ranked.append((_semver_key(best), priority, -index, entry[url_key] + "/v" + best))
    ranked.sort(reverse=True)
    return [r[3] for r in ranked]


# -------------------------------------------------------------- addresses

NAT64 = ipaddress.ip_network("64:ff9b::/96")
# Cloud platform endpoints a server-side request could reach. All but one are
# also caught by the class checks below; 168.63.129.16 (Azure's platform
# address) is a global address, so it is named here.
METADATA = frozenset(ipaddress.ip_address(a) for a in (
    "169.254.169.254", "169.254.170.2", "168.63.129.16", "100.100.100.200", "192.0.0.192",
    "fd00:ec2::254", "fd00:ec2::23"))


def not_public(ip):
    """Why the address is not one the reader connects to, or None."""
    if ip.version == 6:
        if ip.ipv4_mapped is not None:
            why = not_public(ip.ipv4_mapped)
            return why and "an IPv4-mapped address of " + why
        if ip in NAT64:
            embedded = ipaddress.IPv4Address(int(ip) & 0xFFFFFFFF)
            why = not_public(embedded)
            return why and "a NAT64 address of " + why
        if ip.is_site_local:
            return "a site-local address"
    if ip in METADATA:
        return "a cloud metadata address"
    checks = (("loopback", ip.is_loopback), ("unspecified", ip.is_unspecified),
              ("link-local", ip.is_link_local), ("multicast", ip.is_multicast),
              ("private", ip.is_private), ("reserved", ip.is_reserved))
    for name, hit in checks:
        if hit:
            return "a %s address" % name
    if not ip.is_global:
        return "not a globally routable address"
    return None


LABEL = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?\Z")


def _host_name(text):
    return len(text) <= 253 and all(map(LABEL.match, text.split(".")))


Target = namedtuple("Target", "scheme host port path")


def _ip_literal(host):
    try:
        return ipaddress.ip_address(host)
    except ValueError:
        return None


class NetworkPolicy:
    """Which URLs the reader fetches and which addresses it connects to.

    By default: https URLs whose host resolves only to public addresses. With
    local_origin ("http://127.0.0.1:<port>", for the tests): that origin and
    nothing else. The spec allows plain http only for a base explicitly
    configured for local testing, never for one learned from discovery
    (discovery/readme.md, "TLS Encryption"); here the one allowed origin is a
    loopback address, so no base learned from a remote server can match it."""

    def __init__(self, local_origin=None, resolve=socket.getaddrinfo):
        self.resolve = resolve
        self.local_origin = None
        if local_origin is not None:
            m = re.fullmatch(r"http://127\.0\.0\.1:([0-9]{1,5})", local_origin)
            if not m or not 0 < int(m.group(1)) < 65536:
                raise UsageError("--insecure-local-test takes http://127.0.0.1:<port>")
            self.local_origin = local_origin
            self.local_port = int(m.group(1))

    def well_known_url(self, domain):
        if self.local_origin:
            return self.local_origin + "/.well-known/tea"
        return "https://%s/.well-known/tea" % domain.lower()

    def check(self, url, scheme=None):
        """The Target of a URL the reader may fetch, or PolicyError."""
        if not isinstance(url, str) or not _printable_ascii(url) or len(url) > 8192:
            raise PolicyError("not a URL the reader fetches: %s" % safe(url, 120))
        try:
            parts = urllib.parse.urlsplit(url)
            port = parts.port
        except ValueError:
            raise PolicyError("not a URL the reader fetches: %s" % safe(url, 120)) from None
        if scheme is not None and parts.scheme != scheme:
            raise PolicyError("a redirect from %s to %s is refused: the scheme changes"
                              % (scheme, safe(url, 120)))
        if self.local_origin:
            if parts.scheme != "http" or parts.netloc != self.local_origin[len("http://"):]:
                raise PolicyError("--insecure-local-test allows %s only; refused %s"
                                  % (self.local_origin, safe(url, 120)))
        elif parts.scheme != "https":
            raise PolicyError("only https URLs are fetched; refused %s" % safe(url, 120))
        if "@" in parts.netloc:
            raise PolicyError("a URL with user information is refused: %s" % safe(url, 120))
        host = parts.hostname or ""
        if not (_ip_literal(host) or _host_name(host)):
            raise PolicyError("not a host name the reader connects to: %s" % safe(host, 120))
        path = parts.path or "/"
        if parts.query:
            path += "?" + parts.query
        return Target(parts.scheme, host, port or (443 if parts.scheme == "https" else 80), path)

    def addresses(self, host, port):
        """The addresses to connect to, every one of them checked."""
        if self.local_origin:
            # check() has already required the host to be 127.0.0.1.
            return [(socket.AF_INET, ("127.0.0.1", port))]
        literal = _ip_literal(host)
        if literal is not None:
            # An address in the URL itself: checked as it is, nothing resolved.
            infos = [(socket.AF_INET6 if literal.version == 6 else socket.AF_INET, None, None,
                      None, (host, port, 0, 0) if literal.version == 6 else (host, port))]
        else:
            try:
                infos = self.resolve(host, port, type=socket.SOCK_STREAM,
                                     proto=socket.IPPROTO_TCP)
            except (OSError, UnicodeError) as exc:
                raise NetworkError("%s: the name could not be resolved (%s)"
                                   % (host, exc)) from None
        out = []
        for family, _type, _proto, _canon, sockaddr in infos:
            if family not in (socket.AF_INET, socket.AF_INET6):
                continue
            ip = ipaddress.ip_address(sockaddr[0].split("%", 1)[0])
            why = not_public(ip)
            if why:
                raise PolicyError("%s resolves to %s, %s: refused (the reader connects to public "
                                  "addresses only, and checks every address a name resolves to)"
                                  % (host, ip, why))
            if (family, sockaddr) not in out:
                out.append((family, sockaddr))
        if not out:
            raise NetworkError("%s: the name resolved to no address" % host)
        return out


# ------------------------------------------------------------------- HTTP

class _Pinned:
    """Connect to the address that was checked, not to the name resolved
    again (http.client's own connect() resolves the host)."""

    def _open_socket(self):
        sock = socket.socket(self._family, socket.SOCK_STREAM)
        try:
            sock.settimeout(self.timeout)
            sock.connect(self._sockaddr)
        except BaseException:
            sock.close()
            raise
        return sock


class PinnedHTTPSConnection(_Pinned, http.client.HTTPSConnection):
    def __init__(self, host, port, family, sockaddr, timeout, context):
        super().__init__(host, port, timeout=timeout, context=context)
        self._family, self._sockaddr = family, sockaddr

    def connect(self):
        sock = self._open_socket()
        try:
            # The certificate is checked against the host name of the URL
            # (check_hostname, RFC 9525's identity check), sent as SNI.
            self.sock = self._context.wrap_socket(sock, server_hostname=self.host)
        except BaseException:
            sock.close()
            raise


class PinnedHTTPConnection(_Pinned, http.client.HTTPConnection):
    """Plain HTTP, for --insecure-local-test only."""

    def __init__(self, host, port, family, sockaddr, timeout):
        super().__init__(host, port, timeout=timeout)
        self._family, self._sockaddr = family, sockaddr

    def connect(self):
        self.sock = self._open_socket()


def tls_context():
    context = ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


Response = namedtuple("Response", "url status headers body")


class Fetcher:
    """GET with the network rules, limits and the run's budget."""

    def __init__(self, policy, timeout=DEFAULT_TIMEOUT, deadline=DEFAULT_DEADLINE,
                 max_bytes=MAX_ARTIFACT_BYTES, max_json_bytes=MAX_JSON_BYTES,
                 max_requests=MAX_REQUESTS, log=print):
        self.policy = policy
        self.timeout = timeout
        self.deadline = deadline
        self.ends = time.monotonic() + deadline
        self.max_bytes = max_bytes
        self.max_json_bytes = max_json_bytes
        self.max_requests = max_requests
        self.requests = 0
        self.context = tls_context()
        self.log = log

    def _budget(self):
        if time.monotonic() > self.ends:
            raise RunLimit("the run took longer than its deadline of %g s" % self.deadline)

    def get(self, url, accept, limit):
        """Follow at most MAX_REDIRECTS redirects, each to the same scheme as
        `url` and checked like it. The body is read only for a final answer."""
        scheme = self.policy.check(url).scheme
        current = url
        for hop in range(MAX_REDIRECTS + 1):
            target = self.policy.check(current, scheme)
            self.requests += 1
            if self.requests > self.max_requests:
                raise RunLimit("more than %d requests in one run" % self.max_requests)
            self._budget()
            addresses = self.policy.addresses(target.host, target.port)
            status, headers, body = self._exchange(target, addresses, accept, limit)
            self.log("GET %s -> %d%s" % (safe(current, 200), status,
                                         "" if body is None else ", %d bytes" % len(body)))
            if status not in REDIRECTS:
                return Response(current, status, headers, body)
            location = headers.get("Location")
            if not location:
                raise ResponseError("%s: %d without a Location header"
                                    % (safe(current, 120), status))
            if hop == MAX_REDIRECTS:
                raise PolicyError("more than %d redirects, stopped at %s"
                                  % (MAX_REDIRECTS, safe(current, 120)))
            current = urllib.parse.urljoin(current, location.strip())
        raise AssertionError("unreachable")

    def _connection(self, target, family, sockaddr):
        timeout = max(0.1, min(self.timeout, self.ends - time.monotonic()))
        if target.scheme == "https":
            return PinnedHTTPSConnection(target.host, target.port, family, sockaddr, timeout,
                                         self.context)
        return PinnedHTTPConnection(target.host, target.port, family, sockaddr, timeout)

    def _exchange(self, target, addresses, accept, limit):
        """One request: (status, headers, body), body None for a redirect.
        Tries the checked addresses in turn until one connects."""
        last = None
        for family, sockaddr in addresses:
            conn = self._connection(target, family, sockaddr)
            try:
                try:
                    conn.connect()
                except ssl.SSLCertVerificationError as exc:
                    last = "TLS certificate verification failed: %s" % exc.verify_message
                    continue
                except OSError as exc:
                    last = "%s (%s)" % (type(exc).__name__, exc)
                    continue
                return self._send(conn, target, accept, limit)
            finally:
                conn.close()
        raise NetworkError("%s: could not connect: %s" % (target.host, safe(str(last), 200)))

    def _send(self, conn, target, accept, limit):
        try:
            conn.putrequest("GET", target.path, skip_accept_encoding=True)
            conn.putheader("Accept", accept)
            conn.putheader("Accept-Encoding", "identity")
            conn.putheader("User-Agent", USER_AGENT)
            conn.endheaders()
            resp = conn.getresponse()
        except (OSError, http.client.HTTPException) as exc:
            raise NetworkError("%s: %s" % (target.host, safe("%s %s" % (type(exc).__name__, exc))))
        if resp.status in REDIRECTS:
            return resp.status, resp.headers, None
        coding = (resp.getheader("Content-Encoding") or "").strip().lower()
        if coding not in ("", "identity"):
            raise ResponseError("%s: the response has Content-Encoding %s although identity was "
                                "asked for; this prototype does not decode content codings"
                                % (target.host, safe(coding, 60)))
        length = resp.getheader("Content-Length")
        if length and length.strip().isdigit() and int(length) > limit:
            raise PolicyError("%s: the response is %s bytes, over the limit of %d bytes"
                              % (target.host, length.strip(), limit))
        chunks, total = [], 0
        while True:
            self._budget()
            try:
                # read1: at most one read from the socket, so that a slow
                # trickle meets the deadline check between reads.
                chunk = resp.read1(min(65536, limit + 1 - total))
            except (OSError, http.client.HTTPException) as exc:
                raise NetworkError("%s: reading the response: %s"
                                   % (target.host, safe("%s %s" % (type(exc).__name__, exc))))
            if not chunk:
                break
            total += len(chunk)
            chunks.append(chunk)
            if total > limit:
                raise PolicyError("%s: the response is over the limit of %d bytes"
                                  % (target.host, limit))
        return resp.status, resp.headers, b"".join(chunks)


def tea_error(resp):
    """The `error` of a TEA error response (an application/json body that is
    an object with a string `error`), or None (discovery/readme.md,
    "Unresolved identifiers")."""
    ctype = (resp.headers.get("Content-Type") or "").split(";", 1)[0].strip().lower()
    if ctype != "application/json" or resp.body is None:
        return None
    try:
        doc = parse_json(resp.body, "error")
    except ResponseError:
        return None
    if isinstance(doc, dict) and isinstance(doc.get("error"), str):
        return doc["error"]
    return None


def status_error(resp, what):
    """The error for a response that is not 200."""
    if resp.status == 401:
        challenge = safe(resp.headers.get("WWW-Authenticate") or "none", 120)
        return AuthRequired("%s: 401, the server asks for authentication (WWW-Authenticate: %s); "
                            "this prototype does not obtain TEA access tokens" % (what, challenge))
    if resp.status == 403:
        return AuthRequired("%s: 403, not authorized" % what)
    error = tea_error(resp)
    if resp.status in (404, 406) and error is not None:
        # For /discovery: the identifier is not resolved there, unknown or
        # withheld; the spec forbids inferring which.
        return NotFound("%s: %d, TEA error %s (not resolved there: unknown or withheld, the "
                        "server need not say)" % (what, resp.status, safe(error, 60)))
    if resp.status == 404:
        return NetworkError("%s: 404 that is not a TEA error response" % what)
    if resp.status >= 500:
        return NetworkError("%s: HTTP %d" % (what, resp.status))
    return ResponseError("%s: HTTP %d" % (what, resp.status))


def get_json(fetcher, url, what):
    resp = fetcher.get(url, "application/json", fetcher.max_json_bytes)
    if resp.status != 200:
        raise status_error(resp, what)
    return parse_json(resp.body, what)


# -------------------------------------------------------------- the input

Tei = namedtuple("Tei", "text domain type identifier")
TEI_RE = re.compile(r"(?P<scheme>[A-Za-z][A-Za-z0-9+.-]*)://(?P<domain>[^/?#]*)/(?P<type>[^/?#]*)"
                    r"/(?P<id>[^/?#]*)")
# RFC 3986 pchar.
PCHAR = re.compile(r"(?:[A-Za-z0-9\-._~!$&'()*+,;=:@]|%[0-9A-Fa-f]{2})+")


def parse_tei(text):
    """Check the TEI syntax of discovery/readme.md ("TEI syntax")."""
    shape = "tei://<domain-name>/<type>/<unique-identifier>"
    if not _printable_ascii(text):
        raise UsageError("a TEI is ASCII without spaces or control characters")
    m = TEI_RE.fullmatch(text)
    if not m or m.group("scheme").lower() != "tei":
        raise UsageError("not a TEI of the form %s: %s" % (shape, safe(text, 120)))
    domain, kind, ident = m.group("domain"), m.group("type"), m.group("id")
    if "@" in domain:
        raise UsageError("the TEI's domain name has user information: %s" % safe(domain, 120))
    if ":" in domain:
        raise UsageError("a port is not allowed in a TEI: %s" % safe(domain, 120))
    if _ip_literal(domain.strip("[]")) or not _host_name(domain):
        raise UsageError("the TEI's domain-name is not a DNS name: %s" % safe(domain, 120))
    if not re.fullmatch(r"[a-z][a-z0-9]*", kind):
        raise UsageError("the TEI's type is lowercase ASCII letters and digits, starting with a "
                         "letter: %s" % safe(kind, 60))
    if not ident or not PCHAR.fullmatch(ident) or "%2f" in ident.lower():
        raise UsageError("the TEI's unique-identifier is not one path segment: %s"
                         % safe(ident, 120))
    return Tei(text, domain, kind, ident)


UUID = UUID_RE.pattern
RESOURCE_RE = re.compile(
    r"/(?P<kind>productRelease|componentRelease)/(?P<uuid>%s)"
    r"(?:/collection/(?P<collection>latest|[1-9][0-9]*))?"
    r"|/(?P<list>product|component)/(?P<luuid>%s)" % (UUID, UUID))

ApiUrl = namedtuple("ApiUrl", "base kind uuid collection")


def parse_api_url(url):
    """Split a TEA URL into its API base (up to /v<version>) and resource."""
    try:
        parts = urllib.parse.urlsplit(url)
    except ValueError:
        raise UsageError("not a URL: %s" % safe(url, 120)) from None
    if parts.query or parts.fragment:
        raise UsageError("give the TEA URL without a query or fragment: %s" % safe(url, 120))
    segments = parts.path.split("/")
    for i in range(len(segments) - 1, 0, -1):
        m = re.fullmatch("v(%s)" % SEMVER, segments[i])
        if not m:
            continue
        r = RESOURCE_RE.fullmatch("/" + "/".join(segments[i + 1:]))
        if not r:
            continue
        if _without_build(m.group(1)) not in SUPPORTED_VERSIONS:
            raise UsageError("this reader speaks TEA %s, not %s"
                             % (", ".join(SUPPORTED_VERSIONS), safe(m.group(1), 60)))
        base = "%s://%s%s" % (parts.scheme, parts.netloc, "/".join(segments[:i + 1]))
        if r.group("list"):
            return ApiUrl(base, r.group("list"), r.group("luuid"), None)
        return ApiUrl(base, r.group("kind"), r.group("uuid"), r.group("collection"))
    raise UsageError("not a TEA URL of a product release, component release or collection "
                     "(<API base>/v1.0.0/productRelease/<uuid>, .../componentRelease/<uuid>, "
                     "optionally followed by /collection/latest or /collection/<version>): %s"
                     % safe(url, 160))


# -------------------------------------------------------------- discovery

def discover(fetcher, tei, log, backoff):
    """The API base and product release UUID for a TEI."""
    url = fetcher.policy.well_known_url(tei.domain)
    if fetcher.policy.local_origin:
        log("local test: the TEI's domain %s is read at %s (no TLS, so no certificate check)"
            % (tei.domain, fetcher.policy.local_origin))
    try:
        well_known = get_json(fetcher, url, ".well-known/tea")
        check_well_known(well_known)
    except (NetworkError, ResponseError, PolicyError) as exc:
        raise type(exc)("discovery could not be completed at the well-known stage: %s"
                        % exc) from None
    bases = choose_bases(well_known["endpoints"], "url")
    if not bases:
        raise ResponseError("no endpoint in .well-known/tea offers TEA %s"
                            % ", ".join(SUPPORTED_VERSIONS))
    failures = []
    # The well-known request was the first attempt of the operation.
    for attempt, base in enumerate(bases[:MAX_DISCOVERY_ATTEMPTS - 1]):
        if attempt:
            time.sleep(backoff * 2 ** (attempt - 1))
        what = "discovery at %s" % safe(base, 120)
        # The TEI as received, query-encoded once (every reserved character).
        query = urllib.parse.quote(tei.text, safe="")
        try:
            answer = get_json(fetcher, base + "/discovery?tei=" + query, what)
            check_discovery(answer, what)
        except (NetworkError, ResponseError, PolicyError) as exc:
            # A failed attempt: on to the next endpoint. A TEA error 404, 401
            # and 403 (NotFound, AuthRequired) are not caught: they stop here.
            failures.append(str(exc))
            log("  attempt failed: %s" % exc)
            continue
        if len(answer) > 1:
            log("discovery: %d product releases match; the first is taken (array order is "
                "priority): %s" % (len(answer), ", ".join(a["productReleaseUuid"] for a in answer)))
        first = answer[0]
        servers = choose_bases(first["servers"], "rootUrl")
        if not servers:
            raise ResponseError("%s: no server of product release %s offers TEA %s"
                                % (what, first["productReleaseUuid"],
                                   ", ".join(SUPPORTED_VERSIONS)))
        log("discovery: product release %s, API base %s"
            % (first["productReleaseUuid"], safe(servers[0], 120)))
        return servers[0], first["productReleaseUuid"]
    raise NetworkError("discovery could not be completed at the API discovery stage: %s"
                       % "; ".join(failures))


# ------------------------------------------------------- releases, artifacts

Found = namedtuple("Found", "label base collection")


def read_release(fetcher, base, kind, uuid):
    what = "%s %s" % ("product release" if kind == "productRelease" else "component release", uuid)
    doc = check_release(get_json(fetcher, "%s/%s/%s" % (base, kind, uuid), what), kind, uuid, what)
    return doc


def collections_for(fetcher, base, kind, uuid, collection, log):
    """The collections to look in: [Found]."""
    if collection is not None:
        what = "collection %s of %s %s" % (collection, kind, uuid)
        coll = get_json(fetcher, "%s/%s/%s/collection/%s" % (base, kind, uuid, collection), what)
        belongs = "PRODUCT_RELEASE" if kind == "productRelease" else "COMPONENT_RELEASE"
        check_collection(coll, what, belongs, uuid)
        if collection != "latest" and coll["version"] != int(collection):
            raise ResponseError("%s: the server answered with version %d" % (what, coll["version"]))
        return [Found(what, base, coll)]
    release = read_release(fetcher, base, kind, uuid)
    label = "%s %s (version %s)" % ("product release" if kind == "productRelease"
                                    else "component release", uuid, safe(release["version"], 60))
    found = [Found(label, base, release["latestCollection"])]
    if kind != "productRelease":
        return found
    pinned = []
    for ref in release["components"]:
        if "release" in ref and ref["release"] not in pinned:
            pinned.append(ref["release"])
    unpinned = sum(1 for ref in release["components"] if "release" not in ref)
    if unpinned:
        log("%d component reference(s) of %s name no release, so no component release is read "
            "for them" % (unpinned, uuid))
    if len(pinned) > MAX_COMPONENT_RELEASES:
        raise RunLimit("product release %s pins %d component releases, more than this reader "
                       "reads (%d); give a component release URL instead"
                       % (uuid, len(pinned), MAX_COMPONENT_RELEASES))
    for rel in pinned:
        doc = read_release(fetcher, base, "componentRelease", rel)
        found.append(Found("component release %s (version %s)" % (rel, safe(doc["version"], 60)),
                           base, doc["latestCollection"]))
    return found


def list_releases(fetcher, base, kind, uuid, log):
    """For a product or component URL: list the releases, then stop."""
    what = "releases of %s %s" % (kind, uuid)
    query = urllib.parse.urlencode({"pageSize": 100, "sortField": "createdDate",
                                    "sortOrder": "desc"})
    page = get_json(fetcher, "%s/%s/%s/releases?%s" % (base, kind, uuid, query), what)
    results = _need(page, "results", "list", what)
    _need(page, "hasNext", "bool", what)
    release_kind = "productRelease" if kind == "product" else "componentRelease"
    log("%s, newest createdDate first:" % what)
    for i, rel in enumerate(results):
        w = "%s.results[%d]" % (what, i)
        _uuid(rel, "uuid", w)
        log("  %s/%s/%s  version %s, created %s%s%s"
            % (safe(base, 120), release_kind, rel["uuid"], safe(rel.get("version"), 40),
               safe(rel.get("createdDate"), 40),
               ", released %s" % safe(rel["releaseDate"], 40) if "releaseDate" in rel else "",
               ", pre-release" if rel.get("preRelease") is True else ""))
    if page["hasNext"]:
        log("  (more on further pages, not read)")


def _base_media_type(media_type):
    return media_type.split(";", 1)[0].strip().lower()


def describe(found, log):
    for f in found:
        coll = f.collection
        log("%s: collection version %d, %d artifact(s)"
            % (f.label, coll["version"], len(coll["artifacts"])))
        for art in coll["artifacts"]:
            log("  artifact %s revision %d, type %s%s"
                % (art["uuid"], art["version"], safe(art["type"], 40),
                   ', name "%s"' % safe(art["name"], 80) if "name" in art else ""))
            for fmt in art["formats"]:
                algs = [safe(c.get("algType"), 20) for c in fmt.get("checksums") or []
                        if isinstance(c, dict)]
                log("    %s: %s; checksums: %s"
                    % (safe(fmt["mediaType"], 80),
                       "external %s" % safe(fmt["url"], 160) if "url" in fmt
                       else "hosted by the TEA server", ", ".join(algs) or "none"))


Candidate = namedtuple("Candidate", "found artifact format")


def select(found, artifact_uuid=None, media_type=None):
    """The one CycloneDX JSON BOM to download."""
    seen, out = set(), []
    for f in found:
        for art in f.collection["artifacts"]:
            if artifact_uuid and art["uuid"] != artifact_uuid:
                continue
            key = (art["uuid"], art["version"])
            if key in seen:
                continue  # one artifact may be in several collections
            seen.add(key)
            if art["type"] != "BOM":
                if artifact_uuid:
                    raise NotFound("artifact %s is of type %s, not BOM"
                                   % (artifact_uuid, safe(art["type"], 40)))
                continue
            formats = [fmt for fmt in art["formats"]
                       if _base_media_type(fmt["mediaType"]) == CYCLONEDX_JSON
                       and (media_type is None or fmt["mediaType"] == media_type)]
            if not formats:
                if artifact_uuid:
                    raise NotFound("artifact %s has no %s format%s"
                                   % (artifact_uuid, CYCLONEDX_JSON,
                                      " %s" % safe(media_type, 80) if media_type else ""))
                continue
            if len(formats) > 1:
                raise ChoiceNeeded("artifact %s revision %d has %d CycloneDX JSON formats (%s); "
                                   "choose one with --media-type"
                                   % (art["uuid"], art["version"], len(formats),
                                      ", ".join(safe(fm["mediaType"], 80) for fm in formats)))
            out.append(Candidate(f, art, formats[0]))
    if not out:
        if artifact_uuid:
            raise NotFound("no artifact %s in these collections" % artifact_uuid)
        raise NotFound("no artifact of type BOM with a %s format in these collections; TEA has "
                       "no CBOM type, and the service reads CycloneDX JSON" % CYCLONEDX_JSON)
    if len(out) > 1:
        raise ChoiceNeeded("%d CycloneDX JSON BOMs (%s); TEA has no CBOM type, so which is the "
                           "CBOM cannot be told before downloading; choose one with --artifact"
                           % (len(out), ", ".join("%s revision %d" % (c.artifact["uuid"],
                                                                     c.artifact["version"])
                                                 for c in out)))
    return out[0]


# --------------------------------------------------------------- checksums

def _blake2b(size):
    return lambda data: hashlib.blake2b(data, digest_size=size)


# openapi.yaml, checksum-type and checksum.algValue: the hex length per algorithm.
HEX_LENGTH = {"SHA-1": 40, "SHA-256": 64, "SHA-384": 96, "SHA-512": 128, "SHA3-256": 64,
              "SHA3-384": 96, "SHA3-512": 128, "BLAKE2b-256": 64, "BLAKE2b-384": 96,
              "BLAKE2b-512": 128, "BLAKE3": 64}
HASHES = {"SHA-1": hashlib.sha1, "SHA-256": hashlib.sha256, "SHA-384": hashlib.sha384,
          "SHA-512": hashlib.sha512, "SHA3-256": hashlib.sha3_256, "SHA3-384": hashlib.sha3_384,
          "SHA3-512": hashlib.sha3_512, "BLAKE2b-256": _blake2b(32),
          "BLAKE2b-384": _blake2b(48), "BLAKE2b-512": _blake2b(64)}
WEAK = ("SHA-1",)


def verify_checksums(body, fmt, allow_none, log):
    """Check the format's checksums against the downloaded bytes."""
    checksums = fmt.get("checksums")
    if checksums is not None and not checksums:
        raise ResponseError("the format's checksums list is empty (the schema requires at "
                            "least one entry when present)")
    usable = []
    for i, c in enumerate(checksums or []):
        what = "checksums[%d]" % i
        alg = _need(c, "algType", "str", what)
        value = _need(c, "algValue", "str", what)
        if alg not in HEX_LENGTH:
            log("checksum %s: not checked (not a checksum-type of the pinned spec)" % safe(alg, 40))
            continue
        if not re.fullmatch(r"[0-9a-f]+", value) or len(value) != HEX_LENGTH[alg]:
            raise ResponseError("%s: %s is not %d lowercase hexadecimal digits"
                                % (what, alg, HEX_LENGTH[alg]))
        if alg not in HASHES:
            log("checksum %s %s: not checked (Python's standard library has no %s)"
                % (alg, value, alg))
            continue
        actual = HASHES[alg](body).hexdigest()
        if actual != value:
            raise ChecksumError("checksum %s mismatch: the collection gives %s, the download "
                                "has %s; nothing was written" % (alg, value, actual))
        log("checksum %s %s: matches" % (alg, value))
        usable.append(alg)
    if not any(alg not in WEAK for alg in usable):
        why = ("the format has no checksum" if not checksums
               else "no checksum of the format could be checked with an algorithm other than "
                    "SHA-1")
        if "url" in fmt and not checksums:
            why += " (a format with an external url must have one: it does not conform)"
        if not allow_none:
            raise ChecksumError("%s; nothing was written (--allow-no-checksum takes the download "
                                "unverified)" % why)
        log("WARNING: %s; taken unverified because of --allow-no-checksum" % why)


# ------------------------------------------------------------------- CBOM

def crypto_assets(doc):
    """Components of type cryptographic-asset: in `components` (1.x, nested
    included) and in `inventories[].components` (2.0)."""
    count, stack = 0, [(doc, 0)]
    while stack:
        node, depth = stack.pop()
        if depth > 64 or not isinstance(node, dict):
            continue
        for key in ("components", "inventories"):
            items = node.get(key)
            if not isinstance(items, list):
                continue
            for item in items:
                if isinstance(item, dict):
                    if key == "components" and item.get("type") == "cryptographic-asset":
                        count += 1
                    stack.append((item, depth + 1))
    return count


def check_cbom(body):
    """(specVersion, number of cryptographic assets) of a CBOM the service
    reads, or NotACbom."""
    try:
        doc = json.loads(body.decode("utf-8"))
    except (UnicodeDecodeError, ValueError, RecursionError):
        raise NotACbom("the downloaded document is not JSON in UTF-8") from None
    if not isinstance(doc, dict) or "CycloneDX" not in (doc.get("bomFormat"),
                                                        doc.get("specFormat")):
        raise NotACbom("the downloaded document is not a CycloneDX document")
    spec = doc.get("specVersion")
    if spec not in SERVICE_SPEC_VERSIONS:
        raise NotACbom("the downloaded document is CycloneDX %s; the service reads %s"
                       % (safe(spec, 20), ", ".join(SERVICE_SPEC_VERSIONS)))
    count = crypto_assets(doc)
    if not count:
        raise NotACbom("the downloaded document is CycloneDX %s with no component of type "
                       "cryptographic-asset: a BOM, but not a CBOM; nothing was written" % spec)
    return spec, count


# ------------------------------------------------------------------ output

def write_output(path, data, force):
    path = os.path.abspath(path)
    if os.path.isdir(path):
        raise OutputError("%s is a directory" % path)
    if os.path.lexists(path) and not force:
        raise OutputError("%s exists; --force replaces it" % path)
    directory = os.path.dirname(path)
    try:
        fd, tmp = tempfile.mkstemp(prefix=".tea-reader-", dir=directory)  # mode 0600
    except OSError as exc:
        raise OutputError("cannot write in %s: %s" % (directory, exc.strerror)) from None
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise OutputError("cannot write %s: %s" % (path, exc.strerror)) from None
    return path


# --------------------------------------------------------------------- run

def run(args, fetcher, log=print):
    log("TEA reader (prototype) for %s at %s (%s, OpenAPI version %s, beta); "
        "openapi.yaml SHA-256 %s" % (TEA_REPO, TEA_COMMIT, TEA_COMMIT_DATE,
                                     ", ".join(SUPPORTED_VERSIONS), TEA_SPEC_SHA256))
    ident = args.identifier
    if ident[:4].lower() == "tei:":
        tei = parse_tei(ident)
        log("input: TEI %s" % tei.text)
        base, release = discover(fetcher, tei, log, args.retry_backoff)
        kind, collection = "productRelease", None
    else:
        parsed = parse_api_url(ident)
        fetcher.policy.check(parsed.base)
        base, kind, release, collection = parsed
        log("input: %s %s at API base %s%s"
            % (kind, release, safe(base, 120),
               ", collection %s" % collection if collection else ""))
        if kind in ("product", "component"):
            list_releases(fetcher, base, kind, release, log)
            if args.list:
                return EXIT_OK
            raise ChoiceNeeded("give the URL of one of these releases: the spec does not define "
                               "which release of a %s a client should take" % kind)
    found = collections_for(fetcher, base, kind, release, collection, log)
    describe(found, log)
    if args.list:
        try:
            chosen = select(found, args.artifact, args.media_type)
            log("candidate: artifact %s revision %d, %s" % (chosen.artifact["uuid"],
                chosen.artifact["version"], safe(chosen.format["mediaType"], 80)))
        except (NotFound, ChoiceNeeded) as exc:
            log("candidate: %s" % exc)
        return EXIT_OK
    chosen = select(found, args.artifact, args.media_type)
    art, fmt = chosen.artifact, chosen.format
    if "url" in fmt:
        url, where = fmt["url"], "its external url"
    else:
        url = "%s/artifact/%s/%d/download?mediaType=%s" % (
            chosen.found.base, art["uuid"], art["version"],
            urllib.parse.quote(fmt["mediaType"], safe=""))
        where = "the TEA server's download endpoint"
    if not _printable_ascii(fmt["mediaType"].replace(" ", "")):
        raise ResponseError("the format's mediaType is not printable ASCII")
    log("selected: artifact %s revision %d (%s), format %s, from %s"
        % (art["uuid"], art["version"], chosen.found.label, safe(fmt["mediaType"], 80), where))
    resp = fetcher.get(url, fmt["mediaType"], fetcher.max_bytes)
    if resp.status != 200:
        raise status_error(resp, "the download of artifact %s" % art["uuid"])
    body = resp.body
    log("downloaded: %d bytes from %s, Content-Type %s, SHA-256 %s"
        % (len(body), safe(resp.url, 200), safe(resp.headers.get("Content-Type") or "none", 80),
           hashlib.sha256(body).hexdigest()))
    verify_checksums(body, fmt, args.allow_no_checksum, log)
    spec, count = check_cbom(body)
    log("CycloneDX %s, %d component(s) of type cryptographic-asset" % (spec, count))
    path = write_output(args.output, body, args.force)
    log("wrote %s (%d bytes, SHA-256 %s); upload it on the service's page"
        % (path, len(body), hashlib.sha256(body).hexdigest()))
    return EXIT_OK


def _number(maximum, kind=float):
    def parse(text):
        try:
            value = kind(text)
        except ValueError:
            raise argparse.ArgumentTypeError("not a number: %r" % text) from None
        if not 0 < value <= maximum:
            raise argparse.ArgumentTypeError("must be above 0 and at most %s" % maximum)
        return value
    return parse


def parser():
    p = argparse.ArgumentParser(
        prog="tea/reader.py",
        description="Fetch your own CBOM from your own TEA endpoint, verify its checksum and "
                    "save it for upload to cbom-profile-host. A prototype for the beta TEA "
                    "spec at %s@%s." % (TEA_REPO, TEA_COMMIT[:12]))
    p.add_argument("identifier", help="a TEI (tei://<domain>/<type>/<id>) or a TEA URL of a "
                   "product release, component release or collection")
    out = p.add_mutually_exclusive_group(required=True)
    out.add_argument("-o", "--output", help="where to write the CBOM")
    out.add_argument("--list", action="store_true",
                     help="list the collections' artifacts and the candidate; download nothing")
    p.add_argument("--artifact", metavar="UUID", help="the artifact to take, when there are "
                   "several CycloneDX JSON BOMs")
    p.add_argument("--media-type", help="the exact mediaType of the format to take, when the "
                   "artifact has several CycloneDX JSON formats")
    p.add_argument("--allow-no-checksum", action="store_true",
                   help="take a download whose format has no checksum the reader can check")
    p.add_argument("--force", action="store_true", help="replace the output file if it exists")
    p.add_argument("--max-bytes", type=_number(MAX_ARTIFACT_BYTES, int),
                   default=MAX_ARTIFACT_BYTES,
                   help="largest artifact taken, in bytes (default and maximum %d)"
                        % MAX_ARTIFACT_BYTES)
    p.add_argument("--max-json-bytes", type=_number(MAX_JSON_BYTES, int), default=MAX_JSON_BYTES,
                   help="largest JSON response taken (default and maximum %d)" % MAX_JSON_BYTES)
    p.add_argument("--timeout", type=_number(300.0), default=DEFAULT_TIMEOUT,
                   help="seconds for each connect and read (default %g)" % DEFAULT_TIMEOUT)
    p.add_argument("--deadline", type=_number(3600.0), default=DEFAULT_DEADLINE,
                   help="seconds for the whole run (default %g)" % DEFAULT_DEADLINE)
    p.add_argument("--retry-backoff", type=float, default=DEFAULT_BACKOFF,
                   help="seconds before the second discovery attempt, doubled after "
                        "(default %g)" % DEFAULT_BACKOFF)
    p.add_argument("--insecure-local-test", metavar="http://127.0.0.1:PORT",
                   help="for tests: fetch plain http from this loopback origin and from "
                        "nothing else")
    return p


def main(argv=None, resolve=socket.getaddrinfo):
    args = parser().parse_args(argv)
    if args.artifact and not UUID_RE.fullmatch(args.artifact):
        print("tea-reader: error: --artifact takes a lowercase UUID", file=sys.stderr)
        return EXIT_USAGE
    if args.retry_backoff < 0:
        print("tea-reader: error: --retry-backoff cannot be negative", file=sys.stderr)
        return EXIT_USAGE
    try:
        policy = NetworkPolicy(args.insecure_local_test, resolve=resolve)
        fetcher = Fetcher(policy, timeout=args.timeout, deadline=args.deadline,
                          max_bytes=args.max_bytes, max_json_bytes=args.max_json_bytes)
        return run(args, fetcher)
    except ReaderError as exc:
        print("tea-reader: error: %s" % exc, file=sys.stderr)
        return exc.code
    except KeyboardInterrupt:
        return 130


if __name__ == "__main__":
    sys.exit(main())
