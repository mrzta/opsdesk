"""Minimal S3 client (AWS Signature V4, path-style) for the S3 tab.

Stdlib only: urllib + hmac. Works with any S3-compatible endpoint (RustFS,
MinIO, AWS, ...). Bucket lifecycle and versioning use the standard S3 XML
APIs; access keys use the MinIO-compatible admin API that RustFS also serves
(see admin_* below).
"""

from __future__ import annotations

import datetime
import hashlib
import hmac
import json
import logging
import secrets
import ssl
import time
import urllib.error
import urllib.parse
import urllib.request
import xml.etree.ElementTree as ET

NS = "{http://s3.amazonaws.com/doc/2006-03-01/}"
EMPTY_SHA = hashlib.sha256(b"").hexdigest()
UNSIGNED = "UNSIGNED-PAYLOAD"


log = logging.getLogger(__name__)


def _log_path(path):
    """Only the bucket part of a request path: object keys can be long or private."""
    return "/" + path.lstrip("/").split("/", 1)[0]


class S3Error(Exception):
    """An S3 request failed; .code is the S3 error code (e.g. NoSuchBucket)."""

    def __init__(self, status, code, message):
        super().__init__("%s%s" % (code + ": " if code else "", message or "HTTP %s" % status))
        self.status, self.code = status, code


def _q(s, safe="-_.~"):
    return urllib.parse.quote(s, safe=safe)


def _strip(tag):
    return tag.rsplit("}", 1)[-1]


def _xml_find(el, name):
    for child in el:
        if _strip(child.tag) == name:
            return child
    return None


def _xml_text(el, name, default=""):
    c = _xml_find(el, name)
    return c.text or default if c is not None else default


class S3Client:
    def __init__(self, endpoint, access_key, secret_key, region="us-east-1", timeout=30, verify=True):
        u = urllib.parse.urlsplit(endpoint.rstrip("/"))
        if u.scheme not in ("http", "https") or not u.netloc:
            raise ValueError("The endpoint must be a URL such as https://s3.example.com")
        self.scheme, self.host, self.base_path = u.scheme, u.netloc, u.path.rstrip("/")
        self.access_key, self.secret_key = access_key, secret_key
        self.region = region or "us-east-1"
        self.timeout = timeout
        self.ctx = None
        if self.scheme == "https" and not verify:
            self.ctx = ssl.create_default_context()
            self.ctx.check_hostname = False
            self.ctx.verify_mode = ssl.CERT_NONE

    # ------------------------------------------------------------ signing
    def presigned_get(self, bucket, key, expires=3600):
        """A GET URL signed as a query string (no Authorization header): lets a machine
        with no credentials download one object for `expires` seconds (SigV4)."""
        path = self.base_path + "/%s/%s" % (bucket, key)
        now = datetime.datetime.now(datetime.UTC)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        scope = "%s/%s/s3/aws4_request" % (day, self.region)
        query = {
            "X-Amz-Algorithm": "AWS4-HMAC-SHA256",
            "X-Amz-Credential": "%s/%s" % (self.access_key, scope),
            "X-Amz-Date": amz_date,
            "X-Amz-Expires": str(max(1, min(int(expires), 604800))),
            "X-Amz-SignedHeaders": "host",
        }
        canon_q = "&".join("%s=%s" % (_q(k), _q(v)) for k, v in sorted(query.items()))
        canon = "\n".join(
            ["GET", _q(path, safe="/-_.~"), canon_q, "host:%s\n" % self.host, "host", "UNSIGNED-PAYLOAD"]
        )
        scope_line = "\n".join(
            ["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon.encode()).hexdigest()]
        )

        def h(key_b, msg):
            return hmac.new(key_b, msg.encode(), hashlib.sha256).digest()

        k = h(("AWS4" + self.secret_key).encode(), day)
        k = h(h(h(k, self.region), "s3"), "aws4_request")
        sig = hmac.new(k, scope_line.encode(), hashlib.sha256).hexdigest()
        return "%s://%s%s?%s&X-Amz-Signature=%s" % (
            self.scheme,
            self.host,
            _q(path, safe="/-_.~"),
            canon_q,
            sig,
        )

    def _sign(self, method, path, query, headers, payload_hash, service="s3", region=None):
        region = self.region if region is None else region
        now = datetime.datetime.now(datetime.UTC)
        amz_date, day = now.strftime("%Y%m%dT%H%M%SZ"), now.strftime("%Y%m%d")
        headers = {k.lower(): str(v).strip() for k, v in headers.items()}
        headers.update({"host": self.host, "x-amz-date": amz_date, "x-amz-content-sha256": payload_hash})
        signed = sorted(headers)
        canon_q = "&".join(
            "%s=%s" % (_q(k), _q(v)) for k, v in sorted((str(k), str(v)) for k, v in (query or {}).items())
        )
        canon = "\n".join(
            [
                method,
                _q(path, safe="/-_.~"),
                canon_q,
                "".join("%s:%s\n" % (k, headers[k]) for k in signed),
                ";".join(signed),
                payload_hash,
            ]
        )
        scope = "%s/%s/%s/aws4_request" % (day, region, service)
        to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, hashlib.sha256(canon.encode()).hexdigest()])

        def h(key, msg):
            return hmac.new(key, msg.encode(), hashlib.sha256).digest()

        k = h(("AWS4" + self.secret_key).encode(), day)
        k = h(h(h(k, region), service), "aws4_request")
        sig = hmac.new(k, to_sign.encode(), hashlib.sha256).hexdigest()
        headers["authorization"] = "AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%s" % (
            self.access_key,
            scope,
            ";".join(signed),
            sig,
        )
        return headers, canon_q

    def request(
        self, method, path, query=None, body=b"", headers=None, stream=False, service="s3", region=None
    ):
        path = self.base_path + path
        body = body or b""
        payload_hash = hashlib.sha256(body).hexdigest() if body else EMPTY_SHA
        hdrs, canon_q = self._sign(method, path, query, headers or {}, payload_hash, service, region)
        url = "%s://%s%s%s" % (
            self.scheme,
            self.host,
            _q(path, safe="/-_.~"),
            "?" + canon_q if canon_q else "",
        )
        hdrs.pop("host", None)
        req = urllib.request.Request(  # noqa: S310 - scheme checked in __init__ (http/https only)
            url, data=body if method in ("PUT", "POST") else None, method=method, headers=hdrs
        )
        started = time.monotonic()
        try:
            resp = urllib.request.urlopen(req, timeout=self.timeout, context=self.ctx)  # noqa: S310 - admin-given URL
        except urllib.error.HTTPError as e:
            raw = e.read() or b""
            code, msg = "", raw[:300].decode("utf-8", "replace")
            try:
                root = ET.fromstring(raw)  # noqa: S314 - expat (2.4+) refuses entity expansion; endpoint is admin-configured
                code, msg = _xml_text(root, "Code"), _xml_text(root, "Message") or msg
            except ET.ParseError:
                try:
                    j = json.loads(raw)
                    code, msg = j.get("Code", ""), j.get("Message", msg)
                except ValueError:
                    pass
            if e.code != 404:  # a missing key or bucket is often just a probe
                log.warning(
                    "S3 %s %s%s: HTTP %s %s after %.1f s",
                    method,
                    self.host,
                    _log_path(path),
                    e.code,
                    code,
                    time.monotonic() - started,
                )
            raise S3Error(e.code, code, msg) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            log.warning(
                "S3 %s %s%s unreachable after %.1f s: %s: %s",
                method,
                self.host,
                _log_path(path),
                time.monotonic() - started,
                type(e).__name__,
                str(getattr(e, "reason", e))[:200],
            )
            raise S3Error(
                0, "Unreachable", "could not reach %s: %s" % (self.host, getattr(e, "reason", e))
            ) from None
        if time.monotonic() - started > 5:
            log.info(
                "S3 %s %s%s was slow: %.1f s", method, self.host, _log_path(path), time.monotonic() - started
            )
        if stream:
            return resp
        with resp:
            return resp.status, dict(resp.headers), resp.read()

    def _xml(self, method, path, query=None, body=b"", headers=None):
        _, _, raw = self.request(method, path, query, body, headers)
        if not raw.strip():
            return None
        try:
            return ET.fromstring(raw)  # noqa: S314 - expat (2.4+) refuses entity expansion; endpoint is admin-configured
        except ET.ParseError as e:
            raise S3Error(0, "InvalidResponse", "endpoint returned invalid XML: %s" % e) from None

    # ------------------------------------------------------------ buckets
    def list_buckets(self):
        root = self._xml("GET", "/")
        out = []
        buckets = _xml_find(root, "Buckets") if root is not None else None
        for b in buckets if buckets is not None else []:
            out.append({"name": _xml_text(b, "Name"), "created": _xml_text(b, "CreationDate")})
        return sorted(out, key=lambda b: b["name"])

    def create_bucket(self, name):
        self.request("PUT", "/%s" % name)

    def delete_bucket(self, name):
        self.request("DELETE", "/%s" % name)

    def bucket_usage(self, name, cap=100000):
        """(objects, bytes, complete): walks the listing up to `cap` objects."""
        cap = max(0, int(cap))
        count = size = 0
        token = None
        while True:
            page = self.list_objects(name, token=token, delimiter="", max_keys=min(1000, max(1, cap - count)))
            for o in page.get("objects") or []:
                if count >= cap:
                    return count, size, False
                count += 1
                size += int(o.get("size") or 0)
            token = page.get("next")
            if count >= cap:
                return count, size, not token
            if not token:
                return count, size, True

    def get_versioning(self, name):
        root = self._xml("GET", "/%s" % name, {"versioning": ""})
        return (_xml_text(root, "Status") if root is not None else "") or "Off"

    def set_versioning(self, name, enabled):
        body = (
            '<VersioningConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Status>%s</Status>'
            "</VersioningConfiguration>" % ("Enabled" if enabled else "Suspended")
        ).encode()
        self.request("PUT", "/%s" % name, {"versioning": ""}, body, {"content-type": "application/xml"})

    # ------------------------------------------------------------ lifecycle
    def get_lifecycle(self, name):
        try:
            root = self._xml("GET", "/%s" % name, {"lifecycle": ""})
        except S3Error as e:
            if e.code in ("NoSuchLifecycleConfiguration",) or e.status == 404:
                return []
            raise
        rules = []
        for r in root if root is not None else []:
            if _strip(r.tag) != "Rule":
                continue
            flt = _xml_find(r, "Filter")
            prefix = _xml_text(r, "Prefix") or (_xml_text(flt, "Prefix") if flt is not None else "")
            exp = _xml_find(r, "Expiration")
            nce = _xml_find(r, "NoncurrentVersionExpiration")
            abort = _xml_find(r, "AbortIncompleteMultipartUpload")
            rules.append(
                {
                    "id": _xml_text(r, "ID"),
                    "enabled": _xml_text(r, "Status") == "Enabled",
                    "prefix": prefix,
                    "expire_days": int(_xml_text(exp, "Days") or 0) if exp is not None else 0,
                    "noncurrent_days": int(_xml_text(nce, "NoncurrentDays") or 0) if nce is not None else 0,
                    "abort_days": int(_xml_text(abort, "DaysAfterInitiation") or 0)
                    if abort is not None
                    else 0,
                }
            )
        return rules

    def put_lifecycle(self, name, rules):
        if not rules:
            self.request("DELETE", "/%s" % name, {"lifecycle": ""})
            return
        parts = ['<LifecycleConfiguration xmlns="http://s3.amazonaws.com/doc/2006-03-01/">']
        for r in rules:
            parts.append(
                "<Rule><ID>%s</ID><Status>%s</Status>"
                % (_esc(r["id"]), "Enabled" if r["enabled"] else "Disabled")
            )
            parts.append("<Filter><Prefix>%s</Prefix></Filter>" % _esc(r.get("prefix") or ""))
            if r.get("expire_days"):
                parts.append("<Expiration><Days>%d</Days></Expiration>" % int(r["expire_days"]))
            if r.get("noncurrent_days"):
                parts.append(
                    "<NoncurrentVersionExpiration><NoncurrentDays>%d</NoncurrentDays></NoncurrentVersionExpiration>"
                    % int(r["noncurrent_days"])
                )
            if r.get("abort_days"):
                parts.append(
                    "<AbortIncompleteMultipartUpload><DaysAfterInitiation>%d</DaysAfterInitiation>"
                    "</AbortIncompleteMultipartUpload>" % int(r["abort_days"])
                )
            parts.append("</Rule>")
        parts.append("</LifecycleConfiguration>")
        body = "".join(parts).encode()
        md5 = __import__("base64").b64encode(hashlib.md5(body).digest()).decode()  # noqa: S324 - S3 requires Content-MD5
        self.request(
            "PUT",
            "/%s" % name,
            {"lifecycle": ""},
            body,
            {"content-type": "application/xml", "content-md5": md5},
        )

    # ------------------------------------------------------------ objects
    def list_objects(self, bucket, prefix="", delimiter="/", token=None, max_keys=1000):
        q = {"list-type": "2", "max-keys": str(max_keys), "prefix": prefix}
        if delimiter:
            q["delimiter"] = delimiter
        if token:
            q["continuation-token"] = token
        root = self._xml("GET", "/%s" % bucket, q)
        objects, folders = [], []
        for el in root if root is not None else []:
            t = _strip(el.tag)
            if t == "Contents":
                objects.append(
                    {
                        "key": _xml_text(el, "Key"),
                        "size": int(_xml_text(el, "Size") or 0),
                        "modified": _xml_text(el, "LastModified"),
                    }
                )
            elif t == "CommonPrefixes":
                folders.append(_xml_text(el, "Prefix"))
        nxt = _xml_text(root, "NextContinuationToken") if root is not None else ""
        truncated = (_xml_text(root, "IsTruncated") if root is not None else "") == "true"
        return {"objects": objects, "folders": folders, "next": nxt if truncated else ""}

    def put_object(
        self, bucket, key, data, content_type="application/octet-stream", if_match="", if_none_match=""
    ):
        headers = {"content-type": content_type}
        if if_match:
            headers["if-match"] = if_match
        if if_none_match:
            headers["if-none-match"] = if_none_match
        self.request("PUT", "/%s/%s" % (bucket, key), body=data, headers=headers)

    def head_object(self, bucket, key):
        """Object metadata from a HEAD request, with lower-case header names."""
        _, headers, _ = self.request("HEAD", "/%s/%s" % (bucket, key))
        return {str(k).lower(): str(v) for k, v in headers.items()}

    def copy_object(self, src_bucket, src_key, dst_bucket, dst_key):
        """Server-side copy; the source path is URL-encoded in x-amz-copy-source."""
        source = _q("/%s/%s" % (src_bucket, src_key), safe="/-_.~")
        self.request(
            "PUT",
            "/%s/%s" % (dst_bucket, dst_key),
            headers={"x-amz-copy-source": source, "x-amz-metadata-directive": "COPY"},
        )

    def get_object(self, bucket, key, start=0, end=None):
        """A streaming response (caller closes it); from byte `start` to `end` (inclusive) when asked."""
        if not start and end is None:
            return self.request("GET", "/%s/%s" % (bucket, key), stream=True)
        span = "bytes=%d-%s" % (start, "" if end is None else end)
        return self.request("GET", "/%s/%s" % (bucket, key), headers={"range": span}, stream=True)

    def delete_object(self, bucket, key):
        self.request("DELETE", "/%s/%s" % (bucket, key))

    def delete_objects(self, bucket, keys):
        """Delete up to 1000 keys per request; returns the number accepted."""
        keys = [str(k) for k in keys if k]
        for start in range(0, len(keys), 1000):
            chunk = keys[start : start + 1000]
            body = (
                '<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/"><Quiet>true</Quiet>'
                + "".join("<Object><Key>%s</Key></Object>" % _esc(k) for k in chunk)
                + "</Delete>"
            ).encode()
            import base64

            md5 = base64.b64encode(hashlib.md5(body, usedforsecurity=False).digest()).decode()  # noqa: S324 - S3 requires Content-MD5
            root = self._xml(
                "POST",
                "/%s" % bucket,
                {"delete": ""},
                body,
                {"content-type": "application/xml", "content-md5": md5},
            )
            # The answer is 200 even when some files could not be deleted: each has an Error in it.
            failed = [el for el in root if _strip(el.tag) == "Error"] if root is not None else []
            if failed:
                code = _xml_text(failed[0], "Code")
                log.warning(
                    "S3 delete in %s: %d of %d refused, first %s", bucket, len(failed), len(chunk), code
                )
                raise S3Error(
                    409,
                    code,
                    "%d of %d files could not be deleted (%s)"
                    % (len(failed), len(chunk), _xml_text(failed[0], "Message") or code),
                )
        return len(keys)

    def list_object_versions(self, bucket, prefix=""):
        out = []
        key_marker = ""
        version_marker = ""
        for _ in range(50):
            q = {"versions": "", "prefix": prefix}
            if key_marker:
                q["key-marker"] = key_marker
            if version_marker:
                q["version-id-marker"] = version_marker
            root = self._xml("GET", "/%s" % bucket, q)
            if root is None:
                break
            for el in root:
                t = _strip(el.tag)
                if t not in ("Version", "DeleteMarker"):
                    continue
                out.append(
                    {
                        "key": _xml_text(el, "Key"),
                        "version_id": _xml_text(el, "VersionId"),
                        "last_modified": _xml_text(el, "LastModified"),
                        "size": int(_xml_text(el, "Size") or 0),
                        "etag": _xml_text(el, "ETag").strip('"'),
                        "is_latest": _xml_text(el, "IsLatest") == "true",
                        "delete_marker": t == "DeleteMarker",
                    }
                )
            if _xml_text(root, "IsTruncated") != "true":
                break
            next_key = _xml_text(root, "NextKeyMarker")
            next_ver = _xml_text(root, "NextVersionIdMarker")
            if not next_key or (next_key == key_marker and next_ver == version_marker):
                break
            key_marker, version_marker = next_key, next_ver
        return out

    def delete_object_version(self, bucket, key, version_id):
        query = {"versionId": version_id} if version_id else {}
        self.request("DELETE", "/%s/%s" % (bucket, key), query or None)

    # ------------------------------------------------------------ multipart uploads
    def create_multipart_upload(self, bucket, key, content_type="application/octet-stream"):
        root = self._xml(
            "POST",
            "/%s/%s" % (bucket, key),
            {"uploads": ""},
            headers={"content-type": content_type},
        )
        upload_id = _xml_text(root, "UploadId") if root is not None else ""
        if not upload_id:
            raise S3Error(0, "InvalidResponse", "the endpoint did not return an upload id")
        return upload_id

    def upload_part(self, bucket, key, upload_id, part_number, data):
        _, headers, _ = self.request(
            "PUT",
            "/%s/%s" % (bucket, key),
            {"partNumber": str(part_number), "uploadId": upload_id},
            body=data,
        )
        etag = next((v for k, v in headers.items() if k.lower() == "etag"), "")
        return etag.strip('"')

    def upload_part_copy(self, src_bucket, src_key, bucket, key, upload_id, part_number, start, end):
        """Copy bytes start..end (inclusive) of another object into a part: the store does it itself."""
        source = _q("/%s/%s" % (src_bucket, src_key), safe="/-_.~")
        _, _, raw = self.request(
            "PUT",
            "/%s/%s" % (bucket, key),
            {"partNumber": str(part_number), "uploadId": upload_id},
            headers={"x-amz-copy-source": source, "x-amz-copy-source-range": "bytes=%d-%d" % (start, end)},
        )
        root = ET.fromstring(raw) if raw.strip() else None  # noqa: S314 - expat refuses entity expansion
        return (_xml_text(root, "ETag") if root is not None else "").strip('"')

    def complete_multipart_upload(self, bucket, key, upload_id, parts):
        body = (
            '<CompleteMultipartUpload xmlns="http://s3.amazonaws.com/doc/2006-03-01/">'
            + "".join(
                "<Part><PartNumber>%d</PartNumber><ETag>&quot;%s&quot;</ETag></Part>" % (int(n), _esc(etag))
                for n, etag in parts
            )
            + "</CompleteMultipartUpload>"
        ).encode()
        self.request(
            "POST",
            "/%s/%s" % (bucket, key),
            {"uploadId": upload_id},
            body,
            {"content-type": "application/xml"},
        )

    def abort_multipart_upload(self, bucket, key, upload_id):
        self.request("DELETE", "/%s/%s" % (bucket, key), {"uploadId": upload_id})

    def put_object_stream(self, bucket, key, fileobj, length, content_type="application/octet-stream"):
        """Upload without reading the whole file into memory (UNSIGNED-PAYLOAD, fixed length)."""
        path = self.base_path + "/%s/%s" % (bucket, key)
        hdrs, _ = self._sign(
            "PUT", path, None, {"content-type": content_type, "content-length": str(length)}, UNSIGNED
        )
        hdrs.pop("host", None)
        url = "%s://%s%s" % (self.scheme, self.host, _q(path, safe="/-_.~"))
        req = urllib.request.Request(url, data=fileobj, method="PUT", headers=hdrs)  # noqa: S310 - scheme checked in __init__ (http/https only)
        started = time.monotonic()
        try:
            with urllib.request.urlopen(req, timeout=max(self.timeout, 600), context=self.ctx) as r:  # noqa: S310
                r.read()
        except urllib.error.HTTPError as e:
            log.warning(
                "S3 upload to %s/%s: HTTP %s after %.1f s (%d bytes)",
                self.host,
                bucket,
                e.code,
                time.monotonic() - started,
                length,
            )
            raise S3Error(e.code, "", (e.read() or b"")[:300].decode("utf-8", "replace")) from None
        except (urllib.error.URLError, TimeoutError, OSError) as e:
            log.warning(
                "S3 upload to %s/%s failed after %.1f s (%d bytes): %s: %s",
                self.host,
                bucket,
                time.monotonic() - started,
                length,
                type(e).__name__,
                str(getattr(e, "reason", e))[:200],
            )
            raise S3Error(0, "Unreachable", "upload failed: %s" % getattr(e, "reason", e)) from None
        if time.monotonic() - started > 5:
            log.info(
                "S3 upload to %s/%s was slow: %.1f s (%d bytes)",
                self.host,
                bucket,
                time.monotonic() - started,
                length,
            )

    # ------------------------------------------------------------ access keys
    def list_keys(self):
        """Access keys (service accounts) under the admin user. RustFS/MinIO admin API."""
        return sorted(
            (
                {
                    "access_key": a.get("accessKey", ""),
                    "name": a.get("name") or "",
                    "description": a.get("description") or "",
                    "enabled": (a.get("accountStatus") or "on") == "on",
                }
                for a in (self.admin("GET", "list-service-accounts").get("accounts") or [])
            ),
            key=lambda k: (k["name"], k["access_key"]),
        )

    def create_key(self, name, buckets, read_only=False, description=""):
        """A key limited to `buckets`; returns {access_key, secret_key} (the secret is shown once)."""
        actions = ["s3:GetObject", "s3:ListBucket", "s3:GetBucketLocation"]
        if not read_only:
            actions += [
                "s3:PutObject",
                "s3:DeleteObject",
                "s3:AbortMultipartUpload",
                "s3:ListMultipartUploadParts",
            ]
        res = []
        for b in buckets:
            res += ["arn:aws:s3:::%s" % b, "arn:aws:s3:::%s/*" % b]
        policy = {
            "Version": "2012-10-17",
            "Statement": [{"Effect": "Allow", "Action": actions, "Resource": res}],
        }
        ak = "OPS" + secrets.token_hex(8).upper()
        sk = secrets.token_urlsafe(30)
        body = json.dumps(
            {
                "policy": json.dumps(policy),
                "accessKey": ak,
                "secretKey": sk,
                "name": name[:32],
                "description": description[:200],
            }
        ).encode()
        out = self.admin("PUT", "add-service-account", None, body)
        creds = out.get("credentials") or {}
        return {"access_key": creds.get("accessKey") or ak, "secret_key": creds.get("secretKey") or sk}

    def delete_key(self, access_key):
        self.admin("DELETE", "delete-service-account", {"accessKey": access_key})

    # ------------------------------------------------------------ admin (MinIO-compatible)
    def admin(self, method, op, query=None, body=b""):
        """Admin API call; tries RustFS's prefix first, then MinIO's."""
        last = None
        for prefix in ("/rustfs/admin/v3/", "/minio/admin/v3/"):
            try:
                _, _, raw = self.request(method, prefix + op, query, body, service="s3", region="")
                return json.loads(raw) if raw.strip() else {}
            except S3Error as e:
                if e.status in (404, 405) or e.code in (
                    "XMinioAdminAPINotFound",
                    "NotImplemented",
                    "NoSuchBucket",
                ):
                    last = e
                    continue
                raise
        raise last or S3Error(404, "NotSupported", "this endpoint has no admin API")


def _esc(s):
    return (str(s)).replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")


class MemoryS3:
    """In-memory stand-in with the same methods (demo backend and tests)."""

    def __init__(self):
        self.buckets = {}  # name -> {"created", "objects": {key: bytes}, "versioning", "lifecycle"}
        self.keys = {}
        self._uploads: dict[str, dict] = {}

    def _b(self, name):
        if name not in self.buckets:
            raise S3Error(404, "NoSuchBucket", "The specified bucket does not exist")
        return self.buckets[name]

    def list_buckets(self):
        return [{"name": n, "created": b["created"]} for n, b in sorted(self.buckets.items())]

    def create_bucket(self, name):
        if name in self.buckets:
            raise S3Error(
                409, "BucketAlreadyOwnedByYou", "Your previous request to create the named bucket succeeded"
            )
        self.buckets[name] = {
            "created": "2026-12-01T10:00:00.000Z",
            "objects": {},
            "versioning": "Off",
            "lifecycle": [],
        }

    def delete_bucket(self, name):
        if self._b(name)["objects"]:
            raise S3Error(409, "BucketNotEmpty", "The bucket you tried to delete is not empty")
        del self.buckets[name]

    def bucket_usage(self, name, cap=100000):
        objs = self._b(name)["objects"]
        return len(objs), sum(len(v) for v in objs.values()), True

    def get_versioning(self, name):
        return self._b(name)["versioning"]

    def set_versioning(self, name, enabled):
        self._b(name)["versioning"] = "Enabled" if enabled else "Suspended"

    def get_lifecycle(self, name):
        return [dict(r) for r in self._b(name)["lifecycle"]]

    def put_lifecycle(self, name, rules):
        self._b(name)["lifecycle"] = [dict(r) for r in rules]

    def list_objects(self, bucket, prefix="", delimiter="/", token=None, max_keys=1000):
        objs, folders = [], set()
        for k, v in sorted(self._b(bucket)["objects"].items()):
            if not k.startswith(prefix):
                continue
            rest = k[len(prefix) :]
            if delimiter and delimiter in rest:
                folders.add(prefix + rest.split(delimiter, 1)[0] + delimiter)
            else:
                objs.append({"key": k, "size": len(v), "modified": "2026-12-01T10:00:00.000Z"})
        return {"objects": objs, "folders": sorted(folders), "next": ""}

    def put_object(
        self, bucket, key, data, content_type="application/octet-stream", if_match="", if_none_match=""
    ):
        b = self._b(bucket)
        if if_none_match == "*" and key in b["objects"]:
            raise S3Error(412, "PreconditionFailed", "The object already exists.")
        if if_match and if_match != "*":
            if key not in b["objects"]:
                raise S3Error(412, "PreconditionFailed", "The object does not exist.")
            cur = '"%s"' % hashlib.md5(b["objects"][key], usedforsecurity=False).hexdigest()
            if if_match.strip('"') != cur.strip('"'):
                raise S3Error(412, "PreconditionFailed", "ETag mismatch.")
        if b["versioning"] == "Enabled" and key in b["objects"]:
            old = b["objects"][key]
            vid = "v" + secrets.token_hex(4)
            b.setdefault("versions", {}).setdefault(key, []).append(
                {"version_id": vid, "data": old, "modified": "2026-12-01T10:00:00.000Z"}
            )
        b["objects"][key] = bytes(data)
        b.setdefault("content_types", {})[key] = content_type

    def head_object(self, bucket, key):
        b = self._b(bucket)
        if key not in b["objects"]:
            raise S3Error(404, "NoSuchKey", "The specified key does not exist.")
        data = b["objects"][key]
        return {
            "content-length": str(len(data)),
            "content-type": b.get("content_types", {}).get(key, "application/octet-stream"),
            "etag": '"%s"' % hashlib.md5(data, usedforsecurity=False).hexdigest(),
            "last-modified": "Tue, 01 Dec 2026 10:00:00 GMT",
        }

    def copy_object(self, src_bucket, src_key, dst_bucket, dst_key):
        data = self._b(src_bucket)["objects"].get(src_key)
        if data is None:
            raise S3Error(404, "NoSuchKey", "The specified key does not exist.")
        self.put_object(dst_bucket, dst_key, data)

    def put_object_stream(self, bucket, key, fileobj, length, content_type="application/octet-stream"):
        self.put_object(bucket, key, fileobj.read(length))

    def get_object(self, bucket, key, start=0, end=None):
        import io

        data = self._b(bucket)["objects"].get(key)
        if data is None:
            raise S3Error(404, "NoSuchKey", "The specified key does not exist.")
        total = len(data)
        if start >= total and total:
            raise S3Error(416, "InvalidRange", "The requested range is not satisfiable")
        part = data[start : None if end is None else end + 1]
        r = io.BytesIO(part)
        r.headers = {"Content-Length": str(len(part)), "Content-Type": "application/octet-stream"}  # type: ignore[attr-defined]
        if start or end is not None:
            r.headers["Content-Range"] = "bytes %d-%d/%d" % (start, start + len(part) - 1, total)  # type: ignore[attr-defined]
        return r

    def delete_object(self, bucket, key):
        self._b(bucket)["objects"].pop(key, None)

    def delete_objects(self, bucket, keys):
        b = self._b(bucket)
        for k in keys:
            b["objects"].pop(k, None)
        return len(list(keys))

    def list_object_versions(self, bucket, prefix=""):
        b = self._b(bucket)
        out = []
        for key in sorted(k for k in b["objects"] if k.startswith(prefix)):
            data = b["objects"][key]
            out.append(
                {
                    "key": key,
                    "version_id": "null",
                    "last_modified": "2026-12-01T10:00:00.000Z",
                    "size": len(data),
                    "etag": hashlib.md5(data, usedforsecurity=False).hexdigest(),
                    "is_latest": True,
                    "delete_marker": False,
                }
            )
            for v in b.get("versions", {}).get(key, []):
                out.append(
                    {
                        "key": key,
                        "version_id": v["version_id"],
                        "last_modified": v["modified"],
                        "size": len(v["data"]),
                        "etag": hashlib.md5(v["data"], usedforsecurity=False).hexdigest(),
                        "is_latest": False,
                        "delete_marker": False,
                    }
                )
        return out

    def delete_object_version(self, bucket, key, version_id):
        b = self._b(bucket)
        vs = b.get("versions", {}).get(key, [])
        b.setdefault("versions", {})[key] = [v for v in vs if v["version_id"] != version_id]

    def create_multipart_upload(self, bucket, key, content_type="application/octet-stream"):
        self._b(bucket)
        uid = "upload-" + secrets.token_hex(4)
        self._uploads[uid] = {"bucket": bucket, "key": key, "parts": {}}
        return uid

    def upload_part(self, bucket, key, upload_id, part_number, data):
        self._uploads[upload_id]["parts"][int(part_number)] = bytes(data)
        return hashlib.md5(data, usedforsecurity=False).hexdigest()

    def upload_part_copy(self, src_bucket, src_key, bucket, key, upload_id, part_number, start, end):
        data = self._b(src_bucket)["objects"][src_key][start : end + 1]
        return self.upload_part(bucket, key, upload_id, part_number, data)

    def complete_multipart_upload(self, bucket, key, upload_id, parts):
        up = self._uploads.pop(upload_id)
        data = b"".join(up["parts"][int(n)] for n, _etag in parts)
        self.put_object(bucket, key, data)

    def abort_multipart_upload(self, bucket, key, upload_id):
        self._uploads.pop(upload_id, None)

    def presigned_get(self, bucket, key, expires=3600):
        self._b(bucket)
        return "https://memory-s3.example/%s/%s?X-Amz-Expires=%d&X-Amz-Signature=demo" % (
            bucket,
            key,
            int(expires),
        )

    def list_keys(self):
        return sorted(self.keys.values(), key=lambda k: (k["name"], k["access_key"]))

    def create_key(self, name, buckets, read_only=False, description=""):
        ak = "OPS" + secrets.token_hex(8).upper()
        self.keys[ak] = {"access_key": ak, "name": name, "description": description, "enabled": True}
        return {"access_key": ak, "secret_key": secrets.token_urlsafe(30)}

    def delete_key(self, access_key):
        self.keys.pop(access_key, None)
