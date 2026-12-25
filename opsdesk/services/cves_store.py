"""On-disk feed store for CVEs: atomic JSON files, last-good kept on failure, and
fetching one list at a time with a size limit and retries."""

import contextlib
import json
import logging
import os
import tempfile

from opsdesk.logging_setup import degraded
from opsdesk.services.cves_feeds import select_msrc_document
from opsdesk.services.cves_http import FeedError, download_to_file
from opsdesk.services.cves_msrc import parse_msrc_document

log = logging.getLogger("opsdesk.cves")


def _safe_key(key):
    return "".join(c if c.isalnum() or c in "-_." else "-" for c in str(key))


class FeedStore:
    def __init__(self, directory):
        self.dir = directory
        os.makedirs(self.dir, exist_ok=True)

    def path(self, key):
        return os.path.join(self.dir, "feed-%s.json" % _safe_key(key))

    def read(self, key):
        try:
            with open(self.path(key), "rb") as f:
                data = json.loads(f.read().decode("utf-8", "replace"))
            return data if isinstance(data, dict) else {}
        except OSError, ValueError:
            return {}

    def write_json(self, path, obj):
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".cves-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                json.dump(obj, f, separators=(",", ":"), sort_keys=False)
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def write(self, key, obj):
        self.write_json(self.path(key), obj)

    def write_result_streamed(self, path, lists, notes, servers, item_lines, generated_at, lists_at):
        """Write result.json atomically while streaming item lines (no huge list in memory)."""
        os.makedirs(os.path.dirname(path), exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=os.path.dirname(path), prefix=".cves-result-")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as f:
                f.write('{"schema":1,"ready":true,')
                f.write('"generated_at":%d,"lists_at":%d,' % (int(generated_at), int(lists_at)))
                f.write(
                    '"lists":%s,"notes":%s,"servers":%s,"items":['
                    % (
                        json.dumps(lists, separators=(",", ":")),
                        json.dumps(notes, separators=(",", ":")),
                        json.dumps(servers, separators=(",", ":")),
                    )
                )
                first = True
                with open(item_lines, encoding="utf-8") as rf:
                    for line in rf:
                        line = line.strip()
                        if not line:
                            continue
                        if not first:
                            f.write(",")
                        f.write(line)
                        first = False
                f.write("]}")
            os.replace(tmp, path)
        except BaseException:
            with contextlib.suppress(OSError):
                os.unlink(tmp)
            raise

    def keep_failed(self, key, old, error, now, url=""):
        keep = dict(old) if isinstance(old, dict) else {}
        keep.setdefault("data", {})
        keep.update(
            {
                "key": key,
                "url": url or keep.get("url", ""),
                "error": str(error)[:200],
                "failed_at": int(now),
            }
        )
        keep.setdefault("at", 0)
        keep.setdefault("etag", "")
        keep.setdefault("last_modified", "")
        self.write(key, keep)
        log.warning("CVE list %s kept the last good copy: %s", key, str(error)[:200])
        return keep

    def run_feed(self, key, url, max_bytes, parser, accept, now, *, coverage=None, covered=None):
        old = self.read(key)
        meta = {}
        if old.get("at") and (covered is None or covered):
            meta = {"etag": old.get("etag") or "", "last_modified": old.get("last_modified") or ""}
        dest = self.path(key) + ".download"
        os.makedirs(self.dir, exist_ok=True)
        try:
            res = download_to_file(url, dest, meta=meta, max_bytes=max_bytes, accept=accept)
            if res["status"] == "not_modified":
                old = dict(old)
                old.update({"at": now, "checked_at": now, "error": "", "failed_at": 0})
                self.write(key, old)
                return old
            parsed = parser(dest)
            if isinstance(parsed, tuple):
                data, extra = parsed
            else:
                data, extra = parsed, {}
            new = {
                "key": key,
                "url": url,
                "at": now,
                "checked_at": now,
                "etag": res.get("etag") or "",
                "last_modified": res.get("last_modified") or "",
                "size": res.get("size") or 0,
                "error": "",
                "failed_at": 0,
                "data": data,
                **extra,
            }
            if coverage is not None:
                new["coverage"] = coverage
            self.write(key, new)
            return new
        except FeedError as e:
            return self.keep_failed(key, old, e, now, url)
        except Exception as e:  # noqa: BLE001 - one bad list must not stop the others
            degraded(log, "CVE list %s" % key, e)
            return self.keep_failed(key, old, "%s: %s" % (type(e).__name__, e), now, url)
        finally:
            with contextlib.suppress(OSError):
                os.unlink(dest)

    def refresh_windows(self, now, builds, index_url, max_index, max_doc, *, coverage=None, covered=None):
        key = "windows"
        old = self.read(key)
        index_tmp = self.path(key) + ".index"
        doc_tmp = self.path(key) + ".download"
        os.makedirs(self.dir, exist_ok=True)
        try:
            download_to_file(index_url, index_tmp, meta={}, max_bytes=max_index, accept="application/json")
            doc = select_msrc_document(index_tmp, now)
            meta = {}
            if old.get("at") and old.get("doc_id") == doc["id"] and (covered is None or covered):
                meta = {"etag": old.get("etag") or "", "last_modified": old.get("last_modified") or ""}
            res = download_to_file(
                doc["url"], doc_tmp, meta=meta, max_bytes=max_doc, accept="application/json"
            )
            if res["status"] == "not_modified":
                old = dict(old)
                old.update({"at": now, "checked_at": now, "error": "", "failed_at": 0})
                self.write(key, old)
                return old
            data = parse_msrc_document(doc_tmp, builds)
            new = {
                "key": key,
                "url": doc["url"],
                "doc_id": doc["id"],
                "at": now,
                "checked_at": now,
                "etag": res.get("etag") or "",
                "last_modified": res.get("last_modified") or "",
                "size": res.get("size") or 0,
                "error": "",
                "failed_at": 0,
                "data": data,
            }
            if coverage is not None:
                new["coverage"] = coverage
            self.write(key, new)
            return new
        except FeedError as e:
            return self.keep_failed(key, old, e, now, old.get("url", ""))
        except Exception as e:  # noqa: BLE001
            degraded(log, "MSRC CVE list", e)
            return self.keep_failed(key, old, "%s: %s" % (type(e).__name__, e), now, old.get("url", ""))
        finally:
            for p in (index_tmp, doc_tmp):
                with contextlib.suppress(OSError):
                    os.unlink(p)
