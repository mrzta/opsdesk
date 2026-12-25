"""A small streaming JSON reader for the big external lists (Debian, MSRC).

Python's json.load builds the whole 100 MB Debian list in memory (several
hundred MB). This reader keeps a 64 KiB buffer, yields object keys and reads
one small value at a time; unneeded values are skipped without constructing
objects.
"""

import json

_WS = b" \t\r\n"


class JsonStreamError(ValueError):
    pass


class JsonStream:
    def __init__(self, fileobj, chunk_size=65536):
        self.f = fileobj
        self.chunk_size = chunk_size
        self.buf = b""
        self.pos = 0
        self.eof = False

    def _refill(self):
        """Discard consumed bytes and read one more chunk. False at EOF."""
        if self.pos:
            self.buf = self.buf[self.pos :]
            self.pos = 0
        if self.eof:
            return False
        chunk = self.f.read(self.chunk_size)
        if not chunk:
            self.eof = True
            return False
        self.buf += chunk
        return True

    def _ensure(self, n=1):
        while len(self.buf) - self.pos < n and not self.eof:
            if self.pos:
                self.buf = self.buf[self.pos :]
                self.pos = 0
            chunk = self.f.read(max(self.chunk_size, n - len(self.buf)))
            if not chunk:
                self.eof = True
                break
            self.buf += chunk
        return len(self.buf) - self.pos >= n

    def peek(self):
        if not self._ensure(1):
            return -1
        return self.buf[self.pos]

    def take(self):
        if not self._ensure(1):
            raise JsonStreamError("unexpected end of JSON")
        b = self.buf[self.pos]
        self.pos += 1
        return b

    def skip_ws(self):
        while True:
            if self.pos >= len(self.buf) and not self._ensure(1):
                return
            buf = self.buf
            n = len(buf)
            i = self.pos
            while i < n and buf[i] in _WS:
                i += 1
            self.pos = i
            if i < n:
                return

    def expect(self, ch):
        self.skip_ws()
        b = self.take()
        if b != ord(ch):
            raise JsonStreamError("expected %r, got %r" % (ch, chr(b)))

    def read_string(self):
        self.skip_ws()
        b = self.take()
        if b != 34:
            raise JsonStreamError("expected a JSON string")
        raw = bytearray(b'"')
        while True:
            if self.pos >= len(self.buf) and not self._ensure(1):
                raise JsonStreamError("unterminated string")
            buf = self.buf
            n = len(buf)
            i = self.pos
            while i < n:
                c = buf[i]
                if c == 34:
                    raw.extend(buf[self.pos : i + 1])
                    self.pos = i + 1
                    try:
                        return json.loads(raw.decode("utf-8", "replace"))
                    except ValueError as e:
                        raise JsonStreamError("bad string: %s" % e) from e
                if c == 92:
                    if i + 1 >= n:
                        raw.extend(buf[self.pos : i])
                        self.pos = i
                        break
                    i += 2
                    continue
                i += 1
            else:
                raw.extend(buf[self.pos :])
                self.pos = n
                continue
            if self.pos == n:
                continue
            # escape at the end of the chunk: take the escaped byte too
            raw.extend(buf[self.pos : self.pos + 1])
            self.pos += 1
            if self._ensure(1):
                raw.extend(self.buf[self.pos : self.pos + 1])
                self.pos += 1

    def scan_value(self, collect=False):
        """Consume one value; return its raw bytes when collect is true."""
        self.skip_ws()
        if not self._ensure(1):
            raise JsonStreamError("missing value")
        first = self.buf[self.pos]
        out: list[bytes] = []
        if first == 34:  # string
            start = self.pos
            self.pos += 1
            in_str = True
            while True:
                if self.pos >= len(self.buf):
                    if collect:
                        out.append(self.buf[start:])
                    start = 0
                    if not self._refill():
                        raise JsonStreamError("unterminated string")
                buf = self.buf
                n = len(buf)
                i = self.pos
                while i < n:
                    c = buf[i]
                    if c == 92:
                        if i + 1 >= n:
                            i = n
                            break
                        i += 2
                        continue
                    if c == 34:
                        i += 1
                        if collect:
                            out.append(buf[start:i])
                            self.pos = i
                            return b"".join(out)
                        self.pos = i
                        return None
                    i += 1
                # chunk ended inside string; remember whether an escape is split
                if i == n and n and buf[n - 1] == 92 and not (n >= 2 and buf[n - 2] == 92):
                    # count trailing backslashes to see if the quote is escaped
                    k = n - 1
                    while k >= 0 and buf[k] == 92:
                        k -= 1
                    if (n - 1 - k) % 2 == 1:
                        if collect:
                            out.append(buf[start:n])
                        start = 0
                        if not self._refill():
                            raise JsonStreamError("unterminated string")
                        b = self.take()
                        if collect:
                            out.append(bytes([b]))
                        start = 0
                        continue
                if collect:
                    out.append(buf[start:n])
                start = 0
                self.pos = n
                if not self._refill():
                    raise JsonStreamError("unterminated string")
        if first in (123, 91):  # object or array
            depth = 0
            in_str = False
            escaped = False
            start = self.pos
            while True:
                if self.pos >= len(self.buf):
                    if collect:
                        out.append(self.buf[start:])
                    start = 0
                    if not self._refill():
                        raise JsonStreamError("unterminated container")
                buf = self.buf
                n = len(buf)
                i = self.pos
                esc = escaped
                while i < n:
                    c = buf[i]
                    if in_str:
                        if esc:
                            esc = False
                        elif c == 92:
                            esc = True
                        elif c == 34:
                            in_str = False
                        i += 1
                        continue
                    if c == 34:
                        in_str = True
                    elif c in (123, 91):
                        depth += 1
                    elif c in (125, 93):
                        depth -= 1
                        if depth == 0:
                            i += 1
                            if collect:
                                out.append(buf[start:i])
                                self.pos = i
                                return b"".join(out)
                            self.pos = i
                            return None
                    i += 1
                escaped = esc
                if collect:
                    out.append(buf[start:n])
                start = 0
                self.pos = n
                if not self._refill():
                    raise JsonStreamError("unterminated container")
        # primitive: number, true, false, null
        start = self.pos
        while True:
            if self.pos >= len(self.buf):
                if collect:
                    out.append(self.buf[start:])
                    start = 0
                if not self._refill():
                    break
            buf = self.buf
            n = len(buf)
            i = self.pos
            while i < n and buf[i] not in b",}] \t\r\n":
                i += 1
            if i < n:
                if collect:
                    out.append(buf[start:i])
                self.pos = i
                return b"".join(out) if collect else None
            if collect:
                out.append(buf[start:n])
            start = 0
            self.pos = n
            if not self._refill():
                break
        return b"".join(out) if collect else None

    def read_value(self):
        raw = self.scan_value(True)
        return json.loads(raw.decode("utf-8", "replace"))

    def keys(self):
        """Yield object keys; the caller must consume each value before next()."""
        self.expect("{")
        self.skip_ws()
        if self.peek() == ord("}"):
            self.take()
            return
        while True:
            key = self.read_string()
            self.skip_ws()
            self.expect(":")
            yield key
            self.skip_ws()
            c = self.peek()
            if c == ord(","):
                self.take()
                self.skip_ws()
                continue
            if c == ord("}"):
                self.take()
                return
            raise JsonStreamError("expected , or } in object")

    def array_values(self):
        """Yield raw JSON bytes for each value in an array."""
        self.expect("[")
        self.skip_ws()
        if self.peek() == ord("]"):
            self.take()
            return
        while True:
            yield self.scan_value(True)
            self.skip_ws()
            c = self.peek()
            if c == ord(","):
                self.take()
                self.skip_ws()
                continue
            if c == ord("]"):
                self.take()
                return
            raise JsonStreamError("expected , or ] in array")
