"""Bridge pool: parsing, dedup, persistence."""
import json
import os
import re
import time

FP_RE = re.compile(r"^[0-9A-Fa-f]{40}$")
TYPES = ("webtunnel", "obfs4", "vanilla")

# Priority for selection: webtunnel first, then obfs4, vanilla last.
TYPE_PRIORITY = {"webtunnel": 0, "obfs4": 1, "vanilla": 2}


URL_RE = re.compile(r"url=(\S+)")


def probe_addr(btype: str, addr: str, line: str) -> str:
    """Address to TCP-prefilter. For webtunnel the bridge address is often a
    placeholder (RFC 3849 2001:db8::/32) and the real endpoint lives in url=."""
    if btype == "webtunnel":
        m = URL_RE.search(line)
        if m:
            from urllib.parse import urlparse
            u = urlparse(m.group(1))
            if u.hostname:
                return f"[{u.hostname}]:{u.port or 443}"
    return addr


def parse_line(raw: str):
    """Parse a tor bridge line. Returns dict or None."""
    line = raw.strip()
    if not line or line.startswith("#"):
        return None
    parts = line.split()
    if parts[0] in ("obfs4", "webtunnel"):
        btype = parts[0]
        rest = parts[1:]
    else:
        btype = "vanilla"
        rest = parts
    if len(rest) < 2:
        return None
    addr, fp = rest[0], rest[1]
    if not FP_RE.match(fp):
        return None
    return {
        "line": line,
        "type": btype,
        "fingerprint": fp.upper(),
        "addr": addr,
        "probe": probe_addr(btype, addr, line),
    }


def split_host_port(addr: str):
    """'1.2.3.4:443' or '[v6::1]:443' -> (host, port)."""
    if addr.startswith("["):
        host, _, rest = addr[1:].partition("]")
        return host, int(rest.lstrip(":"))
    host, _, port = addr.rpartition(":")
    return host, int(port)


class Pool:
    def __init__(self, path: str, stale_ttl_d: int = 7):
        self.path = path
        self.stale_ttl = stale_ttl_d * 86400
        self.bridges = {}  # key -> record
        self.sources = {}  # url -> {last_ok, last_count, last_error}
        self.load()

    @staticmethod
    def key(rec) -> str:
        return f"{rec['fingerprint']}@{rec['addr']}"

    def load(self):
        try:
            with open(self.path) as f:
                data = json.load(f)
            self.bridges = data.get("bridges", {})
            self.sources = data.get("sources", {})
            # migrate records created by older versions
            for b in self.bridges.values():
                b.setdefault("probe", probe_addr(b["type"], b["addr"], b["line"]))
        except (OSError, ValueError):
            pass

    def save(self):
        tmp = self.path + ".tmp"
        os.makedirs(os.path.dirname(self.path), exist_ok=True)
        with open(tmp, "w") as f:
            json.dump({"bridges": self.bridges, "sources": self.sources}, f, indent=1)
        os.replace(tmp, self.path)

    def merge(self, lines, source: str):
        """Merge bridge lines from a source. Returns number of new bridges."""
        now = time.time()
        seen_keys = set()
        added = 0
        for raw in lines:
            rec = parse_line(raw)
            if not rec:
                continue
            key = self.key(rec)
            seen_keys.add(key)
            cur = self.bridges.get(key)
            if cur is None:
                rec.update(
                    status="new",
                    sources=[source],
                    first_seen=now,
                    last_seen_in_source=now,
                    last_test=0,
                    last_ok=0,
                )
                self.bridges[key] = rec
                added += 1
            else:
                cur["last_seen_in_source"] = now
                cur["line"] = rec["line"]  # params (cert=...) may change
                if source not in cur["sources"]:
                    cur["sources"].append(source)
                if cur["status"] == "stale":
                    cur["status"] = "new"
        src = self.sources.setdefault(source, {})
        src.update(last_ok=now, last_count=len(seen_keys), last_error=None)
        return added

    def source_failed(self, source: str, error: str):
        src = self.sources.setdefault(source, {})
        src["last_error"] = error
        src.setdefault("last_ok", 0)
        src.setdefault("last_count", 0)

    def mark_stale_and_gc(self):
        """Bridges missing from all sources past TTL get stale/removed."""
        now = time.time()
        remove = []
        for key, b in self.bridges.items():
            age = now - b["last_seen_in_source"]
            if age > self.stale_ttl:
                if b["status"] in ("new", "blocked", "stale") and b["last_ok"] < b["last_seen_in_source"]:
                    remove.append(key)
                elif b["status"] != "stale":
                    b["status"] = "stale"
        for key in remove:
            del self.bridges[key]
        return len(remove)

    def set_status(self, key: str, status: str, ok: bool = False):
        b = self.bridges.get(key)
        if not b:
            return
        now = time.time()
        b["status"] = status
        b["last_test"] = now
        if ok:
            b["last_ok"] = now

    def candidates(self, exclude_keys=(), types=TYPES):
        """Untested/non-blocked bridges ordered by type priority then freshness."""
        out = []
        for key, b in self.bridges.items():
            if key in exclude_keys or b["type"] not in types:
                continue
            if b["status"] in ("new", "verified"):
                out.append((TYPE_PRIORITY[b["type"]], -b["last_seen_in_source"], key))
        out.sort()
        return [k for _, _, k in out]

    def blocked_retryable(self, older_than_s: float = 86400):
        """Blocked bridges eligible for a second chance."""
        now = time.time()
        return [
            k
            for k, b in self.bridges.items()
            if b["status"] == "blocked" and now - b["last_test"] > older_than_s
        ]

    def stats(self):
        s = {"total": len(self.bridges), "verified": 0, "blocked": 0, "new": 0, "stale": 0}
        for b in self.bridges.values():
            s[b["status"]] = s.get(b["status"], 0) + 1
        return s
