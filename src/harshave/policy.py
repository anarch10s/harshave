"""Validate HAR 1.2 and build a fresh document and its preview together."""

import json
import math
import re
from datetime import datetime, timezone
from urllib.parse import urlsplit

LIMIT = 16 * 1024 * 1024
EPOCH = datetime(2000, 1, 1, tzinfo=timezone.utc)
METHODS = ("GET", "POST", "PUT", "DELETE", "HEAD", "PATCH", "OPTIONS", "TRACE", "CONNECT")
PHASES = ("blocked", "dns", "connect", "send", "wait", "receive", "ssl")


class Invalid(ValueError):
    pass


def require(condition, message="invalid HAR structure or field type"):
    if not condition:
        raise Invalid(message)


def unique(pairs):
    obj = {}
    for key, value in pairs:
        require(key not in obj, "duplicate JSON key")
        obj[key] = value
    return obj


def finite(token):
    value = float(token)
    require(math.isfinite(value), "non-finite number")
    return value


def field(obj, key, kind=str):
    require(isinstance(obj, dict) and isinstance(obj.get(key), kind))
    return obj[key]


def duration(value, optional=False):
    require(type(value) in (int, float) and
            (0 <= value <= 86_400_000 or (optional and value == -1)),
            "invalid duration")
    return value


def validate_pairs(obj, key):
    items = field(obj, key, list)
    for item in items:
        field(item, "name")
        field(item, "value")
    return len(items)


def safe_url(raw, hosts, index):
    require(not any(c.isspace() or ord(c) < 32 or c == '\\' for c in raw),
            "unsupported URL")
    try:
        url = urlsplit(raw)
        host = url.hostname
        port = url.port
    except ValueError:
        raise Invalid("unsupported URL") from None
    require(url.scheme in ("http", "https") and host and host.rstrip(".")
            and port != 0 and not url.netloc.endswith(":")
            and "%" not in host and url.netloc.count("@") <= 1,
            "unsupported URL")
    alias = hosts.setdefault(host.lower().rstrip("."), f"host-{len(hosts)+1:02}.invalid")
    return f"https://{alias}/path-{index:04}"


def start(entry):
    raw = field(entry, "startedDateTime")
    require(re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}"
                         r"(?:\.[0-9]+)?(?:Z|[+-][0-9]{2}:[0-5][0-9])", raw),
            "invalid timestamp")
    return datetime.fromisoformat(raw).astimezone(timezone.utc)


def prepare(path):
    require(path.is_file(), "expected a regular input file")
    with path.open("rb") as source:
        data = source.read(LIMIT + 1)
    require(len(data) <= LIMIT, "input exceeds 16 MiB")
    root = json.loads(data.decode("utf-8"), object_pairs_hook=unique,
                      parse_float=finite, parse_constant=finite)
    log = field(root, "log", dict)
    require(field(log, "version") == "1.2", "expected HAR 1.2")
    creator = field(log, "creator", dict)
    field(creator, "name")
    field(creator, "version")
    entries = field(log, "entries", list)
    require(len(entries) <= 10000, "too many entries")
    starts = [start(entry) for entry in entries]
    origin = min(starts, default=EPOCH)
    hosts = {}
    clean = []
    headers = cookies = bodies = queries = redirects = 0
    for index, (entry, stamp) in enumerate(zip(entries, starts), 1):
        request = field(entry, "request", dict)
        response = field(entry, "response", dict)
        content = field(response, "content", dict)
        field(entry, "cache", dict)
        for side in (request, response):
            field(side, "httpVersion")
            headers += validate_pairs(side, "headers")
            cookies += validate_pairs(side, "cookies")
            for key in ("headersSize", "bodySize"):
                require(field(side, key, int) >= -1 and type(side[key]) is int)
        require(type(field(content, "size", int)) is int and content["size"] >= 0)
        field(content, "mimeType")
        if "compression" in content:
            require(type(content["compression"]) is int)
        field(response, "statusText")
        redirects += bool(field(response, "redirectURL"))
        queries += validate_pairs(request, "queryString")
        if "postData" in request:
            post = field(request, "postData", dict)
            field(post, "mimeType")
            require(not ("text" in post and "params" in post))
            if "text" in post:
                field(post, "text")
            if "params" in post:
                for param in field(post, "params", list):
                    field(param, "name")
            bodies += 1
        if "text" in content:
            field(content, "text")
            bodies += 1

        method = field(request, "method")
        require(method in METHODS, "unsupported HTTP method")
        status = field(response, "status", int)
        require(type(status) is int and 100 <= status <= 599, "invalid HTTP status")
        times = field(entry, "timings", dict)
        phases = {}
        for key in PHASES:
            optional = key not in ("send", "wait", "receive")
            if key in times or not optional:
                phases[key] = duration(times.get(key), optional)
        offset = stamp - origin
        require(offset.days < 366, "capture span exceeds limit")
        common = dict(httpVersion="", cookies=[], headers=[], headersSize=-1, bodySize=-1)
        clean.append({
            "startedDateTime": (EPOCH + offset).isoformat().replace("+00:00", "Z"),
            "time": duration(entry.get("time")),
            "request": dict(common, method=method, queryString=[],
                            url=safe_url(field(request, "url"), hosts, index)),
            "response": dict(common, status=status, statusText="", redirectURL="",
                             content={"size": 0, "mimeType": "application/octet-stream"}),
            "cache": {}, "timings": phases,
        })

    result = {"log": {"version": "1.2", "creator": {"name": "harshave", "version": "0.1.0"},
                      "entries": clean}}
    def count(n, noun):
        return f"{n} {noun}{'' if n == 1 else 's'}"

    summary = (
        f"{count(len(clean), 'request')} kept (order, methods, statuses, relative starts, timings)\n"
        f"{count(headers, 'header')} dropped, {bodies} {'body' if bodies == 1 else 'bodies'} dropped, "
        f"{count(len(hosts), 'host')} replaced, {count(len(clean), 'path')} replaced\n"
        f"{count(cookies, 'cookie')} dropped, {count(queries, 'query item')} dropped, "
        f"{count(redirects, 'redirect')} dropped\n"
        "All other source fields dropped, including comments and extensions."
    )
    return result, summary
