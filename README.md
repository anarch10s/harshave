# harshave

Local HAR redaction you can inspect before sharing.

A HAR attached to a bug report can expose credentials and private content.

## Try it

Install from the repository with Python 3.11+ in a virtual environment.
The CLI uses only the standard library and works offline.

```console
$ python -m pip install .
$ harshave check examples/demo.har
2 requests kept (order, methods, statuses, relative starts, timings)
4 headers dropped, 3 bodies dropped, 1 host replaced, 2 paths replaced
4 cookies dropped, 2 query items dropped, 1 redirect dropped
All other source fields dropped, including comments and extensions.
$ harshave scrub examples/demo.har -o share.har
2 requests kept (order, methods, statuses, relative starts, timings)
4 headers dropped, 3 bodies dropped, 1 host replaced, 2 paths replaced
4 cookies dropped, 2 query items dropped, 1 redirect dropped
All other source fields dropped, including comments and extensions.
```

Both commands rebuild the same document in memory. Only scrub writes it.
Counts cover header and cookie records, request postData objects and response
content.text fields (even empty), distinct hosts, one path per entry,
queryString records and nonempty redirectURL fields.

## Output contract

The following list covers all required HAR 1.2 fields in the output.

- **log** contains version 1.2, a fixed creator (harshave, 0.1.0) and ordered entries.
- **Each entry** contains startedDateTime relative to the earliest start,
  anchored at 2000-01-01 UTC with microsecond precision, time in milliseconds,
  request, response, empty cache and timings. Timings keep send, wait and
  receive plus optional blocked, dns, connect and ssl when present.
- **Request and response** have empty httpVersion, cookies and headers,
  with headersSize and bodySize set to -1 (unknown).
- **Request** keeps method and has empty queryString. Its url looks like
  `https://host-01.invalid/path-0001`. Lowercased hosts without trailing dots
  get labels in first-seen order. Every entry gets a new path.
- **Response** keeps status, clears statusText and redirectURL, and sets
  content.size to 0 and content.mimeType to application/octet-stream.

Everything else is discarded, including userinfo, ports, fragments, payloads
(including base64), IPs, page metadata, comments, stacks and nested extensions.

## Limits

Accepts regular UTF-8 HAR 1.2 JSON files up to 16 MiB and 10,000 entries.
Duplicate keys and non-finite numbers fail. Validation targets core fields,
not the full schema of discarded metadata. Use absolute HTTP(S) URLs,
GET/POST/PUT/PATCH/DELETE/HEAD/OPTIONS/TRACE/CONNECT, integer statuses
100–599 and timezone-qualified timestamps spanning less than 366 days.
Failed requests with status 0 are rejected. Durations range from 0 to
86,400,000 ms, with -1 allowed for optional phases.

Scrub stages a complete file in the destination directory and publishes it
with a hard link. This requires hard-link support and a new output name.
Exit codes are 0 for success, 1 for input or filesystem errors and 2 for
command syntax errors.

**Review the output before sharing.** Order, host relationships, methods,
statuses and timing patterns can still identify activity.

## Development

After installation run `python -m unittest discover -s tests -v`.
Build with `python -m pip wheel --no-deps . -w dist` or `uv build --wheel`.
