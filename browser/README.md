# Inspect a wheel locally

[Open the browser inspector](https://wheel-license-audit.fastglove1024.chatgpt.site/#inspect) or serve this directory yourself with `python3 -m http.server 8000 --bind 127.0.0.1 --directory browser` from the repository root. Open http://127.0.0.1:8000/ and select a wheel. To test offline, disconnect after loading the page.

The JavaScript reads a single file through the browser File API. It computes a SHA-256 digest and reads the top-level METADATA entry. No wheel data is sent to the server. The tool shows declarations as written. It cannot verify origin, establish license obligations or validate SPDX syntax.

The inspector accepts files up to 64 MiB with a central directory up to 8 MiB and METADATA up to 2 MiB. It handles stored and deflated entries in single-volume ZIP archives without ZIP64. It requires Web Crypto and, for compressed files, a browser with raw Deflate decompression. For other files try the Python CLI.

## Compare with the CLI

From the repository root, with Node.js 24 and Python 3.9+:

```sh
python3 wheel_license_audit.py --scan ./wheels > report.json
node browser/check.mjs ./wheels report.json
```

This checks the file digest and license expression for every artifact in the report. It also checks rejection of malformed input.
