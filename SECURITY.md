# Security Policy

## Supported Versions

| Version | Supported |
| --- | --- |
| `1.x` | Yes |

## Security Architecture

`@paymos/qwik` is designed around Qwik's resumability model and zero-dependency edge execution:

- **Strict Server/Browser Boundary:** Browser-safe subpaths (`@paymos/qwik/checkout`, `@paymos/qwik/catalog`, `@paymos/qwik/problem`) never import API client, request signing, or webhook verification modules. `PaymosClient` refuses instantiation inside a browser DOM environment and hides credentials in JavaScript private class fields (`#apiKey`, `#apiSecret`) omitted from `toJSON()` and inspection output.
- **Canonical Origin Lock & SSRF Protection:** Outbound API requests are locked to `https://api.paymos.io` by default. Custom origins require explicit opt-in (`allowCustomBaseUrl: true`) and remain guarded against private/link-local/cloud-metadata IPv4/IPv6 ranges, internal TLDs, plain HTTP, embedded credentials, non-root paths, and HTTP redirects (`redirect: "manual"`).
- **Constant-Time Webhook Verification:** Verifies `X-Webhook-Signature` (`t={unix},v1={64-lower-hex}`) using Web Crypto `crypto.subtle` HMAC-SHA256 with a full-length constant-time byte XOR loop across every `(secret, v1)` pair with zero early exit, supporting dual-secret rotation and bounded replay windows.
- **Bounded Streaming I/O & Safe JSON Parsing:** Enforces byte ceilings (`maxBodyBytes`, `maxResponseBytes`), streaming body read timeouts (`408 Request Timeout`), strict UTF-8 decoding, nesting-depth limits, and prototype-pollution key rejection (`__proto__`, `constructor`, `prototype`).
- **RFC 9457 Client-Safe Errors & Secret Redaction:** All webhook HTTP errors emit hardened `application/problem+json; charset=utf-8` responses with `X-Content-Type-Options: nosniff` and `Cache-Control: no-store`, never forwarding raw internal exception messages or credentials.

## Reporting a Vulnerability

Please report security vulnerabilities privately to **security@paymos.io** (do not open public GitHub issues for security bugs).

Include a clear description, reproduction steps, and affected version. Paymos Labs acknowledges reports promptly and coordinates responsible disclosure.
