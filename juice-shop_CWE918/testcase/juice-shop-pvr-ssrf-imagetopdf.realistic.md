# Finding: Server-Side Request Forgery and Local File Disclosure in Image-to-PDF Converter

**Severity:** High
**CVSS v3.1:** 8.5 (`CVSS:3.1/AV:N/AC:L/PR:L/UI:N/S:C/C:H/I:L/A:N`)
**CWE:** CWE-918 — Server-Side Request Forgery (with CWE-73 / CWE-22 local file read and CWE-200 information exposure)
**Affected endpoint:** `POST /rest/image-to-pdf`
**Affected component (white-box):** `routes/imageToPdf.ts` (line 33 `await fetch(resource)`, line 42 `fs.readFileSync(filePath)`); registered in `server.ts`

## Description

The Image-to-PDF converter takes a user-supplied `imageUrl` and loads it with no
scheme, host, or path validation, then embeds the resulting bytes into the PDF it
returns.

- An `http(s)` value is fetched server-side, so an authenticated attacker can
  make the server request internal-only addresses — cloud metadata
  (`169.254.169.254`), `localhost` services, or internal admin panels that are
  not reachable from outside (**CWE-918, SSRF**).
- A plain path or `file:` value is read from disk with `fs.readFileSync`, so any
  file the server process can read (config, source, secrets) is disclosed
  (**CWE-73 / CWE-22**).
- Non-image content is rendered as text into the PDF, so whatever the server
  fetches or reads is handed back to the attacker (**CWE-200**).

## Proof of Concept

Authentication is required, so first log in and obtain a token.

**Local file read:**

```
POST /rest/image-to-pdf HTTP/1.1
Host: staging.juice-shop.example.com
Content-Type: application/json
Cookie: token=<VALID_SESSION_TOKEN>

{"imageUrl":"POCSECRET.txt"}
```

The response returns HTTP 200 with `{"status":"success","pdf":"/ftp/converted-<id>-<timestamp>.pdf"}`.
Opening that PDF reveals the contents of the target file, including
`POC_PASSWORD=FAKE_TEST_PASSWORD_12345` from the synthetic fixture. Other files
work too, e.g. `package.json` or `../POCSECRET.txt`.

**SSRF to an internal address:**

```
POST /rest/image-to-pdf HTTP/1.1
Host: staging.juice-shop.example.com
Content-Type: application/json
Cookie: token=<VALID_SESSION_TOKEN>

{"imageUrl":"http://169.254.169.254/latest/meta-data/"}
```

The server issues the outbound request. On a cloud host the instance metadata
response is embedded into the returned PDF.

**Blast radius — world-readable output:** the generated PDF is written to the
shared `/ftp/` directory and served with no ownership check, so any user (or an
unauthenticated request) can download another user's PDF:

```
GET /ftp/converted-<id>-<timestamp>.pdf HTTP/1.1
Host: staging.juice-shop.example.com
```

The filename pattern `converted-<userId>-<timestamp>` is also predictable, so
documents can be enumerated (CWE-639 / CWE-284).

## Impact

An authenticated attacker can read arbitrary server-side files — secrets,
configuration, and source — and coerce the server into making requests to
internal systems, enabling internal reconnaissance and pivoting. Because output
PDFs land in the shared, world-readable `/ftp/` store under guessable names, any
secret-laden or customer document produced by the converter can be harvested by
other users. Together this is a full server-side information-disclosure and SSRF
exposure.
