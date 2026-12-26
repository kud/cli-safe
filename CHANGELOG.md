# Changelog

All notable changes to this project are documented here.

---

## 0.1.0 — Unreleased

A prototype: not published on npm and not in use.

### Highlights

- **Terminal-safe text.** `sanitizeForTerminal` removes every escape sequence and control character a terminal would act on, in 7-bit and 8-bit forms, with an option to keep colours; `isTTYSafe` tells an interactive terminal from a file or pipe.
- **Secret files.** `writeSecretFile` writes 0600 from the first byte, atomically, creating missing directories 0700; `readSecretFile` warns, throws or reports when a file is readable beyond its owner.
- **URL safety.** `safePathSegment` and `joinUrlPath` keep each value to exactly one path segment; `assertSameOrigin`, `assertSecureBaseUrl`, `stripAuthOnCrossOriginRedirect` and `safeFetch` keep credentials on the origin and scheme they were meant for.
- **Shell and AppleScript quoting.** `shellQuote`, `shellJoin` and `appleScriptString`, for the cases where an argument array is not an option.
- **Messages that repeat nothing.** No error or warning contains any part of the value it refuses, including where `Headers`, `Request` or the file system would have quoted it.

### Security

Corrected while still a prototype:

- Error messages carried refused path segments, URL schemes and hosts, file paths, and, through Node's own errors, header values, URL credentials and secret data of the wrong type.
- `allowLocalhost` accepted `*.localhost`, which the system resolver may send elsewhere. It now means `localhost`, `127.0.0.0/8` and `[::1]` only.
- `safeFetch` had no redirect cap with `maxRedirects: NaN` or `Infinity`. Anything but a whole number of 0 or more is now refused.
- `safeFetch` followed a redirect from `http:` to `data:` and other schemes, and accepted credentials in a URL. Both are refused.
- `writeSecretFile` could change the mode of directories it had not created, up to the root, if `mkdir` reported its first directory under another spelling.
- `joinUrlPath` could return a `//host` path from a base such as `/.//host`, and dropped every segment after a base such as `mailto:`.
- `assertSameOrigin` accepted `blob:` URLs of the same origin.
