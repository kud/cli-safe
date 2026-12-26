// URLs that carry credentials.
//
// ⚠ AN AUTHENTICATED CLIENT MUST NOT BE STEERABLE. Every request it makes
// carries a token, so whatever decides where a request goes decides who gets
// the token. A path segment that smuggles `/`, `..` or `?` turns "read item 7"
// into a request to any endpoint the account can reach; URL parsing collapses
// `..` before the request leaves, so encoding alone is not enough. A link or a
// redirect from the server can point at another host; a base URL can be plain
// HTTP, where anyone on the network reads the token.

import { UnsafeInputError } from "./errors.js"

// A blob: URL reports the origin of whatever made it, not one of its own.
const originOf = (url: URL): string => (url.protocol === "blob:" ? "null" : url.origin)

/**
 * Whether two URLs have the same scheme, host and port. A URL without an origin
 * matches nothing, itself included.
 */
const sameOrigin = (a: URL, b: URL): boolean =>
  originOf(a) !== "null" && originOf(a) === originOf(b)

const isHttp = (url: URL): boolean =>
  url.protocol === "https:" || url.protocol === "http:"

const parse = (value: string | URL, what: string, base?: string | URL): URL => {
  if (value instanceof URL) return new URL(value.href)
  try {
    return new URL(value, base)
  } catch {
    throw new UnsafeInputError("INVALID_URL", `Invalid ${what}: not a URL`)
  }
}

/**
 * One path segment, percent-encoded, that cannot become more or less than one
 * segment.
 *
 * Refuses the empty string, `.` and `..`, and anything containing `/`, `\` or
 * NUL: those are mistakes or attempts to reach another path, and are better
 * refused than silently encoded. Numbers are accepted when finite.
 */
export const safePathSegment = (value: string | number): string => {
  let s: string
  if (typeof value === "number" && Number.isFinite(value)) s = String(value)
  else if (typeof value === "string") s = value
  else
    throw new UnsafeInputError(
      "UNSAFE_PATH_SEGMENT",
      "Invalid path segment: expected a string or a finite number",
    )
  if (s === "" || s === "." || s === "..")
    throw new UnsafeInputError(
      "UNSAFE_PATH_SEGMENT",
      'Invalid path segment: empty, "." and ".." are not allowed',
    )
  if (/[/\\\0]/.test(s))
    throw new UnsafeInputError(
      "UNSAFE_PATH_SEGMENT",
      'Invalid path segment: "/", "\\" and NUL are not allowed',
    )
  try {
    return encodeURIComponent(s)
  } catch {
    throw new UnsafeInputError(
      "UNSAFE_PATH_SEGMENT",
      "Invalid path segment: not well-formed Unicode",
    )
  }
}

/**
 * Append path segments to a base, each through `safePathSegment`.
 *
 * `base` is an absolute URL (its query and fragment are kept) or a path that
 * starts with `/`. Exactly one `/` separates the base from the first segment.
 * Refused: a URL with no path to append to (`mailto:`), and a path that is, or
 * once `..` is resolved becomes, `//host`.
 *
 *     joinUrlPath("https://ci.example.com/api/", "job", name, 7)
 *     // "https://ci.example.com/api/job/<name, encoded>/7"
 */
export const joinUrlPath = (
  base: string | URL,
  ...segments: Array<string | number>
): string => {
  const encoded = segments.map(safePathSegment)
  const join = (prefix: string) =>
    encoded.length === 0
      ? prefix
      : `${prefix.replace(/\/+$/, "")}/${encoded.join("/")}`
  const pathOnly =
    typeof base === "string" && base.startsWith("/") && !/^[/\\]{2}/.test(base)
  const url = pathOnly ? new URL(base, "http://path.invalid") : parse(base, "base URL")
  if (
    pathOnly
      ? url.host !== "path.invalid" || url.pathname.startsWith("//")
      : !url.href.startsWith(`${url.protocol}/`)
  )
    throw new UnsafeInputError("INVALID_URL", "Invalid base URL: no path to append to")
  url.pathname = join(url.pathname)
  return pathOnly ? url.pathname + url.search + url.hash : url.href
}

/**
 * Resolve `url` against `base` and make sure it has the same origin (scheme,
 * host and port). Returns the resolved URL.
 *
 * Use it before following a link the server returned, so the credentials
 * attached for `base` are never sent elsewhere. An `https` base and an `http`
 * link are different origins, so a downgrade is refused too. URLs without an
 * origin (`file:`, `data:`, `blob:`) never match.
 */
export const assertSameOrigin = (url: string | URL, base: string | URL): URL => {
  const b = parse(base, "base URL")
  const u = parse(url, "URL", b)
  if (!sameOrigin(u, b))
    throw new UnsafeInputError(
      "CROSS_ORIGIN",
      "Refusing a URL on another origin than its base: credentials would leave with it",
    )
  return u
}

// `hostname` comes from a parsed http URL, so it is lower case and every numeric
// spelling of an IPv4 address (127.1, 0x7f.1, 0177.0.0.1, 2130706433, a trailing
// dot) is already four decimal parts: those are 127.0.0.0/8 and accepted.
//
// Refused on purpose, because where they lead is up to something else:
// - `*.localhost` and `localhost.`, which Node hands to the system resolver, and
//   that may ask the network;
// - IPv4-mapped IPv6 ([::ffff:127.0.0.1]) and 0.0.0.0 or [::], whose routing
//   depends on the operating system.
const isLoopback = (hostname: string): boolean =>
  hostname === "localhost" ||
  hostname === "[::1]" ||
  /^127\.\d{1,3}\.\d{1,3}\.\d{1,3}$/.test(hostname)

export interface AssertSecureBaseUrlOptions {
  /**
   * Allow `http:` for `localhost`, 127.0.0.0/8 and [::1], and nothing else: not
   * `*.localhost`, `localhost.` or an IPv4-mapped address. Default false.
   */
  allowLocalhost?: boolean
  /**
   * "throw" (the default) raises on plain HTTP; "warn" emits a process
   * warning and carries on. Anything other than http or https always throws.
   */
  onInsecure?: "throw" | "warn"
}

/**
 * Check a base URL that credentials will be sent to: it must be `https:`,
 * or `http:` on a loopback host when `allowLocalhost` is set. Returns the
 * parsed URL: use that one, since other parsers may read `0177.0.0.1` as another
 * address.
 */
export const assertSecureBaseUrl = (
  url: string | URL,
  options: AssertSecureBaseUrlOptions = {},
): URL => {
  const { allowLocalhost = false, onInsecure = "throw" } = options
  const u = parse(url, "base URL")
  if (u.protocol === "https:") return u
  if (u.protocol !== "http:")
    throw new UnsafeInputError(
      "INSECURE_URL",
      "Unsupported base URL scheme: expected https:",
    )
  if (allowLocalhost && isLoopback(u.hostname)) return u
  const message =
    "The base URL is plain HTTP: credentials sent to it can be read on the network; use https:"
  if (onInsecure === "warn") {
    process.emitWarning(message, { code: "INSECURE_URL" })
    return u
  }
  throw new UnsafeInputError("INSECURE_URL", message)
}

/** Headers removed by default when a request moves to another origin. */
export const CREDENTIAL_HEADERS: readonly string[] = [
  "authorization",
  "proxy-authorization",
  "cookie",
]

export interface StripAuthOptions {
  /**
   * More header names to drop, e.g. "x-api-key" or "private-token". Fetch
   * already drops Authorization on a cross-origin redirect, but not these.
   */
  sensitiveHeaders?: readonly string[]
}

// The errors of Headers and Request quote the header value, the method or the URL
// they refuse, credentials included.
const withoutValues = <T>(message: string, run: () => T): T => {
  try {
    return run()
  } catch {
    throw new TypeError(message)
  }
}

const copyHeaders = (headers: ConstructorParameters<typeof Headers>[0]): Headers =>
  withoutValues(
    "Invalid headers: a name or a value is not allowed in HTTP",
    () => new Headers(headers),
  )

/**
 * The headers to send to `to`, given those sent to `from`: a copy, with
 * credential headers removed when the origin changes.
 */
export const stripAuthOnCrossOriginRedirect = (
  headers: ConstructorParameters<typeof Headers>[0],
  from: string | URL,
  to: string | URL,
  options: StripAuthOptions = {},
): Headers => {
  const out = copyHeaders(headers)
  const f = parse(from, "URL")
  const t = parse(to, "URL", f)
  if (!sameOrigin(f, t))
    withoutValues("Invalid sensitiveHeaders: a name is not allowed in HTTP", () => {
      for (const name of [...CREDENTIAL_HEADERS, ...(options.sensitiveHeaders ?? [])])
        out.delete(name)
    })
  return out
}

export interface SafeFetchOptions extends StripAuthOptions {
  /** The fetch to use. Default `globalThis.fetch`. */
  fetch?: typeof fetch
  /**
   * Maximum redirects to follow: a whole number, 0 for none. Anything else, NaN
   * and Infinity included, throws a `RangeError` before any request. Default 5.
   */
  maxRedirects?: number
  /** Refuse any redirect to another origin instead of following it without credentials. Default false. */
  sameOriginOnly?: boolean
}

const REDIRECTS = new Set([301, 302, 303, 307, 308])

const refuseUserInfo = (url: URL, what: string): URL => {
  if (url.username !== "" || url.password !== "")
    throw new UnsafeInputError(
      "INVALID_URL",
      `Invalid ${what}: credentials belong in a header, not in the URL`,
    )
  return url
}

/**
 * `fetch`, following redirects itself so credentials never leave the origin
 * they were meant for.
 *
 * - On a move to another origin, `Authorization`, `Proxy-Authorization`,
 *   `Cookie` and every `sensitiveHeaders` name are dropped (or, with
 *   `sameOriginOnly`, the redirect is refused).
 * - A redirect from `https:` to `http:` is refused, and so is one to any other
 *   scheme.
 * - Credentials in the URL, or in the target of a redirect, are refused.
 * - A 307 or 308 to another origin that would resend a request body is
 *   refused: the body may hold the credentials.
 * - 303, and 301/302 after a POST, continue as GET without a body, as
 *   browsers do.
 *
 * What `fetch` raises once a request is under way is passed on unchanged.
 */
export const safeFetch = async (
  input: string | URL,
  init: RequestInit = {},
  options: SafeFetchOptions = {},
): Promise<Response> => {
  const doFetch = options.fetch ?? globalThis.fetch
  const maxRedirects = options.maxRedirects ?? 5
  if (!Number.isSafeInteger(maxRedirects) || maxRedirects < 0)
    throw new RangeError("maxRedirects must be a whole number, 0 or more")
  let url = refuseUserInfo(parse(input, "URL"), "URL")
  let method = (init.method ?? "GET").toUpperCase()
  let body = init.body
  let headers = copyHeaders(init.headers)
  // Built only to be checked. The body is left out, as a stream reads only once,
  // and the signal, as it would gain a listener.
  withoutValues(
    "Invalid request: fetch does not accept one of its options",
    () => new Request(url, { ...init, method, headers, body: undefined, signal: undefined }),
  )

  for (let hop = 0; ; hop++) {
    const response = await doFetch(url, {
      ...init,
      method,
      body,
      headers,
      redirect: "manual",
    })
    const location = response.headers.get("location")
    if (!REDIRECTS.has(response.status) || location === null) return response

    await response.body?.cancel()
    if (hop >= maxRedirects)
      throw new UnsafeInputError(
        "TOO_MANY_REDIRECTS",
        "Too many redirects: maxRedirects was reached",
      )

    const next = refuseUserInfo(
      parse(location, "redirect location", url),
      "redirect location",
    )
    const crossOrigin = !sameOrigin(next, url)
    if (url.protocol === "https:" && next.protocol !== "https:")
      throw new UnsafeInputError(
        "INSECURE_REDIRECT",
        "Refusing a redirect away from https:",
      )
    if (crossOrigin && options.sameOriginOnly)
      throw new UnsafeInputError(
        "CROSS_ORIGIN",
        "Refusing a redirect to another origin",
      )
    if (!isHttp(next))
      throw new UnsafeInputError(
        "INSECURE_REDIRECT",
        "Refusing a redirect to a scheme other than http: and https:",
      )

    const status = response.status
    if (
      (status === 303 && method !== "HEAD") ||
      ((status === 301 || status === 302) && method === "POST")
    ) {
      method = "GET"
      body = undefined
      for (const name of ["content-type", "content-length", "content-encoding", "content-language", "content-location"])
        headers.delete(name)
    } else if (crossOrigin && body !== undefined && body !== null) {
      throw new UnsafeInputError(
        "CROSS_ORIGIN",
        "Refusing to resend a request body to another origin",
      )
    }

    headers = stripAuthOnCrossOriginRedirect(headers, url, next, options)
    url = next
  }
}
