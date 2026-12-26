// Nothing the library throws or emits may repeat what it was given. The canary
// stands for a token, and reaches every function through every argument it can.

import fs from "node:fs"
import os from "node:os"
import path from "node:path"
import { afterAll, beforeAll, beforeEach, describe, expect, it, vi } from "vitest"
import {
  appleScriptString,
  assertSameOrigin,
  assertSecureBaseUrl,
  joinUrlPath,
  readSecretFile,
  safeFetch,
  safePathSegment,
  sanitizeForTerminal,
  shellJoin,
  shellQuote,
  stripAuthOnCrossOriginRedirect,
  writeSecretFile,
} from "../src/index.js"

const CANARY = "fakecanary42"
const NUMBER = 424242424242

let root: string
let loose: string
const emitted: string[] = []

beforeAll(() => {
  root = fs.mkdtempSync(path.join(os.tmpdir(), "cli-safe-"))
  loose = path.join(root, CANARY)
  fs.writeFileSync(loose, CANARY)
  fs.chmodSync(loose, 0o644)
  vi.spyOn(process, "emitWarning").mockImplementation((warning) => {
    emitted.push(String(warning))
  })
})

beforeEach(() => {
  emitted.length = 0
})

afterAll(() => {
  vi.restoreAllMocks()
  fs.rmSync(root, { recursive: true, force: true })
})

// Everything a log would show of an error: message, stack and causes.
const textOf = (error: unknown): string => {
  const parts: string[] = []
  for (let e = error; e instanceof Error; e = e.cause) parts.push(String(e), e.stack ?? "")
  return parts.join("\n")
}

const expectClean = (text: string) => {
  expect(text).not.toBe("")
  // A URL parser lower-cases hosts and schemes, so compare without case.
  expect(text.toLowerCase()).not.toContain(CANARY)
  expect(text).not.toContain(String(NUMBER))
  expect(text).not.toMatch(/user:|password|[\x7F-\x9F]/)
}

const redirectingTo = (location: string) =>
  (async () => new Response(null, { status: 302, headers: { location } })) as unknown as typeof fetch

const a = "https://a.example/"

const refusals: Record<string, () => unknown> = {
  "segment with a slash": () => safePathSegment(`${CANARY}+abc/def==`),
  "segment with a slash and C1 controls": () => safePathSegment(`${CANARY}/\x7F\x9B31m`),
  "segment with NUL": () => safePathSegment(`${CANARY}\0`),
  "ill-formed segment": () => safePathSegment(`${CANARY}\uD800`),
  "segment of the wrong type": () => safePathSegment({ token: CANARY } as never),
  "joined segment with a query": () => joinUrlPath("https://x.example", `a/b?access_token=${CANARY}`),
  "unparseable base": () => joinUrlPath(`${CANARY} not a url`, "x"),
  "base without a path": () => joinUrlPath(`user:${CANARY}@host`, "x"),
  "same origin, credentials without a scheme": () => assertSameOrigin(`${CANARY}:password@host`, a),
  "same origin, token split by a slash": () => assertSameOrigin(`https://${CANARY}/x@host.example`, a),
  "same origin, base token split by a slash": () => assertSameOrigin(a, `https://${CANARY}/x@host.example`),
  "base URL, user name without a scheme": () => assertSecureBaseUrl("user:password@host"),
  "base URL, token without a scheme": () => assertSecureBaseUrl(`${CANARY}:password@host`),
  "base URL, token split by a slash": () => assertSecureBaseUrl(`http://${CANARY}/x@host.example`),
  "base URL, unparseable": () => assertSecureBaseUrl(CANARY),
  "header value": () =>
    stripAuthOnCrossOriginRedirect({ authorization: `Bearer ${CANARY}\nx` }, a, "/b"),
  "header name": () => stripAuthOnCrossOriginRedirect({ [`${CANARY} x`]: "1" }, a, "/b"),
  "sensitive header name": () =>
    stripAuthOnCrossOriginRedirect({}, a, "https://b.example", { sensitiveHeaders: [`${CANARY} x`] }),
  "fetch, header value": () => safeFetch(a, { headers: { authorization: `Bearer ${CANARY}\nx` } }),
  "fetch, credentials in the URL": () => safeFetch(`https://user:${CANARY}@a.example/`),
  "fetch, user name in the URL": () => safeFetch(`https://${CANARY}@a.example/`),
  "fetch, method": () => safeFetch(a, { method: `${CANARY} x` }),
  "fetch, referrer": () => safeFetch(a, { referrer: `:// ${CANARY}` }),
  "fetch, unparseable URL": () => safeFetch(CANARY),
  "fetch, maxRedirects": () => safeFetch(a, {}, { maxRedirects: CANARY as never }),
  "redirect with credentials": () =>
    safeFetch(a, {}, { fetch: redirectingTo(`https://user:${CANARY}@a.example/`) }),
  "redirect to an odd scheme": () => safeFetch(a, {}, { fetch: redirectingTo(`${CANARY}:x`) }),
  "redirect to another origin": () =>
    safeFetch(a, {}, { fetch: redirectingTo(`https://${CANARY}.example/`), sameOriginOnly: true }),
  "redirect that resends a body": () =>
    safeFetch(
      a,
      { method: "PUT", body: CANARY },
      { fetch: redirectingTo(`https://${CANARY}.example/`) },
    ),
  "redirect loop": () => safeFetch(`${a}${CANARY}`, {}, { fetch: redirectingTo(`/${CANARY}`) }),
  "shell argument": () => shellQuote(`${CANARY}\0`),
  "shell arguments": () => shellJoin(["a", `${CANARY}\0`]),
  "AppleScript string": () => appleScriptString(`${CANARY}\0`),
  "terminal text of the wrong type": () => sanitizeForTerminal(NUMBER as never),
  "secret data of the wrong type": () => writeSecretFile(path.join(root, "n"), NUMBER as never),
  "secret file path with NUL": () => writeSecretFile(path.join(root, `${CANARY}\0`), "x"),
  "secret file path of the wrong type": () => writeSecretFile(NUMBER as never, "x"),
  "secret file under a file": () => writeSecretFile(path.join(loose, "x"), CANARY),
  "secret file encoding": () => writeSecretFile(path.join(root, "e"), "x", { encoding: CANARY as never }),
  "missing secret file": () => readSecretFile(path.join(root, "missing", CANARY)),
  "secret file read encoding": () =>
    readSecretFile(loose, { encoding: CANARY as never, onInsecureMode: "ignore" }),
}

describe("error messages", () => {
  for (const [name, refuse] of Object.entries(refusals))
    it(`never repeat the input: ${name}`, async () => {
      const error = await Promise.resolve().then(refuse).then(
        () => undefined,
        (e: unknown) => e,
      )
      expect(error).toBeInstanceOf(Error)
      expectClean(textOf(error))
    })

  it.runIf(process.platform !== "win32")("never repeat the input: file mode", () => {
    let error: unknown
    try {
      readSecretFile(loose, { onInsecureMode: "throw" })
    } catch (e) {
      error = e
    }
    expect(error).toBeInstanceOf(Error)
    expectClean(textOf(error))
  })
})

describe("process warnings", () => {
  it("never repeat a refused base URL", () => {
    assertSecureBaseUrl(`http://${CANARY}/x@host.example`, { onInsecure: "warn" })
    expect(emitted).toHaveLength(1)
    expectClean(emitted[0]!)
  })

  it.runIf(process.platform !== "win32")("never repeat a secret file's path or contents", () => {
    readSecretFile(loose)
    expect(emitted).toHaveLength(1)
    expectClean(emitted[0]!)
  })
})
