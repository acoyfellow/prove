/**
 * "No Receipt, No Key" — Cloudflare Worker & MCP Admission Middleware
 * Pure WebCrypto + Fetch API. Zero external dependencies. Zero network calls.
 * Verifies Ed25519 + freshness + blinded controls + zero challenges offline in < 1 ms.
 */

import { importPublicKey, verifyReceipt } from "../src/ed25519-verify.mjs";

function deniedResponse(code, reason, verifyMs = 0) {
  return new Response(
    JSON.stringify({
      error: "ADMISSION_DENIED",
      code,
      reason,
      verifyMs,
    }),
    {
      status: 403,
      headers: {
        "content-type": "application/json; charset=utf-8",
        "x-prove-status": "DENIED",
        "x-prove-reason": code,
      },
    }
  );
}

async function extractReceiptFromRequest(request, { headerName, allowMcpMeta }) {
  const headerVal = request.headers.get(headerName);
  if (headerVal && headerVal.trim().length > 0) {
    return { source: "header", value: headerVal.trim() };
  }

  if (allowMcpMeta && request.method === "POST") {
    const ct = request.headers.get("content-type") || "";
    if (ct.toLowerCase().includes("application/json")) {
      try {
        const body = await request.clone().json();
        const metaReceipt =
          body?.params?._meta?.proveReceipt ??
          body?._meta?.proveReceipt ??
          null;
        if (metaReceipt !== null && metaReceipt !== undefined) {
          return { source: "mcp_meta", value: metaReceipt };
        }
      } catch {
        // Non-JSON or malformed body; fall through to MISSING_RECEIPT
      }
    }
  }

  return null;
}

/**
 * Create a "No Receipt, No Key" Cloudflare Worker & MCP admission gate.
 *
 * Usage (Cloudflare Worker):
 *   const gate = requireProveReceipt({ publicKeyPem, maxAgeSecs: 3600, rejectChallenged: true });
 *   export default {
 *     fetch: gate(async (request, env, ctx, receipt) => new Response("ok"))
 *   };
 *
 * Usage (in-process MCP tool handler):
 *   const guardedTool = gate.wrapMcpHandler(async (params, receipt) => ({ ... }));
 */
export function requireProveReceipt(config = {}) {
  const {
    publicKeyPem,
    publicKey,
    maxAgeSecs = 3600,
    rejectChallenged = true,
    headerName = "X-Prove-Receipt",
    allowMcpMeta = true,
    getChallenges = null,
    nowFn = () => Date.now(),
  } = config;

  if (!publicKeyPem && !publicKey) {
    throw new Error("requireProveReceipt requires publicKeyPem or publicKey");
  }

  // Cache imported CryptoKey across requests for sub-millisecond offline verification
  let cachedKeyPromise = null;
  function getKey() {
    if (!cachedKeyPromise) {
      cachedKeyPromise = importPublicKey(publicKey ?? publicKeyPem);
    }
    return cachedKeyPromise;
  }

  async function verifyRawReceipt(rawReceipt) {
    if (rawReceipt === null || rawReceipt === undefined || rawReceipt === "") {
      return {
        ok: false,
        code: "MISSING_RECEIPT",
        reason: `No prove.receipt.v1 receipt provided in ${headerName} header or MCP _meta.proveReceipt`,
        verifyMs: 0,
      };
    }

    const key = await getKey();
    const externalChallenges =
      typeof getChallenges === "function" ? await getChallenges(rawReceipt) : [];

    return verifyReceipt(rawReceipt, {
      publicKey: key,
      maxAgeSecs,
      rejectChallenged,
      externalChallenges,
      now: nowFn(),
    });
  }

  /**
   * Inspect a Fetch Request and return the verification result without calling a handler.
   */
  async function check(request) {
    const extracted = await extractReceiptFromRequest(request, {
      headerName,
      allowMcpMeta,
    });
    if (!extracted) {
      return {
        ok: false,
        code: "MISSING_RECEIPT",
        reason: `Missing ${headerName} header or MCP _meta.proveReceipt`,
        verifyMs: 0,
      };
    }
    const result = await verifyRawReceipt(extracted.value);
    return { ...result, source: extracted.source };
  }

  /**
   * Wrap a Cloudflare Worker fetch handler:
   *   gate(async (request, env, ctx, verifiedReceipt) => Response)
   */
  function gate(handler) {
    if (typeof handler !== "function") {
      throw new Error("requireProveReceipt gate expects a fetch handler function");
    }

    return async function proveGatedFetch(request, env, ctx) {
      const result = await check(request);
      if (!result.ok) {
        return deniedResponse(result.code, result.reason, result.verifyMs);
      }

      const response = await handler(request, env, ctx, result);
      if (!(response instanceof Response)) {
        return response;
      }

      const headers = new Headers(response.headers);
      headers.set("x-prove-status", "PASS");
      headers.set("x-prove-receipt-id", result.receiptId);
      return new Response(response.body, {
        status: response.status,
        statusText: response.statusText,
        headers,
      });
    };
  }

  /**
   * Verify MCP params object directly (looks at params._meta.proveReceipt).
   */
  async function verifyMcpParams(params) {
    const raw = params?._meta?.proveReceipt ?? null;
    return verifyRawReceipt(raw);
  }

  /**
   * Wrap an in-process MCP tool handler. Returns JSON-RPC error shape on denial.
   */
  function wrapMcpHandler(handler) {
    return async function proveGatedMcpTool(params, context) {
      const result = await verifyMcpParams(params);
      if (!result.ok) {
        return {
          isError: true,
          error: {
            code: -32003,
            message: "ADMISSION_DENIED",
            data: {
              status: 403,
              code: result.code,
              reason: result.reason,
              verifyMs: result.verifyMs,
            },
          },
        };
      }
      return handler(params, context, result);
    };
  }

  gate.check = check;
  gate.verifyMcpParams = verifyMcpParams;
  gate.wrapMcpHandler = wrapMcpHandler;
  gate.warmKey = getKey;
  return gate;
}
