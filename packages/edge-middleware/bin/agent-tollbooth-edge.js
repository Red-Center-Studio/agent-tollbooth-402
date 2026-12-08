#!/usr/bin/env node
/**
 * @redcenterstudio/agent-tollbooth-edge CLI
 * Usage: npx @redcenterstudio/agent-tollbooth-edge check <url> [--method POST|GET] [--json]
 *
 * Validates an endpoint's HTTP 402 x402 V2 challenge headers, EIP-712 domain fields,
 * Bazaar Draft 2020-12 schema, CORS Access-Control-Expose-Headers, and 4xx non-settlement behavior.
 */

function decodeBase64Json(raw) {
  try {
    const text = Buffer.from(raw, 'base64').toString('utf8');
    return { ok: true, value: JSON.parse(text) };
  } catch (err) {
    return { ok: false, error: err instanceof Error ? err.message : String(err) };
  }
}

export async function runEndpointCheck(targetUrl, options = {}) {
  const method = String(options.method || 'POST').toUpperCase();
  const fetchFn = options.fetchImpl || globalThis.fetch;
  const issues = [];

  if (method !== 'GET' && method !== 'POST') {
    throw new Error(`Unsupported method: ${method}. Use GET or POST.`);
  }

  let res;
  try {
    res = await fetchFn(targetUrl, {
      method,
      headers: method === 'POST' ? { 'Content-Type': 'application/json', Accept: 'application/json' } : { Accept: 'application/json' },
      body: method === 'POST' ? '' : undefined,
    });
  } catch (err) {
    return {
      ok: false,
      url: targetUrl,
      method,
      httpStatus: null,
      checks: {},
      issues: [`Request failed: ${err instanceof Error ? err.message : String(err)}`],
    };
  }

  const paymentRequiredRaw = res.headers.get('payment-required');
  const exposeHeaders = res.headers.get('access-control-expose-headers') || '';
  const allowOrigin = res.headers.get('access-control-allow-origin');

  let challenge = null;
  if (paymentRequiredRaw) {
    const decoded = decodeBase64Json(paymentRequiredRaw);
    if (decoded.ok) {
      challenge = decoded.value;
    } else {
      issues.push(`PAYMENT-REQUIRED header is not valid Base64 JSON: ${decoded.error}`);
    }
  } else {
    issues.push('Missing PAYMENT-REQUIRED header on 402 response.');
  }

  const accept0 = Array.isArray(challenge?.accepts) ? challenge.accepts[0] : null;
  const eip712Valid = Boolean(
    accept0 &&
      typeof accept0.payTo === 'string' &&
      /^0x[a-fA-F0-9]{40}$/.test(accept0.payTo) &&
      typeof accept0.asset === 'string' &&
      /^0x[a-fA-F0-9]{40}$/.test(accept0.asset) &&
      typeof accept0.amount === 'string' &&
      /^\d+$/.test(accept0.amount) &&
      typeof accept0.network === 'string' &&
      accept0.extra &&
      typeof accept0.extra.name === 'string' &&
      typeof accept0.extra.version === 'string',
  );
  if (!eip712Valid) {
    issues.push('Missing or invalid EIP-712 fields in accepts[0] (payTo, asset, amount, network, extra.name, extra.version).');
  }

  const bazaar = challenge?.extensions?.bazaar;
  const bazaarSchemaValid = Boolean(
    bazaar &&
      bazaar.info &&
      bazaar.info.input &&
      bazaar.schema &&
      typeof bazaar.schema.$schema === 'string' &&
      bazaar.schema.$schema.includes('2020-12') &&
      typeof bazaar.schema.type === 'string',
  );
  if (!bazaarSchemaValid) {
    issues.push('Missing or invalid extensions.bazaar Draft 2020-12 schema.');
  }

  const exposesPaymentRequired = /payment-required/i.test(exposeHeaders);
  const exposesPaymentResponse = /payment-response/i.test(exposeHeaders);
  const leaksExtensionResponses = /extension-responses/i.test(exposeHeaders);
  if (!exposesPaymentRequired || !exposesPaymentResponse) {
    issues.push('Access-Control-Expose-Headers must expose PAYMENT-REQUIRED and PAYMENT-RESPONSE.');
  }
  if (leaksExtensionResponses) {
    issues.push('Access-Control-Expose-Headers must not expose EXTENSION-RESPONSES.');
  }

  // Probe malformed-payment / 4xx non-settlement behavior
  let nonSettlementOk = false;
  try {
    const probeRes = await fetchFn(targetUrl, {
      method,
      headers: {
        ...(method === 'POST' ? { 'Content-Type': 'application/json' } : {}),
        'PAYMENT-SIGNATURE': Buffer.from(JSON.stringify({ x402Version: 2, payload: {} })).toString('base64'),
      },
      body: method === 'POST' ? '{"invalid":true}' : undefined,
    });
    const hasSettledHeader = Boolean(probeRes.headers.get('payment-response'));
    nonSettlementOk = (probeRes.status === 400 || probeRes.status === 402 || probeRes.status === 422) && !hasSettledHeader;
    if (!nonSettlementOk) {
      issues.push(`Malformed payment probe returned HTTP ${probeRes.status} with payment-response=${hasSettledHeader}.`);
    }
  } catch (err) {
    issues.push(`4xx non-settlement probe failed: ${err instanceof Error ? err.message : String(err)}`);
  }

  const checks = {
    http402Status: res.status === 402,
    paymentRequiredHeader: Boolean(challenge),
    x402Version2: challenge?.x402Version === 2,
    eip712FieldsValid: eip712Valid,
    bazaarDraft202012Valid: bazaarSchemaValid,
    corsExposeHeadersValid: exposesPaymentRequired && exposesPaymentResponse && !leaksExtensionResponses,
    corsAllowOriginPresent: Boolean(allowOrigin),
    nonSettlementOn4xx: nonSettlementOk,
  };

  if (!checks.http402Status) {
    issues.unshift(`Expected HTTP 402 on unpaid probe, got HTTP ${res.status}.`);
  }
  if (challenge && !checks.x402Version2) {
    issues.push(`Expected x402Version 2, got ${String(challenge.x402Version)}.`);
  }

  const ok =
    checks.http402Status &&
    checks.paymentRequiredHeader &&
    checks.x402Version2 &&
    checks.eip712FieldsValid &&
    checks.bazaarDraft202012Valid &&
    checks.corsExposeHeadersValid &&
    checks.nonSettlementOn4xx;

  return {
    ok,
    url: targetUrl,
    method,
    httpStatus: res.status,
    network: accept0?.network ?? null,
    priceAtomic: accept0?.amount ?? null,
    payTo: accept0?.payTo ?? null,
    acceptedRails: challenge?.acceptedRails ?? [],
    checks,
    issues,
  };
}

async function main() {
  const args = process.argv.slice(2);
  const cmd = args[0];
  if (!cmd || cmd === '-h' || cmd === '--help') {
    console.log('Usage: agent-tollbooth-edge check <url> [--method POST|GET] [--json]');
    process.exit(0);
  }
  if (cmd !== 'check' || !args[1]) {
    console.error('Error: expected `agent-tollbooth-edge check <url>`.');
    process.exit(2);
  }

  const url = args[1];
  let method = 'POST';
  let jsonOut = false;
  for (let i = 2; i < args.length; i++) {
    if (args[i] === '--method' && args[i + 1]) {
      method = args[++i];
    } else if (args[i] === '--json') {
      jsonOut = true;
    }
  }

  const report = await runEndpointCheck(url, { method });
  if (jsonOut) {
    console.log(JSON.stringify(report, null, 2));
  } else {
    console.log(`x402 Endpoint Check: ${report.method} ${report.url}`);
    console.log(`Status: ${report.ok ? 'PASS' : 'FAIL'} (HTTP ${report.httpStatus ?? 'ERR'})`);
    if (report.network) {
      console.log(`Network: ${report.network} | Atomic Price: ${report.priceAtomic} | PayTo: ${report.payTo}`);
    }
    for (const [k, v] of Object.entries(report.checks)) {
      console.log(`  [${v ? 'PASS' : 'FAIL'}] ${k}`);
    }
    if (report.issues.length > 0) {
      console.log('Issues:');
      for (const issue of report.issues) {
        console.log(`  - ${issue}`);
      }
    }
  }
  process.exit(report.ok ? 0 : 1);
}

const isDirectRun =
  typeof process !== 'undefined' &&
  Array.isArray(process.argv) &&
  process.argv[1] &&
  import.meta.url.endsWith(process.argv[1].replace(/\\/g, '/').split('/').pop() || '');

if (isDirectRun) {
  main().catch((err) => {
    console.error(err instanceof Error ? err.message : String(err));
    process.exit(1);
  });
}
