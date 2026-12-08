import { describe, expect, it } from 'vitest';
import {
  MemoryNonceStore,
  MemorySpendTracker,
  signFiatReceipt,
  withTollbooth,
} from '../src/index.js';
import { runEndpointCheck } from '../bin/agent-tollbooth-edge.js';

const TEST_SECRET = 'test_fiat_receipt_hmac_secret_32_bytes_min';

describe('Rail B 4xx rollback and CLI endpoint checker', () => {
  it('releases nonce and rolls back spend on Rail B 4xx responses so caller can retry', async () => {
    const nonceStore = new MemoryNonceStore();
    const spendTracker = new MemorySpendTracker();
    let callCount = 0;

    const worker = withTollbooth(
      {
        mode: 'hybrid',
        payTo: '0x1111111111111111111111111111111111111111',
        network: 'eip155:84532',
        nonceStore,
        spendTracker,
        perAgentSpendCapMicros: 20_000,
        fiatWallet: {
          hmacSecret: TEST_SECRET,
        },
        routes: [{ pattern: '/api/check', method: 'POST', priceUsd: 0.02 }],
      },
      async (req) => {
        callCount++;
        const body = (await req.json().catch(() => ({}))) as { url?: string };
        if (!body.url) {
          return new Response(JSON.stringify({ error: 'Missing url' }), {
            status: 400,
            headers: { 'Content-Type': 'application/json' },
          });
        }
        return new Response(JSON.stringify({ ok: true, url: body.url }), {
          status: 200,
          headers: { 'Content-Type': 'application/json' },
        });
      },
    );

    const now = Math.floor(Date.now() / 1000);
    const receipt = await signFiatReceipt(
      {
        v: 1,
        jti: 'rcpt_retry_after_400',
        sub: 'wallet_retry_test',
        aud: 'https://redcenterstudio.com/api/check',
        mth: 'POST',
        amt: 20_000,
        iat: now,
        exp: now + 120,
      },
      { alg: 'hs256', secret: TEST_SECRET },
    );

    // First attempt returns 400 -> must NOT burn nonce or spend cap.
    const badRes = await worker.fetch(
      new Request('https://redcenterstudio.com/api/check', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${receipt}`,
        },
        body: JSON.stringify({}),
      }),
    );
    expect(badRes.status).toBe(400);
    expect(badRes.headers.get('PAYMENT-RESPONSE')).toBeNull();

    // Retry with same receipt and valid body succeeds with 200 and PAYMENT-RESPONSE.
    const goodRes = await worker.fetch(
      new Request('https://redcenterstudio.com/api/check', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${receipt}`,
        },
        body: JSON.stringify({ url: 'https://redcenterstudio.com' }),
      }),
    );
    expect(goodRes.status).toBe(200);
    expect(goodRes.headers.get('X-Tollbooth-Rail')).toBe('fiat_wallet');
    expect(goodRes.headers.get('PAYMENT-RESPONSE')).toBeTruthy();
    expect(callCount).toBe(2);

    // Replay after 200 must be rejected with 402 nonce_replayed.
    const replayRes = await worker.fetch(
      new Request('https://redcenterstudio.com/api/check', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          Authorization: `Bearer ${receipt}`,
        },
        body: JSON.stringify({ url: 'https://redcenterstudio.com' }),
      }),
    );
    expect(replayRes.status).toBe(402);
  });

  it('validates a compliant x402 endpoint via CLI runEndpointCheck', async () => {
    const worker = withTollbooth(
      {
        mode: 'x402',
        payTo: '0x1111111111111111111111111111111111111111',
        network: 'eip155:84532',
        routes: [
          {
            pattern: '/api/x402/v1/demo',
            method: 'POST',
            priceUsd: 0.01,
            bazaar: {
              info: { input: { type: 'http', method: 'POST', bodyType: 'json', body: { url: 'https://example.com' } } },
              schema: { $schema: 'https://json-schema.org/draft/2020-12/schema', type: 'object' },
              tags: ['demo'],
            },
          },
        ],
      },
      async () => new Response(JSON.stringify({ ok: true }), { status: 200 }),
    );

    const report = await runEndpointCheck('https://redcenterstudio.com/api/x402/v1/demo', {
      method: 'POST',
      fetchImpl: (input: RequestInfo | URL, init?: RequestInit) =>
        worker.fetch(new Request(input, init)),
    });

    expect(report.ok).toBe(true);
    expect(report.checks.http402Status).toBe(true);
    expect(report.checks.eip712FieldsValid).toBe(true);
    expect(report.checks.bazaarDraft202012Valid).toBe(true);
    expect(report.checks.corsExposeHeadersValid).toBe(true);
    expect(report.checks.nonSettlementOn4xx).toBe(true);
  });
});
