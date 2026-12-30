import { spawnSync } from 'node:child_process';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import type { DatabaseSync } from 'node:sqlite';
import { afterEach, describe, expect, it, vi } from 'vitest';
import worker, { type Env } from '../src/index.js';
import MCP_TOOLS from '../mcp-tools.json';
import { createSqliteD1, MIGRATION_SQL } from './sqlite-d1.js';

const ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '../../..');
const ADMIN_KEY = 'rcs_test_clearinghouse_api_key_placeholder';
const PAYOUT = '0x2222222222222222222222222222222222222222';

const ctx = { waitUntil: vi.fn(), passThroughOnException: vi.fn() } as unknown as ExecutionContext;

interface Schema {
  type?: string | string[];
  properties?: Record<string, Schema>;
  required?: string[];
  additionalProperties?: false;
  enum?: unknown[];
  items?: Schema;
  anyOf?: Schema[];
}

const KEYWORDS = new Set(['type', 'properties', 'required', 'additionalProperties', 'enum', 'items', 'anyOf']);
const TYPES = new Set(['object', 'array', 'string', 'integer', 'boolean', 'null']);

/** Validates the JSON Schema subset these tools use, and fails on any keyword it does not implement. */
function violations(schema: Schema, value: unknown, at = '$'): string[] {
  const unknown = Object.keys(schema).filter((k) => !KEYWORDS.has(k));
  if (unknown.length) return [`${at}: unsupported keyword ${unknown.join(', ')}`];
  const out: string[] = [];
  const actual =
    value === null ? 'null' : Array.isArray(value) ? 'array' : Number.isInteger(value) ? 'integer' : typeof value;
  if (schema.type !== undefined && ![schema.type].flat().includes(actual)) {
    return [`${at}: expected ${[schema.type].flat().join('|')}, got ${actual}`];
  }
  if (schema.enum && !schema.enum.includes(value)) out.push(`${at}: ${String(value)} not in enum`);
  if (actual === 'object') {
    const record = value as Record<string, unknown>;
    for (const key of schema.required ?? []) {
      if (!(key in record)) out.push(`${at}: missing ${key}`);
    }
    for (const [key, child] of Object.entries(record)) {
      const childSchema = schema.properties?.[key];
      if (childSchema) out.push(...violations(childSchema, child, `${at}.${key}`));
      else if (schema.additionalProperties === false) out.push(`${at}: unexpected ${key}`);
    }
  }
  if (actual === 'array' && schema.items) {
    (value as unknown[]).forEach((item, i) => out.push(...violations(schema.items!, item, `${at}[${i}]`)));
  }
  if (schema.anyOf && !schema.anyOf.some((alt) => violations(alt, value, at).length === 0)) {
    out.push(`${at}: matches no anyOf alternative`);
  }
  return out;
}

function schemaFor(name: string): Schema {
  const tool = MCP_TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`unknown tool ${name}`);
  return tool.outputSchema as unknown as Schema;
}

function setup(overrides: Partial<Env> = {}): { env: Env; raw: DatabaseSync } {
  const { d1, raw } = createSqliteD1(MIGRATION_SQL);
  const now = Math.floor(Date.now() / 1000);
  const dev = raw.prepare(
    'INSERT INTO developers (id, email, name, tier, stripe_account_id, payout_address, created_at) VALUES (?, ?, ?, ?, NULL, ?, ?)',
  );
  dev.run('dev_pro', 'pro@example.com', 'Pro Dev', 'pro', PAYOUT, now);
  dev.run('dev_hybrid', 'hybrid@example.com', 'Hybrid Dev', 'hybrid', null, now);
  raw
    .prepare(
      "INSERT INTO agent_wallets (id, owner_label, balance_micros, daily_spend_cap_micros, daily_spent_micros, spend_window_day, stripe_customer_id, status, created_at, updated_at) VALUES ('wallet_main', 'Agent Alpha', 100000, 50000, 0, '2020-01-01', NULL, 'active', ?, ?)",
    )
    .run(now, now);
  const env = {
    DB: d1,
    ENVIRONMENT: 'test-sandbox',
    RECEIPT_SIGNING_SECRET: 'rcs_test_hmac_secret_value_not_for_production',
    CLEARINGHOUSE_API_KEY: ADMIN_KEY,
    FACILITATOR_HMAC_SECRET: 'rcs_test_facilitator_hmac_secret_placeholder',
    STUDIO_DEVELOPER_IDS: 'dev_pro,dev_hybrid',
    ...overrides,
  } as Env;
  return { env, raw };
}

interface ToolResult {
  isError?: boolean;
  content: Array<{ type: string; text: string }>;
  structuredContent: Record<string, unknown>;
}

/** Calls a tool and checks the MCP contract: text is the same data, and structuredContent fits the schema. */
async function call(env: Env, name: string, args: Record<string, unknown>, isError = false) {
  const res = await worker.fetch(
    new Request('https://tollbooth.redcenterstudio.com/mcp', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json', Authorization: `Bearer ${ADMIN_KEY}` },
      body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/call', params: { name, arguments: args } }),
    }),
    env,
    ctx,
  );
  const { result } = (await res.json()) as { result: ToolResult };
  expect(result.isError ?? false).toBe(isError);
  expect(result.content).toEqual([{ type: 'text', text: JSON.stringify(result.structuredContent) }]);
  expect(violations(schemaFor(name), result.structuredContent)).toEqual([]);
  return result.structuredContent;
}

function x402Request(value: string) {
  const requirements = {
    scheme: 'exact',
    network: 'eip155:84532',
    amount: '1000',
    asset: '0x036CbD53842c5426634e7929541eC2318f3dCF7e',
    payTo: PAYOUT,
  };
  return {
    x402Version: 2,
    paymentRequirements: requirements,
    paymentPayload: {
      x402Version: 2,
      scheme: 'exact',
      network: 'eip155:84532',
      payload: {
        signature: `0x${'a'.repeat(130)}`,
        authorization: {
          from: '0x9999999999999999999999999999999999999999',
          to: PAYOUT,
          value,
          validAfter: '0',
          validBefore: String(Math.floor(Date.now() / 1000) + 600),
          nonce: `0x${'b'.repeat(64)}`,
        },
      },
    },
  };
}

const RECEIPT_ARGS = {
  walletId: 'wallet_main',
  developerId: 'dev_pro',
  audience: 'https://api.redcenterstudio.com/paid',
  amountMicros: 1000,
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe('MCP outputSchema', () => {
  it('is declared as an object schema by all 8 tools and served by tools/list', async () => {
    const { env } = setup();
    const res = await worker.fetch(
      new Request('https://tollbooth.redcenterstudio.com/mcp', {
        method: 'POST',
        body: JSON.stringify({ jsonrpc: '2.0', id: 1, method: 'tools/list' }),
      }),
      env,
      ctx,
    );
    const { result } = (await res.json()) as { result: { tools: Array<{ name: string; outputSchema: Schema }> } };
    expect(result.tools).toHaveLength(8);
    for (const tool of result.tools) {
      expect(tool.outputSchema.type, tool.name).toBe('object');
      expect(tool.outputSchema.additionalProperties, tool.name).toBe(false);
      const declared = Object.keys(tool.outputSchema.properties ?? {});
      for (const alt of [tool.outputSchema, ...(tool.outputSchema.anyOf ?? [])]) {
        for (const key of alt.required ?? []) expect(declared, tool.name).toContain(key);
      }
    }
  });

  it('stdio server serves the same definitions, and its offline quote fits the schema', () => {
    const stdio = spawnSync(process.execPath, [path.join(ROOT_DIR, 'scripts/mcp-stdio.mjs')], {
      input: [
        { jsonrpc: '2.0', id: 1, method: 'tools/list' },
        {
          jsonrpc: '2.0',
          id: 2,
          method: 'tools/call',
          params: { name: 'tollbooth_pricing_quote', arguments: { priceMicros: 10000, callsPerMonth: 5000 } },
        },
      ]
        .map((m) => `${JSON.stringify(m)}\n`)
        .join(''),
      // Port 9 is refused by fetch itself, so the offline branch runs without any network traffic.
      env: { ...process.env, TOLLBOOTH_MCP_URL: 'http://127.0.0.1:9/mcp' },
      encoding: 'utf8',
    });
    expect(stdio.status).toBe(0);
    const replies = stdio.stdout
      .trim()
      .split(/\r?\n/)
      .map((l) => JSON.parse(l) as { id: number; result: Record<string, unknown> });
    const list = replies.find((r) => r.id === 1)!.result;
    expect(list.tools).toEqual(MCP_TOOLS);
    const quote = replies.find((r) => r.id === 2)!.result as unknown as ToolResult;
    expect(quote.content[0]!.text).toBe(JSON.stringify(quote.structuredContent));
    expect(violations(schemaFor('tollbooth_pricing_quote'), quote.structuredContent)).toEqual([]);
  }, 15_000);

  it('the validator rejects wrong shapes', () => {
    const schema = schemaFor('tollbooth_pass_status');
    expect(violations(schema, {})).not.toEqual([]);
    expect(violations(schema, { developerId: 'd', tier: 'hybrid', hostedMainnetSettlement: false })).not.toEqual([]);
    expect(violations(schema, { developerId: 'd', tier: 'pro', hostedMainnetSettlement: true, x: 1 })).not.toEqual([]);
  });

  it('pricing quote', async () => {
    const { env } = setup();
    await call(env, 'tollbooth_pricing_quote', { priceMicros: 10000, callsPerMonth: 5000 });
  });

  it('verify x402: valid and invalid', async () => {
    const { env } = setup();
    expect(await call(env, 'tollbooth_verify_x402', x402Request('1000'))).toMatchObject({ isValid: true });
    expect(await call(env, 'tollbooth_verify_x402', x402Request('1'))).toMatchObject({ isValid: false });
  });

  it('checkout: sandbox, payment link, Stripe session and error', async () => {
    const pass = { passTier: 'pro', developerId: 'dev_pro' };
    const sandbox = setup();
    expect(await call(sandbox.env, 'tollbooth_create_topup_checkout', pass)).toMatchObject({ mode: 'sandbox' });
    expect(await call(sandbox.env, 'tollbooth_create_topup_checkout', { walletId: 'wallet_main' })).toMatchObject({
      kind: 'wallet_topup',
    });
    await call(sandbox.env, 'tollbooth_create_topup_checkout', { passTier: 'gold' }, true);

    const link = setup({ PAID_SALES_OPEN: 'true', STRIPE_PAYMENT_LINK_PRO_PASS: 'https://buy.stripe.com/test_x' });
    expect(await call(link.env, 'tollbooth_create_topup_checkout', pass)).toMatchObject({ mode: 'payment_link' });

    vi.stubGlobal(
      'fetch',
      vi.fn(async () => Response.json({ id: 'cs_test_1', url: 'https://checkout.stripe.com/c/pay/cs_test_1' })),
    );
    const stripe = setup({ PAID_SALES_OPEN: 'true', STRIPE_SECRET_KEY: 'sk_test_51abcdefghijklmnopqrstuvwxyz' });
    expect(await call(stripe.env, 'tollbooth_create_topup_checkout', pass)).toMatchObject({ mode: 'stripe' });
  });

  it('register wallet: success and error', async () => {
    const { env } = setup();
    await call(env, 'tollbooth_register_wallet', { label: 'Agent' });
    await call(env, 'tollbooth_register_wallet', { dailySpendCapUsd: 9999 }, true);
  });

  it('wallet balance', async () => {
    const { env } = setup();
    await call(env, 'tollbooth_wallet_balance', { walletId: 'wallet_main' });
  });

  it('issue receipt: new, idempotent replay and error', async () => {
    const { env } = setup();
    const args = { ...RECEIPT_ARGS, idempotencyKey: 'key-1' };
    const first = await call(env, 'tollbooth_issue_receipt', args);
    expect(first.idempotentReplay).toBeUndefined();
    expect(await call(env, 'tollbooth_issue_receipt', args)).toMatchObject({ idempotentReplay: true });
    await call(env, 'tollbooth_issue_receipt', { ...args, amountMicros: 2000 }, true);
    await call(env, 'tollbooth_issue_receipt', { ...RECEIPT_ARGS, developerId: 'dev_hybrid' });
  });

  it('ledger history: wallet, developer and empty', async () => {
    const { env } = setup();
    await call(env, 'tollbooth_issue_receipt', RECEIPT_ARGS);
    const wallet = await call(env, 'tollbooth_ledger_history', { walletId: 'wallet_main' });
    expect(wallet.entries).toHaveLength(1);
    const developer = await call(env, 'tollbooth_ledger_history', { developerId: 'dev_pro' });
    expect(developer.entries).toHaveLength(1);
    expect((await call(env, 'tollbooth_ledger_history', { developerId: 'dev_hybrid' })).entries).toEqual([]);
  });

  it('pass status: success and error', async () => {
    const { env } = setup();
    expect(await call(env, 'tollbooth_pass_status', { developerId: 'dev_pro' })).toMatchObject({ tier: 'pro' });
    expect(await call(env, 'tollbooth_pass_status', { developerId: 'dev_hybrid' })).toMatchObject({ tier: 'free' });
    await call(env, 'tollbooth_pass_status', { developerId: 'dev_missing' }, true);
  });
});
