import { createServer } from 'node:http';
import { once } from 'node:events';
import { describe, expect, it, vi } from 'vitest';
import { RegistryClient } from '@dnsid-ai/registry';

const baseUrl = 'http://127.0.0.1:7755';
const created = '2026-12-01T00:00:00Z';
const updated = '2026-12-02T00:00:00Z';
const cursor = 'opaque+/=?& token';

describe('registry listing compatibility', () => {
  it.each(['v1', 'v2'] as const)('uses bearer auth and native same-origin redirect behavior for %s', async api => {
    const requests: Array<{ path: string; authorization?: string }> = [];
    const server = createServer((request, response) => {
      requests.push({ path: request.url!, authorization: request.headers.authorization });
      if (request.url !== '/page') response.writeHead(307, { Location: '/page' }).end();
      else response.writeHead(200, { 'Content-Type': 'application/json' }).end(JSON.stringify({ agents: [] }));
    });
    server.listen(0, '127.0.0.1');
    await once(server, 'listening');
    try {
      const address = server.address() as { port: number };
      const registry = new RegistryClient({ baseUrl: `http://127.0.0.1:${address.port}`, api, token: 'test-token' });
      expect(await registry.listAgents()).toEqual({ agents: [], nextCursor: undefined });
      expect(requests).toEqual([{ path: `${api === 'v2' ? '/v2' : '/api/v1'}/agent`, authorization: 'Bearer test-token' }, { path: '/page', authorization: 'Bearer test-token' }]);
    } finally {
      server.closeIdleConnections();
      await new Promise<void>((resolve, reject) => server.close(error => error ? reject(error) : resolve()));
    }
  });

  it.each([undefined, 'v1', 'v2'] as const)('maps %s fields and preserves opaque pagination', async api => {
    const v2 = api === 'v2';
    const row = v2
      ? { stream_id: 'stream', fqdn: 'agent.test', fqdn_display: 'Agent.test', state: 'ACTIVE', created_at: created, environment: 'ignored', updated_at: updated }
      : { id: 'stream', domain: 'agent.test', domain_display: 'Agent.test', status: 'READY', created_at: created, environment: 'sandbox', updated_at: updated };
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ agents: [row], [v2 ? 'next_token' : 'next_cursor']: cursor })));
    const registry = new RegistryClient({ baseUrl, api, fetch: fetcher as typeof fetch });
    expect(await registry.listAgents()).toEqual({ agents: [{ id: 'stream', domain: 'agent.test', domainDisplay: 'Agent.test',
      status: v2 ? 'ACTIVE' : 'READY', createdAt: new Date(created), environment: v2 ? undefined : 'sandbox', updatedAt: v2 ? undefined : new Date(updated) }], nextCursor: cursor });
    expect(fetcher.mock.calls[0]).toEqual([`${baseUrl}${v2 ? '/v2' : '/api/v1'}/agent`, expect.objectContaining({ method: 'GET' })]);
    await registry.listAgents({ limit: 2, cursor });
    const url = new URL((fetcher.mock.calls as unknown as [string, RequestInit][])[1]![0]);
    expect([...url.searchParams]).toEqual([['limit', '2'], [v2 ? 'next' : 'cursor', cursor]]);
  });

  it.each(['v1', 'v2'] as const)('rejects invalid limits and malformed %s pages', async api => {
    const fetcher = vi.fn(async () => new Response('{}'));
    const registry = new RegistryClient({ baseUrl, api, fetch: fetcher });
    for (const limit of [0, -1, 1.5, NaN, Infinity]) await expect(registry.listAgents({ limit })).rejects.toThrow('positive integer');
    expect(fetcher).not.toHaveBeenCalled();
    for (const body of [{}, { agents: [null] }, { agents: [{}] }, { agents: [], [api === 'v2' ? 'next_token' : 'next_cursor']: 3 }]) {
      fetcher.mockImplementationOnce(async () => new Response(JSON.stringify(body)));
      await expect(registry.listAgents()).rejects.toThrow();
    }
  });

  it.each([undefined, 'v1', 'v2'] as const)('does not probe or fall back after %s route failure', async api => {
    const fetcher = vi.fn(async () => new Response(JSON.stringify({ error: 'route_not_found' }), { status: 404 }));
    const registry = new RegistryClient({ baseUrl, api, fetch: fetcher });
    await expect(registry.listAgents()).rejects.toMatchObject({ httpStatus: 404 });
    expect(fetcher).toHaveBeenCalledOnce();
    expect(fetcher.mock.calls[0]).toEqual([`${baseUrl}${api === 'v2' ? '/v2' : '/api/v1'}/agent`, expect.anything()]);
  });
});
