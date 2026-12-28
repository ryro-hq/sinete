import assert from 'node:assert/strict';
import { test } from 'node:test';
import { attributeVaultRequest, parseVaultFlows } from './kube-vault-flows.mjs';
import { summarizeFaultFailures, summarizeKeepalive } from './native-kubernetes.mjs';

test('summarizes non-successes by completion, including in-flight and transport errors', () => {
  const requests = [
    { status: 503, started_ms: 17, ended_ms: 19 },
    { status: 200, started_ms: 20, ended_ms: 23 },
    { status: 502, started_ms: 3, ended_ms: 5 },
    { status: 'ETIMEDOUT', started_ms: 7, ended_ms: 10 },
  ];
  assert.deepEqual(summarizeFaultFailures(requests, 10), {
    first_non_success_ms: 5,
    last_non_success_ms: 19,
    non_success_after_withdrawal: 2,
  });
});

test('returns a zero count when no request fails after withdrawal', () => {
  const success = { status: 200, started_ms: 16, ended_ms: 18 };
  assert.deepEqual(summarizeFaultFailures([success], 10), {
    first_non_success_ms: null,
    last_non_success_ms: null,
    non_success_after_withdrawal: 0,
  });
  assert.deepEqual(summarizeFaultFailures([success, { status: 503, started_ms: 3, ended_ms: 5 }], 10), {
    first_non_success_ms: 5,
    last_non_success_ms: 5,
    non_success_after_withdrawal: 0,
  });
});

const flows = (state, port, ip, id) => parseVaultFlows(
  `tcp 6 120 ${state} src=192.168.1.2 dst=10.96.0.3 sport=${port} dport=7445 `
  + `src=${ip} dst=192.168.1.2 sport=7445 dport=${port} [ASSURED] mark=0 use=1 id=${id}`,
);
const vaults = new Map([['192.168.1.3', 'vault-a'], ['192.168.1.4', 'vault-b']]);

test('attributes a reused socket and a new closed socket using the DNAT reply tuple', () => {
  const warm = flows('ESTABLISHED', 42001, '192.168.1.3', 801);
  const fresh = flows('TIME_WAIT', 42002, '192.168.1.4', 802);
  assert.deepEqual(attributeVaultRequest(warm, warm, 503, vaults), {
    vault_pod: 'vault-a', upstream_flow: '42001:801', upstream_connection: 'reused', confirmed_tls_handshake: false,
  });
  assert.deepEqual(attributeVaultRequest(warm, [...warm, ...fresh], 200, vaults), {
    vault_pod: 'vault-b', upstream_flow: '42002:802', upstream_connection: 'new', confirmed_tls_handshake: true,
  });
  assert.equal(attributeVaultRequest([], fresh, 502, vaults).confirmed_tls_handshake, false);
  assert.equal(attributeVaultRequest([], [], 'ECONNRESET', vaults).upstream_connection, 'unknown');
  assert.throws(() => attributeVaultRequest([], [], 503, vaults), /attributed/);
  assert.throws(() => attributeVaultRequest([], [...warm, ...fresh], 200, vaults), /multiple/);
});

test('reports handshake count, latency percentiles and failure window from observed withdrawal', () => {
  const healthy = [
    { confirmed_tls_handshake: false, started_ms: 1, ended_ms: 5 },
    { confirmed_tls_handshake: true, started_ms: 6, ended_ms: 17 },
  ];
  const fault = [
    { status: 503, started_ms: 25, ended_ms: 33 },
    { status: 503, started_ms: 34, ended_ms: 37 },
    { status: 200, started_ms: 40, ended_ms: 47 },
  ];
  assert.deepEqual(summarizeKeepalive(healthy, fault, 30), {
    healthy_requests: 2, healthy_upstream_tls_handshakes: 1,
    healthy_latency_ms_p50: 4, healthy_latency_ms_p95: 11,
    first_non_success_ms: 33, last_non_success_ms: 37, non_success_after_withdrawal: 2,
    failures_started_after_withdrawal: 1, last_failure_completion_after_withdrawal_ms: 7,
  });
  assert.equal(summarizeKeepalive(healthy, fault, 38).last_failure_completion_after_withdrawal_ms, null);
});
