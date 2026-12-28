import assert from 'node:assert/strict';

// conntrack shows the original tuple (Gateway -> Service) and the reply
// tuple (Vault Pod -> Gateway) even after an HTTP connection is closed.
// Keep only the flow identity, state and DNAT destination; no packet capture.
export function parseVaultFlows(text) {
  return text.split('\n').filter(line => line.trim()).map(line => {
    const [original, reply] = [...line.matchAll(/\bsrc=([\d.]+) dst=([\d.]+) sport=(\d+) dport=(\d+)\b/g)];
    const id = /\bid=(\d+)\b/.exec(line)?.[1];
    const state = /^\s*tcp\s+6\s+\d+\s+([A-Z_]+)\b/.exec(line)?.[1];
    assert.ok(original?.[4] === '7445' && reply?.[3] === '7445' && id && state, 'expected an IPv4 Vault conntrack entry');
    return { flow: `${original[3]}:${id}`, ip: reply[1], established: state === 'ESTABLISHED' };
  });
}

// The fixture sends one request at a time through each isolated gateway.
// An HTTP response from Vault on a new TCP flow proves a completed upstream
// TLS handshake, whether full or resumed. A bare TCP flow does not.
export function attributeVaultRequest(before, after, status, podsByIp) {
  const previous = new Set(before.map(entry => entry.flow));
  const opened = after.filter(entry => !previous.has(entry.flow));
  assert.ok(opened.length <= 1, 'one signing POST must not open multiple Vault connections');
  const answered = status === 200 || status === 503;
  const cached = before.filter(entry => entry.established);
  const reused = cached.length === 1 && after.some(entry => entry.flow === cached[0].flow) ? cached[0] : undefined;
  const flow = opened[0] ?? (answered ? reused : undefined);
  const pod = podsByIp.get(flow?.ip);
  assert.ok(!answered || pod, 'every Vault response must be attributed to a Pod');
  return {
    vault_pod: pod ?? null,
    upstream_flow: flow?.flow ?? null,
    upstream_connection: opened.length ? 'new' : flow ? 'reused' : 'unknown',
    confirmed_tls_handshake: answered && opened.length === 1,
  };
}
