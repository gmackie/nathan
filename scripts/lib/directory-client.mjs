import { z } from 'zod';
import {
  HANDOFF_TTL_SECONDS, importSealKey, openSealed, validClientId, validHandoffId,
} from '../../src/mcp/client-registration.mjs';

const tool = 'nathan_directory_client_create';
const now = () => Math.floor(Date.now() / 1000);
const requireValid = ok => { if (!ok) throw Error('Unexpected directory response'); };

// The caller pins the issuer and supplies an authenticated MCP session and a protected
// delivery function. The one-time private key is non-exportable and lives only in memory.
export async function deliverDirectoryClient({
  issuer, name, tools, call, deliver, reserved = new Set(), fetchImpl = globalThis.fetch,
}) {
  if (!z.string().safeParse(issuer).success || !URL.canParse(issuer)) throw Error("Invalid directory delivery configuration");
  const { origin, protocol } = new URL(issuer);

  if (protocol !== 'https:' || issuer !== origin + '/api/auth' || !z.string().safeParse(name).success ||
      !name || name.trim() !== name || name.length > 100 || /[\x00-\x1f\x7f]/.test(name) ||
      !Array.isArray(tools) || !tools.includes(tool) || !(reserved instanceof Set) ||
      [call, deliver, fetchImpl].some(fn => !z.function().safeParse(fn).success)) throw Error('Invalid directory delivery configuration');

  try {
    const {clientId, clientSecret} = await receive({origin, issuer, name, call, reserved, fetchImpl});
    const ack = await deliver({clientId, clientSecret});
    requireValid(ack?.delivered === true && ack.clientId === clientId);

    return {clientId, delivered: true};
  } catch {
    // Provider and storage errors can contain secrets. Never include them in the result.
    throw Error('Directory delivery unconfirmed. Reconcile the client and destination before retrying.');
  }
}

async function receive({origin, issuer, call, fetchImpl, name, reserved}) {
  const {privateKey, publicKey} = await crypto.subtle.generateKey(
    {name: 'ECDH', namedCurve: 'P-256'}, false, ['deriveBits']);

  const {kty, crv, x, y} = await crypto.subtle.exportKey('jwk', publicKey);
  const sealTo = {kty, crv, x, y};
  const {thumbprint} = await importSealKey(sealTo);
  const started = now();
  const result = await call(tool, {name, sealTo, confirm: 'CONFIRM DIRECTORY CLIENT ' + name});
  const {clientId, tokenRequest: request, handoff} = result;
  requireValid(result.name === name && !('client_secret' in result) && !('clientSecret' in result) &&
    validClientId(clientId) && !clientId.startsWith('nmcp_') && !reserved.has(clientId) &&
    request.grant_type === 'client_credentials' && request.scope === 'nathan:directory.read' &&
    request.resource === origin + '/directory' && validHandoffId(handoff.id) &&
    handoff.pickup === origin + '/mcp/handoff' && handoff.keyThumbprint === thumbprint &&
    Number.isSafeInteger(handoff.expiresAt) && handoff.expiresAt > now() &&
    handoff.expiresAt <= now() + HANDOFF_TTL_SECONDS + 30);

  const response = await fetchImpl(origin + '/mcp/handoff', {
    method: 'POST', redirect: 'error', credentials: 'omit', cache: 'no-store',
    headers: {'Content-Type': 'application/json'}, body: JSON.stringify({handoff: handoff.id}),
    signal: AbortSignal.timeout(8000),
  });

  requireValid(response.status === 200 && !response.redirected);
  const envelope = await response.json();
  requireValid(envelope.keyThumbprint === thumbprint && envelope.clientId === clientId &&
    z.string().max(16383).safeParse(envelope.sealed).success);
  const payload = await openSealed(privateKey, envelope.sealed, thumbprint);
  requireValid(payload.v === 1 && payload.issuer === issuer && payload.registration === 'directory' &&
    payload.client_id === clientId && payload.handoff === handoff.id &&
    Number.isSafeInteger(payload.iat) && payload.iat >= started - 30 && payload.iat <= now() + 30 &&
    payload.exp === handoff.expiresAt && payload.exp === payload.iat + HANDOFF_TTL_SECONDS &&
    payload.exp > now() && z.string().regex(/^[!-~]{1,1024}$/).safeParse(payload.client_secret).success);

  return {clientId, clientSecret: payload.client_secret};
}
