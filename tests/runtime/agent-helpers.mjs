/** Agent CLI and human passkey for a local id.example.test Miniflare issuer. */
import assert from "node:assert/strict";
import { writeFile } from "node:fs/promises";
import { join } from "node:path";
import { agentStatus, enrollAgent, resumePlan, submitPlan, waitForPlan } from "../../scripts/lib/agent-command.mjs";
import { passkeySignIn, softwarePasskey } from "./passkey-authenticator.mjs";

const host = "id.example.test";
const origin = "https://" + host;
const user = "admin-1";

async function approve(worker, phone, request, review = []) {
  const { approvalUrl, approvalCode, keyThumbprint } = request;
  assert.equal(new URL(approvalUrl).origin, origin);
  const headers = { Cookie: phone.cookie };
  const response = await worker.dispatchFetch(approvalUrl, { headers });
  assert.equal(response.status, 200);
  const html = await response.text();

  assert.ok(html.includes(approvalCode ?? keyThumbprint), "the phone must show the CLI's code or key thumbprint");

  for (const detail of review) assert.ok(html.includes(detail), "review must show " + detail);
  const csrf = /name="csrf" value="([^"]+)"/.exec(html)?.[1];
  const issued = /name="issued" value="([^"]+)"/.exec(html)?.[1];
  const challenge = /data-approve="([^"]+)"/.exec(html)?.[1];
  assert.ok(csrf && issued && challenge, "approval requires a digest-bound passkey challenge");
  const assertion = JSON.stringify(phone.key.assert(challenge, origin, host, user));

  const decide = () => worker.dispatchFetch(approvalUrl, {
    method: "POST", headers: { ...headers, "Content-Type": "application/x-www-form-urlencoded", Origin: origin, "Sec-Fetch-Site": "same-origin" },
    body: new URLSearchParams({ csrf, issued, decision: "approve", assertion }).toString()
  });

  const accepted = await decide();
  assert.equal(accepted.status, 200);
  const receipt = await accepted.text();
  assert.equal((await decide()).status, 410, "the same decision cannot execute a second time");

  return receipt;
}

/** Call after enrollAdmin. Give each agent a fresh private key directory. */
export async function enrollAgentFixture(t, worker, db, keyDir) {
  const key = softwarePasskey();
  await db.prepare("UPDATE passkey SET publicKey=?,credentialID=?,counter=0 WHERE id='pk-admin-1' AND userId=?").bind(key.publicKey, key.credentialId, user).run();

  const localFetch = (url, init) => {
    assert.equal(new URL(url).origin, origin);

    return worker.dispatchFetch(url, init);
  };

  const cli = async call => {
    const proxy = t.mock.method(globalThis, "fetch", localFetch);

    try { return await call(); } finally { proxy.mock.restore(); }
  };

  const agent = { origin, keyDir };
  const enrollment = await cli(() => enrollAgent({ ...agent, name: "test-agent", host: "test-host" }));
  assert.equal(enrollment.state, "pending");
  await assert.rejects(cli(() => agentStatus(agent)), /agent|assertion/i);
  const phone = { ...await passkeySignIn(worker, origin, key, user), key };
  await approve(worker, phone, enrollment);
  assert.equal((await cli(() => agentStatus(agent))).state, "active");

  const file = join(keyDir, "plan.json");

  const submit = async (steps, summary = "Activate the service client") => {
    await writeFile(file, JSON.stringify({ summary, steps }));

    return cli(() => submitPlan({ ...agent, file }));
  };

  const accept = (plan, review) => approve(worker, phone, plan, review);
  const resume = plan => cli(() => resumePlan({ ...agent, plan: plan.planId }));
  const status = plan => cli(() => waitForPlan({ ...agent, plan: plan.planId, timeout: "1" }));

  const run = async steps => {
    const request = await submit(steps);
    await accept(request);

    return status(request);
  };

  return { localFetch, phone, submit, accept, status, resume, run };
}
