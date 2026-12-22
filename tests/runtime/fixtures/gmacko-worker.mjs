/** Only the local test Worker replaces the optional queue with an in-process capture. */
import auth from "../../../.nathan/build-auth/worker.js";

export * from "../../../.nathan/build-auth/worker.js";

export default {
  ...auth,
  fetch(request, env, ctx) {
    const send = async value => {
      await env.TEST_PUSH.fetch("https://test.invalid/queue", { method: "POST", body: JSON.stringify(value) });
    };

    return auth.fetch(request, { ...env, NATHAN_AGENT_PUSH: { send } }, ctx);
  }
};
