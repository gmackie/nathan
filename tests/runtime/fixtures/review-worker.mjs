import auth from "../../../.nathan/build-auth/worker.js";

export * from "../../../.nathan/build-auth/worker.js";

// Observe the verification request's own D1 queries. Background delivery also uses this
// table, so keep both the observation and the wrapped binding local to this request.
export default {
  ...auth,
  async fetch(request, env, ctx) {
    if (new URL(request.url).pathname !== "/sign-in/email/verify") return auth.fetch(request, env, ctx);

    let consulted = false;

    const DB = new Proxy(env.DB, {
      get(db, key) {
        if (key === "prepare") return sql => {
          if (/\bnathan_email_delivery_order\b/i.test(sql)) {
            consulted = true;
            ctx.waitUntil(env.TEST_PUBLICATION.fetch("https://test.invalid/publication"));
          }

          return db.prepare(sql);
        };

        const value = db[key];

        return value instanceof Function ? value.bind(db) : value;
      }
    });

    const response = await auth.fetch(request, { ...env, DB }, ctx);
    const observed = new Response(response.body, response);
    observed.headers.set("X-Test-Publication-Query", String(consulted));

    return observed;
  }
};
