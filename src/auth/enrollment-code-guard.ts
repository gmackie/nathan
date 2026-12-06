import { APIError } from "better-auth/api";

/**
 * NATH-51 re-review SF-1: migration 0041 aborts a passkey or authenticator-app write while the user's
 * operator enrollment code is unredeemed. The request gate (firstFactorGate) normally refuses first, but
 * when the two disagree (a write in flight across `child promote` or a grant, or a stale code row) the
 * trigger's D1 error would reach Better Auth as an ordinary exception and surface as a bare 500.
 *
 * `enrollmentGuardedD1` wraps the D1 binding Better Auth's adapter uses, so that one abort becomes the
 * same 403 ENROLLMENT_CODE_REQUIRED the request gate returns. Every other error passes through unchanged.
 */
export const ENROLLMENT_CODE_REQUIRED_MESSAGE =
  "Enter the one-time enrollment code from your operator on this page before adding your first passkey or authenticator app.";
// The exact RAISE text in migration 0041, so no other error that happens to mention the code is translated.
const TRIGGER_ABORT = /\bENROLLMENT_CODE_REQUIRED: redeem the operator enrollment code before enrolling a first factor\b/;

export function enrollmentCodeRefusal() {
  return new APIError("FORBIDDEN", { code: "ENROLLMENT_CODE_REQUIRED", message: ENROLLMENT_CODE_REQUIRED_MESSAGE });
}
function translate(error: unknown): never {
  const message = error instanceof Error ? error.message : String(error);
  const cause = error instanceof Error && error.cause instanceof Error ? error.cause.message : "";
  if (TRIGGER_ABORT.test(message) || TRIGGER_ABORT.test(cause)) throw enrollmentCodeRefusal();
  throw error;
}
const guarded = <T>(run: () => Promise<T>): Promise<T> => {
  try { return run().catch(translate); } catch (error) { return translate(error); }
};

// D1's batch() needs its own statement objects, not proxies of them.
const unwrapped = new WeakMap<object, D1PreparedStatement>();
function statement(target: D1PreparedStatement): D1PreparedStatement {
  const proxy = new Proxy(target, {
    get(stmt, prop) {
      const value = Reflect.get(stmt, prop, stmt);
      if (typeof value !== "function") return value;
      if (prop === "bind") return (...values: unknown[]) => statement(value.apply(stmt, values));
      if (prop === "first" || prop === "all" || prop === "run" || prop === "raw")
        return (...args: unknown[]) => guarded(() => value.apply(stmt, args));
      return value.bind(stmt);
    }
  });
  unwrapped.set(proxy, target);
  return proxy;
}

export function enrollmentGuardedD1(db: D1Database): D1Database {
  return new Proxy(db, {
    get(target, prop) {
      const value = Reflect.get(target, prop, target);
      if (typeof value !== "function") return value;
      if (prop === "prepare") return (query: string) => statement(value.call(target, query));
      if (prop === "batch") return (statements: D1PreparedStatement[]) =>
        guarded(() => value.call(target, statements.map(s => unwrapped.get(s) ?? s)));
      if (prop === "exec") return (...args: unknown[]) => guarded(() => value.apply(target, args));
      return value.bind(target);
    }
  });
}
