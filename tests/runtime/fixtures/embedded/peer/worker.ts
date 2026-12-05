import type { NathanService } from "@nathan/worker";

interface Env {
  IDENTITY: Service<NathanService>;
}

export default {
  async fetch(request, env) {
    // A host that owns "/" asks Nathan for a pending sign-in first (NATH-58), then serves its page.
    if (new URL(request.url).pathname === "/") return (await env.IDENTITY.resume(request)) ?? new Response("peer /");
    return env.IDENTITY.handle(request);
  }
} satisfies ExportedHandler<Env>;
