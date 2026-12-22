import { WorkerEntrypoint } from "cloudflare:workers";
import type { AuthEnv } from "../env.ts";
import { grantAuthority } from "./grant-authority.ts";

// The installed Worker exposes plain RPC types. Keep validation and its
// dependencies inside the bundle, including for a standalone consumer.
type Enrollment = { issuer: string; principalId: string; generation: number };

type GrantReference = { tenantId: string; approvalRef: string };

type GrantTarget = {
  subject: Enrollment & { tenantId: string };
  sessionId: string | null;
  permissions: { resource: string; action: "app.enable" | "app.disable" | "client.enable" | "client.disable" }[];
  operation: "issue" | "check";
  approvalRef: string;
};

type GrantManager = {
  tenantId: string;
  actorId: string;
  intent: { audience: "steward.grants.v1" } & (
    | { operation: "issue"; approvalRef: string }
    | ({ operation: "suspend" } & Enrollment)
  );
};

// Private read-only service binding for Steward. No fetch or management routes.
export class NathanGrantAuthority extends WorkerEntrypoint<AuthEnv> {
  approval(input: GrantReference) {
    return grantAuthority(this.env).approval(input);
  }

  currentAccess(input: GrantTarget) {
    return grantAuthority(this.env).currentAccess(input);
  }

  manager(input: GrantManager) {
    return grantAuthority(this.env).manager(input);
  }
}
