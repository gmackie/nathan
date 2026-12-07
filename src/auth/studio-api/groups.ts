/** NATH-62..65 Studio API v1: dynamic groups, owners, overrides, freezes, attestation and generators. */
import { applyGroupOperation, groupDetail, listGroups, listGenerators, previewGenerator, previewRule, GroupRefusal } from "../groups/service";
import type { StudioRoute } from "./router";
import { rejected, studioError, StudioApiError } from "./http";
import { groupsQuery, groupDetailQuery, groupInput, groupPreviewInput, generatorPreviewInput, noInput } from "./schemas";
import { groupApprovalState, applyGroupApproval, ApprovalRefusal } from "../open-approval";
import { groupApprovalInput, groupApprovalQuery } from "../open-approval-schema";

/** Group refusals carry safe messages; an unknown group is a 404. */
export function groupRefusal(error: unknown): StudioApiError {
  if (error instanceof GroupRefusal) return error.status === 404 ? studioError(404, "not_found", error.message) : rejected(error.message);
  return rejected("Group change rejected");
}
const admin = (actor: string) => ({ userId: actor, admin: true });

export const routes: StudioRoute[] = [
  { method: "GET", path: "/groups/open-approval", action: "groups.openApproval.read", input: groupApprovalQuery,
    refusal: error => error instanceof ApprovalRefusal ? studioError(error.status, error.code, error.message) : rejected("Open Approval is unavailable"),
    run: ({ env, actor, principal }, query) => groupApprovalState(env, { ...admin(actor), sessionId: principal.sessionId }, query) },
  { method: "POST", path: "/groups/open-approval", action: "groups.openApproval.apply", input: groupApprovalInput, maxBytes: 4096,
    refusal: error => error instanceof ApprovalRefusal ? studioError(error.status, error.code, error.message) : rejected("Open Approval operation rejected"),
    run: ({ env, actor, principal }, body) => applyGroupApproval(env, { ...admin(actor), sessionId: principal.sessionId }, body) },
  { method: "GET", path: "/groups", action: "groups.read", input: groupsQuery, refusal: groupRefusal,
    run: ({ env, actor }, q) => listGroups(env, admin(actor), { search: q.search, kind: q.kind, attention: Boolean(q.attention) }) },
  { method: "GET", path: "/groups/detail", action: "groups.detail.read", input: groupDetailQuery, refusal: groupRefusal,
    run: ({ env, actor }, q) => groupDetail(env, admin(actor), q.id, { offset: Number(q.offset ?? 0), search: q.search }) },
  { method: "GET", path: "/groups/generators", action: "groups.generators.read", input: noInput, refusal: groupRefusal,
    run: ({ env }) => listGenerators(env) },
  { method: "POST", path: "/groups/preview", action: "groups.preview", input: groupPreviewInput, maxBytes: 32768, refusal: groupRefusal,
    run: ({ env, actor }, body) => previewRule(env, admin(actor), body) },
  { method: "POST", path: "/groups/generators/preview", action: "groups.generators.preview", input: generatorPreviewInput, maxBytes: 32768, refusal: groupRefusal,
    run: ({ env, actor }, body) => previewGenerator(env, admin(actor), body) },
  { method: "POST", path: "/groups", action: "groups.apply", input: groupInput, maxBytes: 32768, refusal: groupRefusal,
    run: ({ env, actor }, body) => applyGroupOperation(env, admin(actor), body) }
];
