/**
 * Plan Phase 4 (People, sessions and audit): input schemas of the account and audit-log routes of
 * the Identity Studio JSON API v1. Like ./schemas.ts this module imports nothing but zod (and that
 * module's primitives), so the Studio SPA can share it.
 *
 * As everywhere in the API, the schemas describe shape. The services (../account-admin.ts,
 * ../audit-log.ts) repeat every check against current state and audit what they refuse.
 */
import { z } from "zod";
import { userId } from "./schemas";

const confirm = z.string().max(600);
const account = userId.min(1);

// ---- One person's account -------------------------------------------------------------------------

export const accountQuery = z.looseObject({ id: account });

/** confirm: `CONFIRM END SESSION <sessionId>` */
export const sessionEndInput = z.looseObject({ userId: account, sessionId: z.string().regex(/^[A-Za-z0-9._:-]{1,128}$/), confirm });

/** confirm: `CONFIRM SIGN OUT EVERYWHERE <email>` */
export const signOutEverywhereInput = z.looseObject({ userId: account, confirm });

/** confirm: `CONFIRM REVOKE CONSENT <clientId> <email>` */
export const consentRevokeInput = z.looseObject({ userId: account, clientId: z.string().regex(/^[A-Za-z0-9._-]{1,200}$/), confirm });

/** confirm: `CONFIRM REVOKE CONNECTION <grantId>` */
export const mcpConnectionRevokeInput = z.looseObject({ userId: account, grantId: z.string().regex(/^nmcp_g_[A-Za-z0-9_-]{43}$/), confirm });

/** confirm: `CONFIRM BLOCK <email>` */
export const blockInput = z.looseObject({ userId: account, reason: z.string().max(200).optional(), confirm });

/** confirm: `CONFIRM UNBLOCK <email>`, or with directoryOverride `CONFIRM UNBLOCK <email> OVERRIDE DIRECTORY <connection>` */
export const unblockInput = z.looseObject({ userId: account, directoryOverride: z.boolean().optional(), confirm });

// ---- Audit log ------------------------------------------------------------------------------------

/** Page size of a search or a record's activity. */
export const AUDIT_PAGE = { default: 50, max: 200 } as const;

/** Rows in one export. */
export const AUDIT_EXPORT = { default: 1000, max: 5000 } as const;
export const AUDIT_RECORD_KINDS = ["user", "connection", "record"] as const;

/** A registered MCP endpoint can use all 512 characters. */
export const AUDIT_RECORD_ID_MAX = 512;

const filter = (max: number) => z.string().max(max).optional();

/** `target` is a case-sensitive prefix. `from` and `to` are Unix seconds or ISO 8601, both inclusive. */
const auditFilter = { actor: filter(256), action: filter(128), target: filter(400), outcome: filter(64) };
const queryTime = z.string().max(40).optional();

const queryLimit = z.string().regex(/^\d{1,3}$/).refine(value => Number(value) >= 1 && Number(value) <= AUDIT_PAGE.max,
  "Limit must be between 1 and " + AUDIT_PAGE.max).optional();

/** Opaque: pass back `nextCursor` unchanged. */
const cursor = z.string().regex(/^\d{1,11}\.\d{1,15}\.\d{1,15}$/).optional();

export const auditSearchQuery = z.looseObject({ ...auditFilter, from: queryTime, to: queryTime, limit: queryLimit, cursor });
export const auditRecordQuery = z.looseObject({ id: z.string().min(1).max(AUDIT_RECORD_ID_MAX), kind: z.enum(AUDIT_RECORD_KINDS).optional(), limit: queryLimit, cursor });
const bodyTime = z.union([z.string().max(40), z.number().int().nonnegative()]).optional();

export const auditExportInput = z.looseObject({
  format: z.enum(["csv", "json"]), ...auditFilter, from: bodyTime, to: bodyTime,
  limit: z.number().int().min(1).max(AUDIT_EXPORT.max).optional(), cursor
});

export type SessionEndInput = z.infer<typeof sessionEndInput>;

export type BlockInput = z.infer<typeof blockInput>;

export type UnblockInput = z.infer<typeof unblockInput>;

export type AuditExportInput = z.infer<typeof auditExportInput>;
