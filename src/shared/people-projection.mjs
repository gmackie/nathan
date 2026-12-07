/** Explicit employee-visible publications. Raw HR values, memberships and grants never enter this module. */
import { auditStatement } from './rbac-store.mjs';

const PERSON_FIELDS = new Set(['displayName','title','department','location','timeZone','bio','skills']);
const GROUP_FIELDS = new Set(['displayName','description']);
const plain = value => value !== null && typeof value === 'object' && !Array.isArray(value)
  && (Object.getPrototypeOf(value) === Object.prototype || Object.getPrototypeOf(value) === null);
const text = (value, max = 256) => typeof value === 'string' && value.length > 0 && value.length <= max && !/[\x00-\x1f\x7f]/.test(value);

export class PeopleRefusal extends Error {
  constructor(message, status = 409) { super(message); this.status = status; }
}
export function normalizePublication(input) {
  if (!plain(input) || !['person','group'].includes(input.kind) || !text(input.subject)
    || !Number.isSafeInteger(input.expectedRevision) || input.expectedRevision < 0
    || typeof input.published !== 'boolean' || !text(input.idempotencyKey,128))
    throw new PeopleRefusal('Invalid publication',400);
  const unknown = Object.keys(input).filter(k => !['kind','subject','expectedRevision','published','profile','idempotencyKey'].includes(k));
  if (unknown.length) throw new PeopleRefusal('Unknown publication fields',400);
  if (!plain(input.profile)) throw new PeopleRefusal('A profile object is required',400);
  if (!input.published && Object.keys(input.profile).length) throw new PeopleRefusal('Unpublishing requires an empty profile',400);
  const allowed = input.kind === 'person' ? PERSON_FIELDS : GROUP_FIELDS;
  const profile = {};
  for (const key of Object.keys(input.profile).sort()) {
    const value = input.profile[key];
    if (!allowed.has(key)) throw new PeopleRefusal('That field is not publishable',400);
    if (key === 'skills') {
      if (!Array.isArray(value) || value.length > 20 || Array.from(value).some(v => !text(v,64))) throw new PeopleRefusal('Invalid skills',400);
      profile[key] = [...new Set(value)];
    } else {
      if (!text(value,key === 'bio' || key === 'description' ? 1000 : 128)) throw new PeopleRefusal('Invalid profile value',400);
      if (key === 'timeZone') { try { new Intl.DateTimeFormat('en',{timeZone:value}); } catch { throw new PeopleRefusal('Invalid time zone',400); } }
      profile[key] = value;
    }
  }
  if (input.published && !text(profile.displayName,128)) throw new PeopleRefusal('A display name is required',400);
  return {kind:input.kind,subject:input.subject,expectedRevision:input.expectedRevision,published:input.published,profile,idempotencyKey:input.idempotencyKey};
}
export function canonicalJson(value) {
  if (value === null || typeof value === 'boolean' || typeof value === 'string') return JSON.stringify(value);
  if (typeof value === 'number' && Number.isFinite(value)) return JSON.stringify(value);
  if (Array.isArray(value)) {
    for(let i=0;i<value.length;i++)if(!Object.hasOwn(value,i))throw new PeopleRefusal('Invalid canonical value',400);
    return '['+value.map(canonicalJson).join(',')+']';
  }
  if (plain(value)) return '{'+Object.keys(value).sort().map(k=>JSON.stringify(k)+':'+canonicalJson(value[k])).join(',')+'}';
  throw new PeopleRefusal('Invalid canonical value',400);
}
export async function publicationDigest(value) {
  const bytes = await crypto.subtle.digest('SHA-256',new TextEncoder().encode(canonicalJson(value)));
  return 'sha256:'+Array.from(new Uint8Array(bytes),b=>b.toString(16).padStart(2,'0')).join('');
}
export function sourceExistsSql(kind, alias = '') {
  const subject = alias ? alias+'.subject' : '?';
  return kind === 'person'
    ? 'EXISTS(SELECT 1 FROM "user" u WHERE u."id"='+subject+' AND NOT ifnull(u."banned" IN (1,\'1\'),0) AND NOT EXISTS(SELECT 1 FROM nathan_scim_users d WHERE d.user_id=u."id" AND d.link_state=\'deprovisioned\' AND d.override_cause IS NULL))'
    : 'EXISTS(SELECT 1 FROM nathan_groups g WHERE g.id='+subject+')';
}
export function publicationStatements(input,actor,digest,receipt) {
  const guard = crypto.randomUUID();
  const sourceCheck = input.published ? sourceExistsSql(input.kind) : '1';
  const revisionCheck = input.expectedRevision === 0
    ? 'NOT EXISTS(SELECT 1 FROM nathan_people_publications WHERE kind=? AND subject=?)'
    : 'EXISTS(SELECT 1 FROM nathan_people_publications WHERE kind=? AND subject=? AND revision=?)';
  const params = [...(input.published ? [input.subject] : []),input.kind,input.subject,...(input.expectedRevision === 0 ? [] : [input.expectedRevision])];
  return [
    {sql:'INSERT INTO nathan_people_command_guards(id,valid) SELECT ?,CASE WHEN ('+sourceCheck+') AND ('+revisionCheck+') THEN 1 ELSE 0 END',params:[guard,...params]},
    {sql:'INSERT INTO nathan_people_publications(kind,subject,revision,published,profile_json,updated_by) VALUES(?,?,?,?,?,?) ON CONFLICT(kind,subject) DO UPDATE SET revision=excluded.revision,published=excluded.published,profile_json=excluded.profile_json,updated_by=excluded.updated_by,updated_at=unixepoch()',params:[input.kind,input.subject,input.expectedRevision+1,input.published?1:0,JSON.stringify(input.profile),actor]},
    {sql:'INSERT INTO nathan_people_commands(idempotency_key,request_digest,actor,result_json) VALUES(?,?,?,?)',params:[input.idempotencyKey,digest,actor,JSON.stringify(receipt)]},
    auditStatement(actor,'people.publication',input.kind+':'+input.subject,input.published?'published':'unpublished'),
    {sql:'DELETE FROM nathan_people_command_guards WHERE id=?',params:[guard]}
  ];
}
export function publicationView(row,issuer) {
  const profile=normalizePublication({kind:row.kind,subject:row.subject,expectedRevision:row.revision,published:row.published===1,profile:JSON.parse(row.profile_json),idempotencyKey:'projection-validation'}).profile;
  return {kind:row.kind,issuer,subject:row.subject,revision:String(row.revision),profile,publishedAt:new Date(row.updated_at*1000).toISOString()};
}
export function pageInputs(query = {}) {
  const limit = query.limit == null ? 100 : Number(query.limit);
  const cursor = query.cursor ?? '';
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 200 || (cursor !== '' && !text(cursor,256))) throw new PeopleRefusal('Invalid pagination',400);
  return {limit,cursor};
}
