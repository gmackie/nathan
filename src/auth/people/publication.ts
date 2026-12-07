import type { AuthEnv } from '../env';
import { audit } from '../admin-service';
import { issuerOf } from '../rbac';
import { normalizePublication, publicationDigest, publicationStatements, publicationView, PeopleRefusal, pageInputs, sourceExistsSql } from '../../shared/people-projection.mjs';

export { PeopleRefusal };
type PublicationRow = {kind:'person'|'group';subject:string;revision:number;published:number;profile_json:string;updated_at:number};
type CommandRow = {request_digest:string;actor:string;result_json:string};

export async function publishPeople(env:AuthEnv, raw:unknown, actor:string) {
  let target='publication';
  try {
    const input=normalizePublication(raw);target=input.kind+':'+input.subject;
    const digest=await publicationDigest(input);
    const replay=async()=>{
      const row=await env.DB.prepare('SELECT request_digest,actor,result_json FROM nathan_people_commands WHERE idempotency_key=?').bind(input.idempotencyKey).first<CommandRow>();
      if(!row)return null;
      if(row.request_digest!==digest||row.actor!==actor)throw new PeopleRefusal('Idempotency key already used');
      return JSON.parse(row.result_json);
    };
    const previous=await replay();if(previous)return previous;
    const receipt={schemaVersion:1,kind:input.kind,issuer:issuerOf(env),subject:input.subject,revision:String(input.expectedRevision+1),published:input.published,requestDigest:digest};
    try {
      await env.DB.batch(publicationStatements(input,actor,digest,receipt).map(s=>env.DB.prepare(s.sql).bind(...s.params)));
    } catch {
      const result=await replay();if(result)return result;
      throw new PeopleRefusal('Publication changed or the source record is unavailable');
    }
    return receipt;
  } catch(error) {
    await audit(env,actor,'people.publication',target,'refused').catch(()=>{});
    throw error;
  }
}

export async function peoplePage(env:AuthEnv,kind:'person'|'group',query:Record<string,unknown>={}) {
  const {limit,cursor}=pageInputs(query);
  const [page,head]=await env.DB.batch([
    env.DB.prepare('SELECT p.* FROM nathan_people_publications p WHERE kind=? AND published=1 AND subject>? AND '+sourceExistsSql(kind,'p')+' ORDER BY subject LIMIT ?').bind(kind,cursor,limit+1),
    env.DB.prepare('SELECT coalesce(max(sequence),0) AS sequence FROM nathan_people_changes')
  ]);
  const rows=page.results as unknown as PublicationRow[];
  const visible=rows.slice(0,limit);
  return {schemaVersion:1,issuer:issuerOf(env),observedAt:new Date().toISOString(),items:visible.map(r=>publicationView(r,issuerOf(env))),nextCursor:rows.length>limit?visible.at(-1)!.subject:null,changeCursor:(head.results[0] as {sequence:number}).sequence};
}
export async function peopleEntity(env:AuthEnv,kind:'person'|'group',subject:string) {
  if(!subject||subject.length>256)throw new PeopleRefusal('Invalid subject',400);
  const row=await env.DB.prepare('SELECT p.* FROM nathan_people_publications p WHERE kind=? AND subject=? AND published=1 AND '+sourceExistsSql(kind,'p')).bind(kind,subject).first<PublicationRow>();
  return row?publicationView(row,issuerOf(env)):null;
}
export async function peopleChanges(env:AuthEnv,cursor:unknown,limitInput:unknown) {
  const after=cursor==null?0:Number(cursor);const limit=limitInput==null?100:Number(limitInput);
  if(!Number.isSafeInteger(after)||after<0||!Number.isSafeInteger(limit)||limit<1||limit>200)throw new PeopleRefusal('Invalid pagination',400);
  const rows=(await env.DB.prepare('SELECT sequence,kind,subject,revision,operation,occurred_at FROM nathan_people_changes WHERE sequence>? ORDER BY sequence LIMIT ?').bind(after,limit+1).all<{sequence:number;kind:string;subject:string;revision:number;operation:string;occurred_at:number}>()).results;
  const page=rows.slice(0,limit);
  return {schemaVersion:1,issuer:issuerOf(env),observedAt:new Date().toISOString(),items:page.map(r=>({...r,revision:String(r.revision)})),nextCursor:page.at(-1)?.sequence??after,hasMore:rows.length>limit};
}

/** Administrator inspection may include unpublished records; the external projection never does. */
export async function publicationAdminView(env:AuthEnv,kind:'person'|'group',subject:string) {
  const row=await env.DB.prepare('SELECT * FROM nathan_people_publications WHERE kind=? AND subject=?').bind(kind,subject).first<PublicationRow>();
  return row?{...publicationView(row,issuerOf(env)),published:row.published===1}:{kind,issuer:issuerOf(env),subject,revision:'0',published:false,profile:{}};
}
