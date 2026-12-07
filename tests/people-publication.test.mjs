import test from 'node:test';
import assert from 'node:assert/strict';
import { DatabaseSync } from 'node:sqlite';
import { readFileSync,mkdirSync } from 'node:fs';
import { buildSync } from 'esbuild';
import { generateKeyPair,exportJWK,SignJWT } from 'jose';
import { normalizePublication,publicationDigest,publicationStatements,publicationView,sourceExistsSql } from '../src/shared/people-projection.mjs';

const base={kind:'person',subject:'person-1',expectedRevision:0,published:true,profile:{displayName:'Person One',title:'Engineer'},idempotencyKey:'publish-1'};
function database(){
  const db=new DatabaseSync(':memory:');
  db.exec('CREATE TABLE "user"(id TEXT PRIMARY KEY,banned INTEGER);CREATE TABLE nathan_groups(id TEXT PRIMARY KEY);CREATE TABLE nathan_scim_users(user_id TEXT,link_state TEXT,override_cause TEXT);CREATE TABLE nathan_security_audit(id TEXT PRIMARY KEY,actor TEXT,action TEXT,target TEXT,outcome TEXT);');
  db.exec(readFileSync('migrations/0049_people_publication.sql','utf8'));
  db.prepare('INSERT INTO "user" VALUES(?,0)').run('person-1');db.prepare('INSERT INTO nathan_groups VALUES(?)').run('group-1');
  return db;
}
async function apply(db,raw){
  const input=normalizePublication(raw);const digest=await publicationDigest(input);
  const receipt={revision:String(input.expectedRevision+1),published:input.published};
  db.exec('BEGIN');try{for(const s of publicationStatements(input,'admin-1',digest,receipt))db.prepare(s.sql).run(...s.params);db.exec('COMMIT');}catch(error){db.exec('ROLLBACK');throw error;}
}
test('publication rejects raw HR, membership, grants and unknown fields',()=>{
  for(const field of ['employeeNumber','costCenter','salary','members','grants','role','email','__proto__'])assert.throws(()=>normalizePublication({...base,profile:JSON.parse('{"displayName":"Person","'+field+'":"secret"}')}));
  assert.throws(()=>normalizePublication({...base,profile:{displayName:'Person',skills:['x',undefined]}}));
  assert.throws(()=>normalizePublication({...base,published:false}));
  assert.throws(()=>normalizePublication({...base,profile:{displayName:'Person',timeZone:'not/a/timezone'}}));
});
test('publication, revision, change and audit commit together; stale writers leave no side effects',async()=>{
  const db=database();await apply(db,base);
  const row=db.prepare('SELECT * FROM nathan_people_publications').get();
  assert.deepEqual(publicationView(row,'https://id.test/api/auth').profile,base.profile);
  await assert.rejects(apply(db,{...base,idempotencyKey:'stale',profile:{displayName:'Replacement'}}));
  assert.equal(db.prepare('SELECT count(*) AS n FROM nathan_people_changes').get().n,1);
  assert.equal(db.prepare('SELECT count(*) AS n FROM nathan_people_commands').get().n,1);
  assert.equal(db.prepare('SELECT count(*) AS n FROM nathan_security_audit').get().n,1);
  assert.equal(db.prepare('SELECT count(*) AS n FROM nathan_people_command_guards').get().n,0);
  await apply(db,{...base,expectedRevision:1,idempotencyKey:'update-1',profile:{displayName:'Updated'}});
  assert.equal(db.prepare('SELECT revision FROM nathan_people_publications').get().revision,2);
  db.close();
});
test('blocking/deleting sources tombstones publication and never republishes on unblock',async()=>{
  const db=database();await apply(db,base);
  db.exec('UPDATE "user" SET banned=1');
  assert.deepEqual({...db.prepare('SELECT published,revision,profile_json FROM nathan_people_publications').get()},{published:0,revision:2,profile_json:'{}'});
  assert.equal(db.prepare('SELECT operation FROM nathan_people_changes ORDER BY sequence DESC LIMIT 1').get().operation,'delete');
  db.exec('UPDATE "user" SET banned=0');assert.equal(db.prepare('SELECT published FROM nathan_people_publications').get().published,0);
  await apply(db,{...base,expectedRevision:2,idempotencyKey:'republish'});
  db.exec('DELETE FROM "user"');assert.equal(db.prepare('SELECT published FROM nathan_people_publications').get().published,0);
  await apply(db,{...base,kind:'group',subject:'group-1',idempotencyKey:'group-1',profile:{displayName:'Group'}});
  db.exec('DELETE FROM nathan_groups');assert.equal(db.prepare("SELECT published FROM nathan_people_publications WHERE kind='group'").get().published,0);
  const changes=db.prepare('SELECT * FROM nathan_people_changes').all();assert.ok(changes.every(c=>!('profile' in c)&&!('email' in c)));
  db.close();
});
test('unknown and blocked subjects cannot be published',async()=>{
  const db=database();await assert.rejects(apply(db,{...base,subject:'unknown'}));db.exec('UPDATE "user" SET banned=1');await assert.rejects(apply(db,base));
  assert.equal(db.prepare('SELECT '+sourceExistsSql('person')+' AS present').get('person-1').present,0);db.close();
});
test('SCIM deprovisioning tombstones exports even if the account is not banned',async()=>{
  const db=database();await apply(db,base);
  db.prepare('INSERT INTO nathan_scim_users VALUES(?,?,NULL)').run('person-1','deprovisioned');
  assert.equal(db.prepare('SELECT published FROM nathan_people_publications').get().published,0);
  await assert.rejects(apply(db,{...base,expectedRevision:2,idempotencyKey:'deprovisioned-republish'}));
  db.exec("UPDATE nathan_scim_users SET override_cause='explicit-lifecycle-review'");
  assert.equal(db.prepare('SELECT published FROM nathan_people_publications').get().published,0);
  await apply(db,{...base,expectedRevision:2,idempotencyKey:'reviewed-republish'});
  db.exec('UPDATE nathan_scim_users SET override_cause=NULL');assert.equal(db.prepare('SELECT published FROM nathan_people_publications').get().published,0);db.close();
});

mkdirSync('.nathan/people-test',{recursive:true});
buildSync({entryPoints:['src/auth/people/published-auth.ts'],outfile:'.nathan/people-test/auth.mjs',bundle:true,platform:'node',format:'esm',packages:'external'});
const {authenticatePeopleClient}=await import('../.nathan/people-test/auth.mjs');
const pair=await generateKeyPair('ES256');const jwk={...await exportJWK(pair.publicKey),kid:'people-test'};
async function token(overrides={}){return new SignJWT({sub:'client-1',client_id:'client-1',scope:'nathan:people.read',...overrides}).setProtectedHeader({alg:'ES256',kid:'people-test',typ:'at+jwt'}).setIssuer('https://id.test/api/auth').setAudience('https://id.test/people').setExpirationTime('2m').sign(pair.privateKey);}
test('People scope and audience stay separate from privileged directory; revocation is checked online',async()=>{
  let disabled=0,scopes='["nathan:people.read"]';
  const env={NATHAN_ISSUER:'https://id.test',DB:{prepare:()=>({bind:()=>({first:async()=>({disabled,scopes})})})}};
  const auth={api:{getJwks:async()=>({keys:[jwk]})}};
  const check=async credential=>authenticatePeopleClient(new Request('https://id.test/people/v1/groups',{headers:{Authorization:'Bearer '+credential}}),env,auth);
  const credential=await token();assert.equal(await check(credential),'client-1');
  disabled=1;assert.equal(await check(credential),null);disabled=0;
  scopes='["nathan:directory.read"]';assert.equal(await check(credential),null);scopes='["nathan:people.read"]';
  assert.equal(await check(await token({scope:'nathan:directory.read'})),null);
  assert.equal(await check(await token({sub:'person-1'})),null);
  assert.equal(await check(await token({cnf:{jkt:'proof-required'}})),null);
  const wrongAudience=await new SignJWT({sub:'client-1',client_id:'client-1',scope:'nathan:people.read'}).setProtectedHeader({alg:'ES256',kid:'people-test',typ:'at+jwt'}).setIssuer('https://id.test/api/auth').setAudience('https://id.test/directory').setExpirationTime('2m').sign(pair.privateKey);
  assert.equal(await check(wrongAudience),null);
  const multipleAudiences=await new SignJWT({sub:'client-1',client_id:'client-1',scope:'nathan:people.read'}).setProtectedHeader({alg:'ES256',kid:'people-test',typ:'at+jwt'}).setIssuer('https://id.test/api/auth').setAudience(['https://id.test/people','https://id.test/directory']).setExpirationTime('2m').sign(pair.privateKey);
  assert.equal(await check(multipleAudiences),null,'a matching audience among additional resources is not the exact People audience');
});
test('the change feed names a subject only after it has been published',()=>{
  const db=database();
  const insert=db.prepare("INSERT INTO nathan_people_publications(kind,subject,revision,published,profile_json,updated_by) VALUES('person',?,1,?,'{}','admin-1')");
  insert.run('person-1',0);
  db.prepare("UPDATE nathan_people_publications SET revision=2 WHERE subject='person-1'").run();
  assert.equal(db.prepare('SELECT count(*) AS n FROM nathan_people_changes').get().n,0,'never-published rows stay out of the feed');
  db.prepare("UPDATE nathan_people_publications SET published=1,revision=3 WHERE subject='person-1'").run();
  db.prepare("UPDATE nathan_people_publications SET published=0,revision=4 WHERE subject='person-1'").run();
  assert.deepEqual(db.prepare('SELECT operation FROM nathan_people_changes ORDER BY rowid').all().map(r=>r.operation),['upsert','delete']);
  db.close();
});
