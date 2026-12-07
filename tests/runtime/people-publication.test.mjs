/** Runs the new public projection through the actual built Nathan Worker and Better Auth issuer. */
import test from 'node:test';
import assert from 'node:assert/strict';
import { authWorker,randomKey,enrollAdmin,studioPost } from './helpers.mjs';

test('workerd issues the dedicated People machine token, serves only publications and enforces live revocation',async()=>{
  const origin='https://people.example.test',secret=randomKey()+randomKey();
  const mf=await authWorker('people.example.test',{BETTER_AUTH_SECRET:secret});
  try{
    const db=await mf.getD1Database('DB'),admin=await enrollAdmin(db,secret);
    const fetcher={fetch:(url,init)=>mf.dispatchFetch(url,init)};
    const post=(path,body)=>studioPost(fetcher,origin,'/studio/api/v1'+path,body,admin.cookie);
    const published=await post('/people/publication',{kind:'person',subject:'admin-1',expectedRevision:0,published:true,profile:{displayName:'Published profile',title:'Engineer'},idempotencyKey:'publish-runtime'});
    assert.equal(published.status,200,await published.clone().text());
    const created=await post('/people/clients',{name:'People test reader',confirm:'CONFIRM PEOPLE CLIENT People test reader'});
    assert.equal(created.status,200);const client=(await created.json()).data;
    const response=await mf.dispatchFetch(origin+'/api/auth/oauth2/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded',Authorization:'Basic '+btoa(client.client_id+':'+client.client_secret)},body:new URLSearchParams({grant_type:'client_credentials',scope:'nathan:people.read',resource:origin+'/people'}).toString()});
    assert.equal(response.status,200,await response.clone().text());const issued=await response.json();assert.equal(issued.token_type,'Bearer');assert.ok(issued.expires_in<=300);
    const get=path=>mf.dispatchFetch(origin+path,{headers:{Authorization:'Bearer '+issued.access_token}});
    const page=await get('/people/v1/people');assert.equal(page.status,200,await page.clone().text());const body=await page.json();
    assert.equal(body.items.length,1);assert.deepEqual(body.items[0].profile,{displayName:'Published profile',title:'Engineer'});assert(!JSON.stringify(body).includes('admin@example.test'));assert.equal(page.headers.get('Cache-Control'),'no-store');
    assert.equal((await get('/directory/v1/changes')).status,401);
    const unpublished=await post('/people/publication',{kind:'person',subject:'admin-1',expectedRevision:1,published:false,profile:{},idempotencyKey:'unpublish-runtime'});assert.equal(unpublished.status,200);
    assert.equal((await (await get('/people/v1/people')).json()).items.length,0);
    const changes=await (await get('/people/v1/changes')).json();assert.equal(changes.items.at(-1).operation,'delete');assert.ok(changes.items.every(item=>!('profile' in item)));
    const disabled=await post('/clients/status',{clientId:client.client_id,disabled:true});assert.equal(disabled.status,200);assert.equal((await get('/people/v1/people')).status,401);
  }finally{await mf.dispose();}
});
