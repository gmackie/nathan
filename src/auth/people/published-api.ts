import type { AuthEnv } from '../env';
import { issuerOf } from '../rbac';
import { audit } from '../admin-service';
import { peoplePage,peopleEntity,peopleChanges,PeopleRefusal } from './publication';

import { authenticatePeopleClient,PEOPLE_SCOPE,peopleResource } from './published-auth';
export { authenticatePeopleClient,PEOPLE_SCOPE,peopleResource } from './published-auth';
const headers={'Cache-Control':'no-store','X-Content-Type-Options':'nosniff'};
const json=(status:number,body:unknown)=>Response.json(body,{status,headers});

export async function handlePublishedPeopleApi(request:Request,env:AuthEnv,auth:any) {
  const url=new URL(request.url);
  if(request.method!=='GET')return json(405,{error:'method_not_allowed'});
  if(!['/people/v1/people','/people/v1/groups','/people/v1/entity','/people/v1/changes'].includes(url.pathname))return json(404,{error:'not_found'});
  if(!await authenticatePeopleClient(request,env,auth))return new Response(JSON.stringify({error:'invalid_token'}),{status:401,headers:{...headers,'Content-Type':'application/json','WWW-Authenticate':`Bearer scope="${PEOPLE_SCOPE}", resource="${peopleResource(env)}"`}});
  try {
    if(url.pathname==='/people/v1/changes')return json(200,await peopleChanges(env,url.searchParams.get('cursor'),url.searchParams.get('limit')));
    if(url.pathname==='/people/v1/entity'){
      const kind=url.searchParams.get('kind');if(kind!=='person'&&kind!=='group')throw new PeopleRefusal('Invalid kind',400);
      const item=await peopleEntity(env,kind,url.searchParams.get('subject')??'');return item?json(200,{schemaVersion:1,issuer:issuerOf(env),observedAt:new Date().toISOString(),item}):json(404,{error:'not_found'});
    }
    return json(200,await peoplePage(env,url.pathname.endsWith('/groups')?'group':'person',Object.fromEntries(url.searchParams)));
  }catch(error){return error instanceof PeopleRefusal?json(error.status,{error:'invalid_request',message:error.message}):json(503,{error:'temporarily_unavailable'});}
}
export async function createPeopleClient(auth:any,env:AuthEnv,headers:Headers,input:any,actor:string) {
  const name=typeof input?.name==='string'?input.name.trim():'';
  if(!name||name.length>100||/[\x00-\x1f\x7f]/.test(name)||input?.confirm!=='CONFIRM PEOPLE CLIENT '+name){await audit(env,actor,'people.client.create','people','refused');throw new PeopleRefusal('Invalid client confirmation',400);}
  await audit(env,actor,'people.client.create','people','attempted');
  try {
    const client=await auth.api.adminCreateOAuthClient({headers,body:{client_name:name,grant_types:['client_credentials'],token_endpoint_auth_method:'client_secret_basic',client_credentials_scopes:[PEOPLE_SCOPE],resources:[peopleResource(env)],skip_consent:false}});
    await audit(env,actor,'people.client.create',String(client?.client_id??'people'),'succeeded');
    return {...client,tokenRequest:{grant_type:'client_credentials',scope:PEOPLE_SCOPE,resource:peopleResource(env)}};
  }catch(error){await audit(env,actor,'people.client.create','people','failed');throw error;}
}
