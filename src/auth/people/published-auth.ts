import { createLocalJWKSet,jwtVerify } from 'jose';
import type { AuthEnv } from '../env';
const issuerOf=(env:AuthEnv)=>new URL(env.NATHAN_ISSUER).origin+'/api/auth';
export const PEOPLE_SCOPE='nathan:people.read';
export const peopleResource=(env:AuthEnv)=>new URL(env.NATHAN_ISSUER).origin+'/people';

export async function authenticatePeopleClient(request:Request,env:AuthEnv,auth:any):Promise<string|null> {
  const header=request.headers.get('Authorization');
  if(!header?.startsWith('Bearer '))return null;
  const token=header.slice(7);if(token.length<32||token.length>16000||!/^[-._~+/=A-Za-z0-9]+$/.test(token))return null;
  try {
    const keys=await auth.api.getJwks();if(!keys||!Array.isArray(keys.keys))return null;
    const {payload}=await jwtVerify(token,createLocalJWKSet(keys),{issuer:issuerOf(env),audience:peopleResource(env),typ:'at+jwt',algorithms:['RS256','ES256','EdDSA'],clockTolerance:30,requiredClaims:['sub','exp']});
    if(payload.aud!==peopleResource(env))return null;
    if(payload.cnf||typeof payload.client_id!=='string'||payload.sub!==payload.client_id||payload.client_id.length>200)return null;
    if(typeof payload.scope!=='string'||!payload.scope.split(/\s+/).includes(PEOPLE_SCOPE))return null;
    const client=await env.DB.prepare('SELECT "disabled" AS disabled,"clientCredentialsScopes" AS scopes FROM "oauthClient" WHERE "clientId"=? LIMIT 1').bind(payload.client_id).first<{disabled:number|null;scopes:string|null}>();
    if(!client||client.disabled===1)return null;
    const scopes=JSON.parse(client.scopes||'[]');return Array.isArray(scopes)&&scopes.includes(PEOPLE_SCOPE)?payload.client_id:null;
  }catch{return null;}
}
