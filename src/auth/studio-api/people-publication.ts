import { z } from 'zod';
import type { StudioRoute } from './router';
import { rejected } from './http';
import { publishPeople,publicationAdminView,PeopleRefusal } from '../people/publication';
import { createPeopleClient } from '../people/published-api';
const subject=z.string().min(1).max(256);
const entity=z.strictObject({kind:z.enum(['person','group']),subject});
const publication=entity.extend({expectedRevision:z.number().int().min(0),published:z.boolean(),profile:z.record(z.string(),z.unknown()),idempotencyKey:z.string().min(1).max(128)});
const refusal=(error:unknown)=>rejected(error instanceof PeopleRefusal?error.message:'People change rejected');
export const routes:StudioRoute[]=[
  {method:'GET',path:'/people/publication',action:'people.publication.read',input:entity,run:({env},q)=>publicationAdminView(env,q.kind,q.subject)},
  {method:'POST',path:'/people/publication',action:'people.publication.write',input:publication,maxBytes:16384,refusal,run:({env,actor},body)=>publishPeople(env,body,actor)},
  {method:'POST',path:'/people/clients',action:'people.client.create',input:z.strictObject({name:z.string().min(1).max(100),confirm:z.string().max(160)}),maxBytes:4096,refusal,run:({auth,env,request,actor},body)=>createPeopleClient(auth,env,request.headers,body,actor)}
];
