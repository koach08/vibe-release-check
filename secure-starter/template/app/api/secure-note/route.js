import 'server-only';
import {createClient} from '@supabase/supabase-js';
import {makePost} from '../../../lib/server/boundary.mjs';
import {readConfig} from '../../../lib/server/config.mjs';

export const runtime='nodejs';
export const dynamic='force-dynamic';
export async function POST(request){
 const cfg=readConfig(process.env);
 if(!cfg)return makePost()(request); // fail closed; configuration absent
 let client;
 const authHeader=request.headers.get('authorization')||'';
 const token=authHeader.startsWith('Bearer ')?authHeader.slice(7):'';
 // Client instance per request. Only the publishable key, never a service role key.
 // The boundary separately validates the bearer format before invoking authenticate.
 const authenticate=async verifiedInput=>{
  if(verifiedInput!==token)throw Error('invalid token');
  client=createClient(cfg.url,cfg.key,{global:{headers:{Authorization:'Bearer '+verifiedInput}},auth:{persistSession:false,autoRefreshToken:false,detectSessionInUrl:false}});
  const {data,error}=await client.auth.getUser(verifiedInput); // verified by Auth, not decoded JWT alone
  if(error){if(error.status===401||error.status===403)return null;throw Error('auth unavailable');}
  return data?.user?{id:data.user.id,role:data.user.app_metadata?.role}:null;
 };
 return makePost({
  origin:cfg.origin,
  authenticate,
  durableWrite:async ({ownerId,content})=>{
   if(!client||content.type!=='untrusted_user_text')return null;
   // Atomic database RPC checks authenticated role, owner, quota and insert.
   // Direct table INSERT is not granted, so public API callers cannot skip quota.
   const {data,error}=await client.rpc('vrc_starter_create_note',{note_body:content.text});
   if(error||!['created','rate_limited'].includes(data))return null;
   return data;
  },
  log:({event})=>console.info(JSON.stringify({event})) // fixed enum only; no content, token, ID, request or exception
 })(request);
}
