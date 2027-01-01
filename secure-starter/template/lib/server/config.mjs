// Server configuration, with only intentionally publishable keys accepted.
// Format validation is a precaution, not proof of key privileges. Verify provider policy.
export function readConfig(env){
 const origin=env.APP_ORIGIN,url=env.SUPABASE_URL,key=env.SUPABASE_PUBLISHABLE_KEY;
 try{
  const a=new URL(origin),b=new URL(url);
  if(a.protocol!=='https:'||a.origin!==origin||a.username||a.password||b.protocol!=='https:'||b.origin!==url||b.username||b.password)return null;
  if(typeof key!=='string'||!/^sb_publishable_[A-Za-z0-9_-]{8,200}$/.test(key))return null;
  return Object.freeze({origin,url,key});
 }catch(_){return null;}
}
