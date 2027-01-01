// Test-only transport seam. No external network request is allowed by this fetch stub.
const original=global.fetch;
const fixtureUsers={
 'fixture-user-a':{id:'aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa',app_metadata:{role:'member'}},
 'fixture-user-b':{id:'bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb',app_metadata:{role:'member'}},
 'fixture-visitor':{id:'cccccccc-cccc-4ccc-accc-cccccccccccc',app_metadata:{role:'visitor'}},
 'fixture-backend-error':{id:'dddddddd-dddd-4ddd-addd-dddddddddddd',app_metadata:{role:'member'}}
};
const quota=new Map();
function json(x,status=200){return new Response(JSON.stringify(x),{status,headers:{'content-type':'application/json'}});}
global.fetch=async (input,init)=>{
 const r=new Request(input,init),u=new URL(r.url);
 if(u.hostname!=='mock-auth.example.invalid')throw Error('Synthetic transport blocks external fetch');
 const token=(r.headers.get('authorization')||'').replace(/^Bearer /,'');
 const user=fixtureUsers[token];
 if(u.pathname==='/auth/v1/user'&&r.method==='GET')return user?json({aud:'authenticated',role:'authenticated',...user,user_metadata:{},created_at:'2027-01-01T00:00:00Z'}):json({message:'unauthorized'},401);
 if(u.pathname==='/rest/v1/rpc/vrc_starter_create_note'&&r.method==='POST'){
  if(!user||user.app_metadata.role!=='member')return json({message:'forbidden'},403);
  if(token==='fixture-backend-error')return json({message:'synthetic unavailable'},503);
  const p=await r.json();if(Object.keys(p).length!==1||typeof p.note_body!=='string')return json({message:'invalid'},400);
  const used=quota.get(user.id)||0;if(used>=10)return json('rate_limited');quota.set(user.id,used+1);
  return json('created');
 }
 return json({message:'unexpected route'},404);
};
