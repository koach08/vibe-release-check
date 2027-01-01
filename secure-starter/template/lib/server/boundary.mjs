// Dependency-free security boundary. This file never calls external services.
const HEADERS=Object.freeze({
 'Content-Type':'application/json; charset=utf-8',
 'Cache-Control':'no-store',
 'X-Content-Type-Options':'nosniff',
 'Referrer-Policy':'no-referrer',
 'X-Frame-Options':'DENY',
 'Permissions-Policy':'camera=(), microphone=(), geolocation=()',
 'Content-Security-Policy':"default-src 'none'; frame-ancestors 'none'; base-uri 'none'; form-action 'none'",
 'Strict-Transport-Security':'max-age=31536000'
});
const allowedEvents=new Set(['request_denied','rate_denied','dependency_unavailable','accepted']);
const MAX_BODY=8192;
const UUID=/^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i;
function safeLog(log,event){if(allowedEvents.has(event)){try{log?.({event});}catch(_){}}}
function response(status,code){return new Response(JSON.stringify(status===201?{ok:true}:{ok:false,code}),{status,headers:HEADERS});}
function validOrigin(s){
 try {const u=new URL(s);return u.protocol==='https:'&&!u.username&&!u.password&&u.origin===s&&u.hostname!=='localhost';}
 catch(_){return false;}
}
async function readJson(request){
 const size=request.headers.get('content-length');
 if(size!==null&&(!/^\d+$/.test(size)||Number(size)>MAX_BODY))throw Error('size');
 if(!request.body)throw Error('body');
 const reader=request.body.getReader();const buf=[];let n=0;
 try {
  while(true){const {done,value}=await reader.read();if(done)break;n+=value.byteLength;if(n>MAX_BODY){await reader.cancel();throw Error('size');}buf.push(value);}
 }finally{reader.releaseLock();}
 const bytes=new Uint8Array(n);let offset=0;for(const b of buf){bytes.set(b,offset);offset+=b.byteLength;}
 return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(bytes));
}
// The only accepted payload is plain bounded text. Never treat feedback as AI instructions.
function input(value){
 if(!value||typeof value!=='object'||Array.isArray(value)||Object.keys(value).length!==1||typeof value.text!=='string')return null;
 const text=value.text.trim();if(!text||text.length>1000||/[\u0000-\u0008\u000b\u000c\u000e-\u001f]/.test(text))return null;
 return Object.freeze({type:'untrusted_user_text',text});
}
export function makePost({origin,authenticate,durableWrite,log}={}){
 return async function POST(request){
  if(!validOrigin(origin)||typeof authenticate!=='function'||typeof durableWrite!=='function'){
   safeLog(log,'dependency_unavailable');return response(503,'unavailable');
  }
  if(request.method!=='POST'||request.headers.get('origin')!==origin||request.headers.get('sec-fetch-site')==='cross-site'||!/^application\/json(?:\s*;|$)/i.test(request.headers.get('content-type')||'')){
   safeLog(log,'request_denied');return response(403,'forbidden');
  }
  // Authorization is a bearer token, never passed to logs, AI or response.
  const auth=request.headers.get('authorization')||'';
  if(!/^Bearer [A-Za-z0-9._~-]{1,4096}$/.test(auth)){safeLog(log,'request_denied');return response(401,'unauthorized');}
  let user;
  try{user=await authenticate(auth.slice(7));}catch(_){safeLog(log,'dependency_unavailable');return response(503,'unavailable');}
  if(!user||typeof user.id!=='string'||!UUID.test(user.id)){safeLog(log,'request_denied');return response(401,'unauthorized');}
  // Role supplied only by verified server auth; not user metadata, query or body.
  if(user.role!=='member'){safeLog(log,'request_denied');return response(403,'forbidden');}
  let value;
  try{value=input(await readJson(request));}catch(_){return response(400,'bad_request');}
  if(!value)return response(400,'bad_request');
  try{
   // Owner is derived solely from authenticated identity. No client-supplied owner.
   const result=await durableWrite({ownerId:user.id,content:value});
   if(result==='rate_limited'){safeLog(log,'rate_denied');return response(429,'rate_limited');}
   if(result!=='created')throw Error('write admission');
  }catch(_){safeLog(log,'dependency_unavailable');return response(503,'unavailable');}
  safeLog(log,'accepted');return response(201,'ok');
 };
}
