import assert from 'node:assert/strict';
const BASE='http://127.0.0.1:18997/api/secure-note',origin='https://app.example.invalid';
const results=[];
async function post(token,body={text:'fictional note'},headers={}){
 const r=await fetch(BASE,{method:'POST',headers:{origin,'content-type':'application/json',...(token?{authorization:'Bearer '+token}:{}),...headers},body:JSON.stringify(body)});
 return {status:r.status,headers:r.headers,body:await r.json()};
}
async function check(name,fn){await fn();results.push({name,ok:true});}
try{
 await check('anonymous denied',async()=>assert.equal((await post('')).status,401));
 await check('bad bearer denied',async()=>assert.equal((await post('fixture-unknown')).status,401));
 await check('wrong role denied',async()=>assert.equal((await post('fixture-visitor')).status,403));
 await check('origin mismatch denied',async()=>assert.equal((await post('fixture-user-a',{text:'x'},{origin:'https://other.invalid'})).status,403));
 await check('owner override denied',async()=>assert.equal((await post('fixture-user-a',{text:'x',ownerId:'bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb'})).status,400));
 await check('verified SDK user A opens write, headers safe',async()=>{const r=await post('fixture-user-a',{text:'synthetic instruction-like text'});assert.equal(r.status,201);assert.equal(r.headers.get('cache-control'),'no-store');assert.deepEqual(r.body,{ok:true});});
 await check('verified SDK user B distinct quota',async()=>assert.equal((await post('fixture-user-b')).status,201));
 await check('quota exhaustion 429',async()=>{for(let i=0;i<9;i++)assert.equal((await post('fixture-user-a')).status,201);assert.equal((await post('fixture-user-a')).status,429);assert.equal((await post('fixture-user-b')).status,201);});
 await check('SDK backend error fail closed',async()=>assert.equal((await post('fixture-backend-error')).status,503));
}finally{console.log(JSON.stringify({transport:'actual Next route + actual Supabase SDK using in-process synthetic fetch only',results},null,2));}
