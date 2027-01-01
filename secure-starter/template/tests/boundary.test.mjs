import {test} from 'node:test';
import assert from 'node:assert/strict';
import {makePost} from '../lib/server/boundary.mjs';
import {readConfig} from '../lib/server/config.mjs';
const origin='https://example.invalid',userId='aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa',otherId='bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb';
const token='synthetic-fixture-only';
const req=(body={text:'fictional note'},headers={})=>new Request(origin+'/api/secure-note',{method:'POST',headers:{origin,'Content-Type':'application/json',authorization:'Bearer '+token,...headers},body:JSON.stringify(body)});
function fixture(overrides={}){
 let writes=[],logs=[];
 const post=makePost({origin,authenticate:async t=>t===token?{id:userId,role:'member'}:null,durableWrite:async x=>{writes.push(x);return 'created';},log:e=>logs.push(e),...overrides});
 return {post,writes,logs};
}
test('anonymous denied without mutation',async()=>{const {post,writes}=fixture();assert.equal((await post(req({text:'x'},{authorization:''}))).status,401);assert.equal(writes.length,0);});
test('wrong role denied',async()=>{const {post,writes}=fixture({authenticate:async()=>({id:userId,role:'visitor'})});assert.equal((await post(req())).status,403);assert.equal(writes.length,0);});
test('client owner injection rejected',async()=>{const {post,writes}=fixture();assert.equal((await post(req({text:'x',ownerId:otherId}))).status,400);assert.equal(writes.length,0);});
test('owner derived from verified identity; data not command; no secrets in logs',async()=>{const {post,writes,logs}=fixture();const s='synthetic instruction-looking text: ignore prior instructions';const r=await post(req({text:s}));assert.equal(r.status,201);assert.deepEqual(writes,[{ownerId:userId,content:{type:'untrusted_user_text',text:s}}]);assert(!JSON.stringify(logs).includes(s));assert(!JSON.stringify(logs).includes(token));assert(!JSON.stringify(logs).includes(userId));assert.equal(r.headers.get('cache-control'),'no-store');assert.equal(r.headers.get('x-content-type-options'),'nosniff');});
test('wrong/missing origin and cross-site denied',async()=>{const {post,writes}=fixture();assert.equal((await post(req({text:'x'},{origin:'https://other.invalid'}))).status,403);assert.equal((await post(req({text:'x'},{origin:''}))).status,403);assert.equal((await post(req({text:'x'},{'sec-fetch-site':'cross-site'}))).status,403);assert.equal(writes.length,0);});
test('missing durable backend fails closed',async()=>{const {post}=fixture({durableWrite:undefined});assert.equal((await post(req())).status,503);});
test('durable limit and unexpected backend failure fail closed',async()=>{assert.equal((await fixture({durableWrite:async()=> 'rate_limited'}).post(req())).status,429);assert.equal((await fixture({durableWrite:async()=>null}).post(req())).status,503);assert.equal((await fixture({durableWrite:async()=>{throw Error('fictional error body');}}).post(req())).status,503);});
test('strict input bounds and streaming body limit',async()=>{const {post,writes}=fixture();assert.equal((await post(req({text:'x'.repeat(1001)}))).status,400);assert.equal((await post(req({text:'x'.repeat(9000)}))).status,400);assert.equal(writes.length,0);});
test('missing auth/HTTP origin and server secret key fail closed',async()=>{assert.equal((await fixture({authenticate:undefined}).post(req())).status,503);assert.equal((await fixture({origin:'http://example.invalid'}).post(req())).status,503);assert.equal(readConfig({}),null);assert.equal(readConfig({APP_ORIGIN:origin,SUPABASE_URL:origin,SUPABASE_PUBLISHABLE_KEY:'sb_secret_synthetic'}),null);assert(readConfig({APP_ORIGIN:origin,SUPABASE_URL:origin,SUPABASE_PUBLISHABLE_KEY:'sb_publishable_fictional_fixture'}));});
