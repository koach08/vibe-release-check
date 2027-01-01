import {PGlite} from '@electric-sql/pglite';
import {readFile} from 'node:fs/promises';
import assert from 'node:assert/strict';
const db=new PGlite();
const A='aaaaaaaa-aaaa-4aaa-aaaa-aaaaaaaaaaaa',B='bbbbbbbb-bbbb-4bbb-bbbb-bbbbbbbbbbbb';
const results=[];
await db.exec("create role anon; create role authenticated; create schema auth; grant usage on schema auth to anon,authenticated;");
await db.exec("create function auth.uid() returns uuid language sql stable as $$ select nullif(current_setting('vrc.fixture_uid', true),'')::uuid $$; create function auth.jwt() returns jsonb language sql stable as $$ select jsonb_build_object('app_metadata',jsonb_build_object('role',current_setting('vrc.fixture_role',true))) $$;");
await db.exec(await readFile('db/NEW_PROJECT_ONLY.sql','utf8'));
async function as(role,id='',appRole=''){
 await db.exec('reset role;');
 await db.query("select set_config('vrc.fixture_uid',$1,false),set_config('vrc.fixture_role',$2,false)",[id,appRole]);
 await db.exec(role==='authenticated'?'set role authenticated;':'set role anon;');
}
async function write(text){return (await db.query('select public.vrc_starter_create_note($1::text) result',[text])).rows[0].result;}
async function read(){return (await db.query('select owner_id,body from public.vrc_starter_notes order by body')).rows;}
async function check(name,fn){try{await fn();results.push({name,ok:true});}catch(e){results.push({name,ok:false,code:e.code||'assertion'});throw e;}}
try {
 await check('anonymous table/rpc denied',async()=>{await as('anon');await assert.rejects(read);await assert.rejects(()=>write('fictional'));});
 await check('authenticated wrong role denied',async()=>{await as('authenticated',A,'visitor');assert.equal(await write('wrong-role'),'forbidden');assert.deepEqual(await read(),[]);});
 await check('user A creates and reads own only',async()=>{await as('authenticated',A,'member');assert.equal(await write('fictional A'),'created');assert.deepEqual(await read(),[{owner_id:A,body:'fictional A'}]);});
 await check('user B cannot read A; creates B only',async()=>{await as('authenticated',B,'member');assert.deepEqual(await read(),[]);assert.equal(await write('fictional B'),'created');assert.deepEqual(await read(),[{owner_id:B,body:'fictional B'}]);});
 await check('direct own/other table write and quota table denied',async()=>{await as('authenticated',A,'member');await assert.rejects(()=>db.query('insert into public.vrc_starter_notes(owner_id,body) values($1,$2)',[A,'direct']));await assert.rejects(()=>db.query('insert into public.vrc_starter_notes(owner_id,body) values($1,$2)',[B,'other']));await assert.rejects(()=>db.query('select * from public.vrc_starter_note_quota'));});
 await check('invalid input denied',async()=>{await as('authenticated',A,'member');assert.equal(await write('x'.repeat(1001)),'invalid');});
 await check('10 per user minute; 11th rate-limited; second user independent',async()=>{await as('authenticated',A,'member');for(let i=0;i<9;i++)assert.equal(await write('fixture '+i),'created');assert.equal(await write('quota excess'),'rate_limited');assert.equal((await read()).length,10);await as('authenticated',B,'member');assert.equal(await write('second user independent'),'created');assert.equal((await read()).length,2);});
} finally {
 console.log(JSON.stringify({engine:'PGlite in-memory PostgreSQL; synthetic auth shim (NOT actual Supabase auth)',results},null,2));
 await db.close();
}
