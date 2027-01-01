-- WARNING: SAMPLE FOR A NEW, EMPTY, ISOLATED DATABASE ONLY.
-- Never run on an existing application database or as an unattended migration.
-- Uses new dedicated names; no DROP / ALTER of existing application objects.
begin;
create table public.vrc_starter_notes (
 id uuid primary key default gen_random_uuid(),
 owner_id uuid not null,
 body text not null check (char_length(body) between 1 and 1000),
 created_at timestamptz not null default now()
);
alter table public.vrc_starter_notes enable row level security;
revoke all on public.vrc_starter_notes from public, anon, authenticated;
grant select on public.vrc_starter_notes to authenticated;
create policy vrc_starter_notes_owner_read on public.vrc_starter_notes for select to authenticated
 using ((select auth.uid())=owner_id and (select auth.jwt()->'app_metadata'->>'role')='member');
-- No authenticated INSERT policy or grant: writes must go through the bounded RPC.
-- Dedicated durable rate-limit storage; ordinary callers cannot read/write it directly.
-- SECURITY DEFINER RPC below is intentionally narrow, and derives owner from auth.uid().
-- It is the only authenticated write path; quota and mutation are atomic.
create table public.vrc_starter_note_quota (
 owner_id uuid not null,
 window_start timestamptz not null,
 used integer not null check (used between 1 and 11),
 primary key(owner_id,window_start)
);
alter table public.vrc_starter_note_quota enable row level security;
revoke all on public.vrc_starter_note_quota from public, anon, authenticated;
create function public.vrc_starter_create_note(note_body text) returns text
language plpgsql security definer set search_path = '' as $$
declare uid uuid := auth.uid();
declare window_ts timestamptz := pg_catalog.date_trunc('minute',pg_catalog.clock_timestamp());
declare total integer;
begin
 if uid is null or coalesce(auth.jwt()->'app_metadata'->>'role','') <> 'member' then return 'forbidden'; end if;
 if note_body is null or pg_catalog.char_length(note_body) not between 1 and 1000 then return 'invalid'; end if;
 insert into public.vrc_starter_note_quota as q(owner_id,window_start,used)
 values(uid,window_ts,1)
 on conflict(owner_id,window_start) do update set used=least(q.used+1,11)
 returning used into total;
 if total > 10 then return 'rate_limited'; end if;
 insert into public.vrc_starter_notes(owner_id,body) values(uid,note_body);
 return 'created';
end;
$$;
revoke all on function public.vrc_starter_create_note(text) from public, anon, authenticated;
grant execute on function public.vrc_starter_create_note(text) to authenticated;
-- No public storage bucket is created. Keep object storage disabled until separately reviewed.
commit;
