-- Glorious Brethren (Uyo) Multipurpose Cooperative Society
-- Run this whole file once in Supabase: SQL Editor -> New query -> paste -> Run.
-- It is safe to run again.

create extension if not exists pgcrypto with schema extensions;

---------------------------------------------------------------- tables
create table if not exists public.docs (
  coll text not null check (coll in ('members','tx','loans','pay','settings','lreq','wreq')),
  id text not null,
  data jsonb not null,
  mid text,
  updated_at timestamptz not null default now(),
  primary key (coll, id)
);
create index if not exists docs_mid_idx on public.docs (mid);
create index if not exists docs_coll_idx on public.docs (coll);

create table if not exists public.profiles (
  user_id uuid primary key references auth.users (id) on delete cascade,
  role text not null check (role in ('admin','reviewer','member')),
  member_id text unique,
  must_change boolean not null default false
);

-- Codes and counters. Nobody can read this table directly; only the functions below can.
create table if not exists public.secrets (
  k text primary key,
  v text,
  exp timestamptz,
  tries int not null default 0,
  locked_until timestamptz
);

-- mid = the member a record belongs to (set by the database, not by the browser)
create or replace function public.docs_before() returns trigger
language plpgsql as $$
begin
  new.mid := case when new.coll = 'members' then new.id else new.data->>'mid' end;
  new.updated_at := now();
  return new;
end $$;
drop trigger if exists docs_before_trg on public.docs;
create trigger docs_before_trg before insert or update on public.docs
  for each row execute function public.docs_before();

---------------------------------------------------------------- helpers
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select role from public.profiles where user_id = auth.uid()
$$;
create or replace function public.my_member() returns text
language sql stable security definer set search_path = public as $$
  select member_id from public.profiles where user_id = auth.uid()
$$;

---------------------------------------------------------------- row level security
alter table public.docs enable row level security;
alter table public.profiles enable row level security;
alter table public.secrets enable row level security;

drop policy if exists docs_admin on public.docs;
create policy docs_admin on public.docs for all to authenticated
  using (public.my_role() = 'admin') with check (public.my_role() = 'admin');

drop policy if exists docs_rev_read on public.docs;
create policy docs_rev_read on public.docs for select to authenticated
  using (public.my_role() = 'reviewer');

drop policy if exists docs_rev_upd on public.docs;
create policy docs_rev_upd on public.docs for update to authenticated
  using (public.my_role() = 'reviewer' and coll = 'members')
  with check (public.my_role() = 'reviewer' and coll = 'members');

drop policy if exists docs_settings_read on public.docs;
create policy docs_settings_read on public.docs for select to authenticated
  using (coll = 'settings' and public.my_role() is not null);

drop policy if exists docs_mem_read on public.docs;
create policy docs_mem_read on public.docs for select to authenticated
  using (public.my_role() = 'member' and (
    (coll = 'members' and id = public.my_member())
    or (coll in ('tx','loans','pay','lreq','wreq') and mid = public.my_member())));

drop policy if exists docs_mem_ins on public.docs;
create policy docs_mem_ins on public.docs for insert to authenticated
  with check (public.my_role() = 'member'
    and coll in ('lreq','wreq','pay')
    and mid = public.my_member()
    and data->>'status' = 'pending');

drop policy if exists profiles_own on public.profiles;
create policy profiles_own on public.profiles for select to authenticated
  using (user_id = auth.uid());

-- secrets: no policies at all, so no one can read or write it directly.

revoke all on public.docs, public.profiles, public.secrets from anon;

---------------------------------------------------------------- small utilities
create or replace function public._rand_text(n int, alphabet text) returns text
language plpgsql volatile set search_path = public, extensions as $$
declare r text := ''; b bytea := extensions.gen_random_bytes(n); i int;
begin
  for i in 0 .. n - 1 loop
    r := r || substr(alphabet, 1 + (get_byte(b, i) % length(alphabet)), 1);
  end loop;
  return r;
end $$;

-- 32 characters, so 256 % 32 = 0 and every character is equally likely
create or replace function public._code32(n int) returns text
language sql volatile set search_path = public, extensions as $$
  select public._rand_text(n, 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789')
$$;

create or replace function public._need(r text) returns void
language plpgsql stable set search_path = public as $$
begin
  if public.my_role() is distinct from r then
    raise exception 'You are not allowed to do this' using errcode = '42501';
  end if;
end $$;

---------------------------------------------------------------- member logins (administrator)
-- The browser creates the login with signUp, then calls this to link it to the member.
create or replace function public.admin_link_member(p_member_id text, p_email text) returns void
language plpgsql security definer set search_path = public as $$
declare v_uid uuid; v_role text;
begin
  perform public._need('admin');
  select id into v_uid from auth.users where lower(email) = lower(p_email);
  if v_uid is null then raise exception 'No login was created for %', p_email; end if;
  select role into v_role from public.profiles where user_id = v_uid;
  if v_role is not null and v_role <> 'member' then raise exception 'That login belongs to staff'; end if;
  if exists (select 1 from public.profiles where member_id = p_member_id and user_id <> v_uid) then
    raise exception 'This member already has a different login';
  end if;
  insert into public.profiles (user_id, role, member_id) values (v_uid, 'member', p_member_id)
    on conflict (user_id) do update set member_id = excluded.member_id;
end $$;

create or replace function public.admin_set_password(p_member_id text, p_password text) returns void
language plpgsql security definer set search_path = public, extensions as $$
declare v_uid uuid;
begin
  perform public._need('admin');
  if p_password is null or length(p_password) < 4 then raise exception 'The password must have at least 4 characters'; end if;
  select user_id into v_uid from public.profiles where member_id = p_member_id and role = 'member';
  if v_uid is null then raise exception 'This member has no login yet'; end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now()
    where id = v_uid;
end $$;

create or replace function public.admin_set_email(p_member_id text, p_email text) returns void
language plpgsql security definer set search_path = public as $$
declare v_uid uuid;
begin
  perform public._need('admin');
  select user_id into v_uid from public.profiles where member_id = p_member_id and role = 'member';
  if v_uid is null then raise exception 'This member has no login yet'; end if;
  if exists (select 1 from auth.users where lower(email) = lower(p_email) and id <> v_uid) then
    raise exception 'That member number is already used by another login';
  end if;
  update auth.users set email = lower(p_email), updated_at = now() where id = v_uid;
  update auth.identities set identity_data = identity_data || jsonb_build_object('email', lower(p_email))
    where user_id = v_uid and provider = 'email';
end $$;

-- Disable or re-enable a member's sign-in (used when a member is archived)
create or replace function public.admin_set_active(p_member_id text, p_active boolean) returns void
language plpgsql security definer set search_path = public as $$
begin
  perform public._need('admin');
  update auth.users set banned_until = case when p_active then null else 'infinity'::timestamptz end
    where id = (select user_id from public.profiles where member_id = p_member_id and role = 'member');
end $$;

---------------------------------------------------------------- administrator password
create or replace function public.admin_done_must_change() returns void
language plpgsql security definer set search_path = public as $$
begin
  perform public._need('admin');
  update public.profiles set must_change = false where user_id = auth.uid();
end $$;

-- Reviewer creates a temporary administrator password
create or replace function public.rev_reset_admin() returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_pw text := public._code32(8); v_uid uuid;
begin
  perform public._need('reviewer');
  select user_id into v_uid from public.profiles where role = 'admin' limit 1;
  if v_uid is null then raise exception 'No administrator login exists'; end if;
  update auth.users set encrypted_password = extensions.crypt(v_pw, extensions.gen_salt('bf')), updated_at = now()
    where id = v_uid;
  update public.profiles set must_change = true where user_id = v_uid;
  return v_pw;
end $$;

---------------------------------------------------------------- reviewer recovery code
create or replace function public.rev_has_recovery() returns boolean
language plpgsql security definer set search_path = public as $$
begin
  perform public._need('reviewer');
  return exists (select 1 from public.secrets where k = 'rev_recovery');
end $$;

create or replace function public.rev_new_recovery() returns text
language plpgsql security definer set search_path = public, extensions as $$
declare v_code text := public._code32(12);
begin
  perform public._need('reviewer');
  insert into public.secrets (k, v, tries, locked_until)
    values ('rev_recovery', extensions.crypt(v_code, extensions.gen_salt('bf')), 0, null)
    on conflict (k) do update set v = excluded.v, tries = 0, locked_until = null;
  return substr(v_code,1,4) || '-' || substr(v_code,5,4) || '-' || substr(v_code,9,4);
end $$;

-- Works without signing in (the reviewer has forgotten the password).
-- Returns {ok, error, code}. A wrong code is returned (not raised) so that the failed-attempt count is kept.
create or replace function public.rev_reset_with_recovery(p_code text, p_password text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare s public.secrets%rowtype; v_clean text; v_uid uuid; v_new text; v_t int;
begin
  select * into s from public.secrets where k = 'rev_recovery' for update;
  if not found then return jsonb_build_object('ok', false, 'error', 'No recovery code exists yet. The Reviewer must sign in once with the password to get one.'); end if;
  if s.locked_until is not null and s.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', 'Too many wrong codes. Try again in a few minutes.');
  end if;
  if p_password is null or length(p_password) < 6 then
    return jsonb_build_object('ok', false, 'error', 'The new password must have at least 6 characters');
  end if;
  v_clean := upper(regexp_replace(coalesce(p_code,''), '[^A-Za-z0-9]', '', 'g'));
  if s.v is null or extensions.crypt(v_clean, s.v) <> s.v then
    v_t := s.tries + 1;
    update public.secrets set tries = case when v_t >= 5 then 0 else v_t end,
      locked_until = case when v_t >= 5 then now() + interval '15 minutes' else null end
      where k = 'rev_recovery';
    return jsonb_build_object('ok', false, 'error', 'The recovery code is not correct');
  end if;
  select user_id into v_uid from public.profiles where role = 'reviewer' limit 1;
  if v_uid is null then return jsonb_build_object('ok', false, 'error', 'No reviewer login exists'); end if;
  update auth.users set encrypted_password = extensions.crypt(p_password, extensions.gen_salt('bf')), updated_at = now()
    where id = v_uid;
  v_new := public._code32(12);
  update public.secrets set v = extensions.crypt(v_new, extensions.gen_salt('bf')), tries = 0, locked_until = null
    where k = 'rev_recovery';
  return jsonb_build_object('ok', true, 'code', substr(v_new,1,4) || '-' || substr(v_new,5,4) || '-' || substr(v_new,9,4));
end $$;

---------------------------------------------------------------- clear-all password
create or replace function public.rev_make_clear_code() returns jsonb
language plpgsql security definer set search_path = public as $$
declare v_code text := lpad((floor(random() * 900000) + 100000)::int::text, 6, '0'); v_exp timestamptz := now() + interval '30 minutes';
begin
  perform public._need('reviewer');
  insert into public.secrets (k, v, exp, tries, locked_until) values ('clear_all', v_code, v_exp, 0, null)
    on conflict (k) do update set v = excluded.v, exp = excluded.exp, tries = 0, locked_until = null;
  return jsonb_build_object('code', v_code, 'exp', v_exp);
end $$;

create or replace function public.rev_get_clear_code() returns jsonb
language plpgsql security definer set search_path = public as $$
declare s public.secrets%rowtype;
begin
  perform public._need('reviewer');
  select * into s from public.secrets where k = 'clear_all';
  if not found or s.v is null or s.exp is null or s.exp <= now() then return null; end if;
  return jsonb_build_object('code', s.v, 'exp', s.exp);
end $$;

create or replace function public.rev_revoke_clear_code() returns void
language plpgsql security definer set search_path = public as $$
begin
  perform public._need('reviewer');
  update public.secrets set v = null, exp = null where k = 'clear_all';
end $$;

-- Administrator clears every member, transaction, loan and payment. Needs the reviewer's code.
-- Returns {ok, error}. A wrong code is returned (not raised) so that the failed-attempt count is kept.
create or replace function public.clear_all(p_code text) returns jsonb
language plpgsql security definer set search_path = public as $$
declare s public.secrets%rowtype; v_t int;
begin
  perform public._need('admin');
  select * into s from public.secrets where k = 'clear_all' for update;
  if not found or s.v is null or s.exp is null or s.exp <= now() then
    return jsonb_build_object('ok', false, 'error', 'There is no valid clear-all password. Ask the Reviewer to create one.');
  end if;
  if s.locked_until is not null and s.locked_until > now() then
    return jsonb_build_object('ok', false, 'error', 'Too many wrong codes. Try again in a few minutes.');
  end if;
  if coalesce(p_code,'') <> s.v then
    v_t := s.tries + 1;
    update public.secrets set tries = case when v_t >= 5 then 0 else v_t end,
      locked_until = case when v_t >= 5 then now() + interval '15 minutes' else null end
      where k = 'clear_all';
    return jsonb_build_object('ok', false, 'error', 'The clear-all password is not correct');
  end if;
  delete from public.docs where coll <> 'settings';
  delete from auth.users where id in (select user_id from public.profiles where role = 'member');
  update public.secrets set v = null, exp = null, tries = 0, locked_until = null where k = 'clear_all';
  return jsonb_build_object('ok', true);
end $$;

---------------------------------------------------------------- permanent deletion of an archived member (reviewer)
create or replace function public.rev_purge_member(p_member_id text) returns void
language plpgsql security definer set search_path = public as $$
declare m jsonb;
begin
  perform public._need('reviewer');
  select data into m from public.docs where coll = 'members' and id = p_member_id;
  if m is null then raise exception 'Member not found'; end if;
  if coalesce((m->>'arch')::boolean, false) is not true or coalesce(m->'clr'->>'status','') <> 'requested' then
    raise exception 'Only an archived member with a clearance request can be deleted';
  end if;
  delete from public.docs where mid = p_member_id;
  delete from auth.users where id in (select user_id from public.profiles where member_id = p_member_id);
end $$;

---------------------------------------------------------------- what members may see about other members
create or replace function public.member_directory() returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  if public.my_role() is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  return coalesce((select jsonb_agg(jsonb_build_object('id', id, 'no', data->>'no', 'name', data->>'name'))
    from public.docs where coll = 'members' and coalesce((data->>'arch')::boolean, false) is not true), '[]'::jsonb);
end $$;

-- Loans not fully repaid that a member guarantees. Refunds are allocated to the oldest loan first.
create or replace function public._guarantees(p_member_id text) returns table (loan_id text, borrower_id text, pay numeric)
language sql stable security definer set search_path = public as $$
  with ln as (
    select id, data->>'mid' as mid,
           (data->>'amt')::numeric + coalesce((data->>'int')::numeric, 0) as pay,
           coalesce(data->>'date','') as d, data->>'g1' as g1, data->>'g2' as g2
    from public.docs where coll = 'loans'),
  cum as (select *, sum(pay) over (partition by mid order by d, id) as c from ln),
  ref as (
    select data->>'mid' as mid,
           greatest(0, sum(case when data->>'type' = 'in' then (data->>'amt')::numeric else -(data->>'amt')::numeric end)) as r
    from public.docs where coll = 'tx' and data->>'head' = 'refund' group by 1)
  select cum.id, cum.mid, cum.pay from cum left join ref on ref.mid = cum.mid
  where (cum.g1 = p_member_id or cum.g2 = p_member_id)
    and least(cum.pay, greatest(0, cum.c - coalesce(ref.r, 0))) > 0.005
$$;
revoke all on function public._guarantees(text) from public, anon, authenticated;

create or replace function public.guarantor_lookup(p_no text) returns jsonb
language plpgsql stable security definer set search_path = public as $$
declare d public.docs%rowtype; v_sav numeric; v_cnt int;
begin
  if public.my_role() is null then raise exception 'Not allowed' using errcode = '42501'; end if;
  select * into d from public.docs
    where coll = 'members' and lower(data->>'no') = lower(trim(p_no))
      and coalesce((data->>'arch')::boolean, false) is not true limit 1;
  if not found then return null; end if;
  select coalesce(sum(case when data->>'type' = 'in' then (data->>'amt')::numeric else -(data->>'amt')::numeric end), 0)
    into v_sav from public.docs where coll = 'tx' and mid = d.id and data->>'head' in ('shares','thrift');
  select count(distinct borrower_id) into v_cnt from public._guarantees(d.id);
  return jsonb_build_object('id', d.id, 'no', d.data->>'no', 'name', d.data->>'name', 'sav', v_sav, 'cnt', v_cnt);
end $$;

create or replace function public.my_guarantees() returns jsonb
language plpgsql stable security definer set search_path = public as $$
begin
  if public.my_role() is distinct from 'member' then return '[]'::jsonb; end if;
  return coalesce((select jsonb_agg(distinct borrower_id) from public._guarantees(public.my_member())), '[]'::jsonb);
end $$;

---------------------------------------------------------------- who may call what
do $$
declare f text;
begin
  foreach f in array array[
    'admin_link_member(text,text)','admin_set_password(text,text)','admin_set_email(text,text)',
    'admin_set_active(text,boolean)','admin_done_must_change()','rev_reset_admin()','rev_has_recovery()',
    'rev_new_recovery()','rev_make_clear_code()','rev_get_clear_code()','rev_revoke_clear_code()',
    'clear_all(text)','rev_purge_member(text)','member_directory()','guarantor_lookup(text)','my_guarantees()',
    'my_role()','my_member()']
  loop
    execute format('revoke all on function public.%s from public, anon', f);
    execute format('grant execute on function public.%s to authenticated', f);
  end loop;
end $$;
-- the "forgot password" reset is the one function that must work before signing in
revoke all on function public.rev_reset_with_recovery(text,text) from public;
grant execute on function public.rev_reset_with_recovery(text,text) to anon, authenticated;

---------------------------------------------------------------- live updates
do $$
begin
  if not exists (select 1 from pg_publication_tables where pubname = 'supabase_realtime' and schemaname = 'public' and tablename = 'docs') then
    alter publication supabase_realtime add table public.docs;
  end if;
end $$;
