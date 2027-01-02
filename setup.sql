-- Keepsakes card swap: database setup. Run once in Supabase, SQL Editor.
-- FIRST change the guild code on the line marked >>> (at least 6 characters).
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.swap_config (id int primary key check (id = 1), code text not null check (length(code) >= 6));
insert into public.swap_config values (1,
  'CHANGE-ME'   -- >>> your guild code
) on conflict (id) do nothing;

-- id = the name in lower case. pass is a bcrypt hash; tokens are hashes of the logins on each phone (newest 5).
create table if not exists public.swap_people (
  id text primary key, name text not null, uid text not null default '', pass text not null, tokens text[] not null default '{}',
  spare int[] not null default '{}', need int[] not null default '{}',
  at timestamptz not null default now(), fails int not null default 0, locked timestamptz,
  lead boolean not null default false); -- lead: set by hand in the table editor; may reset passwords and remove players

-- Nobody reads or writes the tables directly; the page only uses the functions below.
alter table public.swap_config enable row level security;
alter table public.swap_people enable row level security;
revoke all on public.swap_config, public.swap_people from anon, authenticated;

create or replace function public.swap_code_ok(p_code text) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.swap_config where lower(code) = lower(trim(p_code))) $$;

create or replace function public.swap2_auth(p_code text, p_id text, p_token text) returns text language plpgsql security definer set search_path = '' as $$
begin
  if not public.swap_code_ok(p_code) then return 'code'; end if;
  perform 1 from public.swap_people where id = p_id and encode(sha256(convert_to(coalesce(p_token, ''), 'UTF8')), 'hex') = any (tokens) for update;
  return case when found then 'ok' else 'login' end;
end $$;

create or replace function public.swap2_list(p_code text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.swap_code_ok(p_code) then return jsonb_build_object('error', 'code'); end if;
  return jsonb_build_object('players', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'uid', uid, 'lead', lead, 'spare', spare, 'need', need,
    'at', floor(extract(epoch from at) * 1000))) from public.swap_people), '[]'::jsonb));
end $$;

-- p_new true = join, false = log in. Players log in with name and UID; the guild lead needs a password. Eight wrong passwords lock that name for 10 minutes.
create or replace function public.swap2_login(p_code text, p_name text, p_pass text, p_new boolean, p_uid text default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare n text := regexp_replace(trim(normalize(p_name, NFKC)), '\s+', ' ', 'g'); k text; t text; h text; r public.swap_people;
begin
  if not public.swap_code_ok(p_code) then return jsonb_build_object('error', 'code'); end if;
  if n is null or length(n) not between 1 and 24 or length(p_pass) not between 6 and 40 or p_uid !~ '^\d{6,12}$' or (p_pass is null and p_uid is null) then return jsonb_build_object('error', 'input'); end if;
  k := lower(n); t := encode(extensions.gen_random_bytes(24), 'hex'); h := encode(sha256(convert_to(t, 'UTF8')), 'hex');
  -- p_pass is null for everyone except the guild lead. Hashed first, so long passwords are not cut at bcrypt's 72 bytes
  p_pass := encode(sha256(convert_to(p_pass, 'UTF8')), 'hex');
  if p_new then
    if (select count(*) from public.swap_people) >= 300 then return jsonb_build_object('error', 'full'); end if;
    insert into public.swap_people (id, name, uid, pass, tokens) values (k, n, coalesce(p_uid, ''), extensions.crypt(coalesce(p_pass, t), extensions.gen_salt('bf')), array[h]) on conflict do nothing;
    if not found then return jsonb_build_object('error', 'taken'); end if;
  else
    select * into r from public.swap_people where id = k for update;
    if not found then return jsonb_build_object('error', 'none'); end if;
    if r.locked > now() then return jsonb_build_object('error', 'locked'); end if;
    if r.lead and p_pass is null then return jsonb_build_object('error', 'lead_pass'); end if;
    if (p_pass is null and r.uid <> p_uid) or (p_pass is not null and r.pass <> extensions.crypt(p_pass, r.pass)) then
      update public.swap_people set fails = case when r.fails >= 7 then 0 else r.fails + 1 end,
        locked = case when r.fails >= 7 then now() + interval '10 minutes' end where id = k;
      return jsonb_build_object('error', 'pin');
    end if;
    update public.swap_people set fails = 0, locked = null, tokens = (array_prepend(h, tokens))[1:5] where id = k;
  end if;
  return jsonb_build_object('ok', true, 'id', k, 'token', t);
end $$;

-- The UID is only shown to guild mates so they can find each other. It is not used to log in.
create or replace function public.swap2_uid(p_code text, p_id text, p_token text, p_uid text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token);
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  if p_uid is null or p_uid !~ '^\d{6,12}$' then return jsonb_build_object('error', 'input'); end if;
  update public.swap_people set uid = p_uid where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.swap2_save(p_code text, p_id text, p_token text, p_spare int[], p_need int[]) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token); s int[]; n int[];
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  select coalesce(array_agg(distinct x), '{}') into s from unnest(p_spare) x where x between 1 and 72;
  select coalesce(array_agg(distinct x), '{}') into n from unnest(p_need) x where x between 1 and 72 and not (x = any (s));
  update public.swap_people set spare = s, need = n, at = now() where id = p_id;
  return jsonb_build_object('ok', true);
end $$;

-- A finished trade: updates both lists together. p_give null = a gift received. p_undo puts it back.
create or replace function public.swap2_done(p_code text, p_id text, p_token text, p_other text, p_give int, p_get int, p_undo boolean default false) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token);
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  if p_other = p_id or p_get is null or p_get not between 1 and 72 or p_give not between 1 and 72 then return jsonb_build_object('error', 'input'); end if;
  if p_undo then
    update public.swap_people set need = array_append(array_remove(need, p_get), p_get), spare = case when p_give is null then spare else array_append(array_remove(spare, p_give), p_give) end where id = p_id;
    update public.swap_people set spare = array_append(array_remove(spare, p_get), p_get), need = case when p_give is null then need else array_append(array_remove(need, p_give), p_give) end where id = p_other;
  else
    if not exists (select 1 from public.swap_people where id = p_other and p_get = any (spare)) then return jsonb_build_object('error', 'gone'); end if;
    update public.swap_people set need = array_remove(need, p_get), spare = array_remove(spare, p_give), at = now() where id = p_id;
    update public.swap_people set spare = array_remove(spare, p_get), need = array_remove(need, p_give) where id = p_other;
  end if;
  return jsonb_build_object('ok', true);
end $$;

-- Guild lead only: give a player a new password (shown once), or remove them.
create or replace function public.swap2_lead(p_code text, p_id text, p_token text, p_other text, p_act text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token); w text;
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  if not exists (select 1 from public.swap_people where id = p_id and lead) then return jsonb_build_object('error', 'lead'); end if;
  if p_other = p_id or p_act is null or p_act not in ('reset', 'remove') then return jsonb_build_object('error', 'input'); end if;
  if p_act = 'remove' then
    delete from public.swap_people where id = p_other and not lead;
    return case when found then jsonb_build_object('ok', true) else jsonb_build_object('error', 'none') end;
  end if;
  w := 'card-' || encode(extensions.gen_random_bytes(4), 'hex');
  update public.swap_people set pass = extensions.crypt(encode(sha256(convert_to(w, 'UTF8')), 'hex'), extensions.gen_salt('bf')), tokens = '{}', fails = 0, locked = null where id = p_other and not lead;
  return case when found then jsonb_build_object('ok', true, 'pass', w) else jsonb_build_object('error', 'none') end;
end $$;

create or replace function public.swap2_leave(p_code text, p_id text, p_token text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token);
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  delete from public.swap_people where id = p_id; return jsonb_build_object('ok', true);
end $$;

revoke all on function public.swap_code_ok(text), public.swap2_auth(text, text, text), public.swap2_list(text), public.swap2_login(text, text, text, boolean, text),
  public.swap2_save(text, text, text, int[], int[]), public.swap2_done(text, text, text, text, int, int, boolean), public.swap2_leave(text, text, text), public.swap2_uid(text, text, text, text), public.swap2_lead(text, text, text, text, text) from public, anon, authenticated;
grant execute on function public.swap2_list(text), public.swap2_login(text, text, text, boolean, text), public.swap2_save(text, text, text, int[], int[]),
  public.swap2_done(text, text, text, text, int, int, boolean), public.swap2_leave(text, text, text), public.swap2_uid(text, text, text, text), public.swap2_lead(text, text, text, text, text) to anon;

-- Players who have all 72 cards (1 Jan 2027): saved with their list, so others see they can only gift.
alter table public.swap_people add column if not exists all72 boolean not null default false;
create or replace function public.swap2_list(p_code text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.swap_code_ok(p_code) then return jsonb_build_object('error', 'code'); end if;
  return jsonb_build_object('players', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'uid', uid, 'lead', lead, 'spare', spare, 'need', need, 'all', all72,
    'at', floor(extract(epoch from at) * 1000))) from public.swap_people), '[]'::jsonb));
end $$;
create or replace function public.swap2_save(p_code text, p_id text, p_token text, p_spare int[], p_need int[]) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token); s int[]; n int[];
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  select coalesce(array_agg(distinct x), '{}') into s from unnest(p_spare) x where x between 1 and 72;
  select coalesce(array_agg(distinct x), '{}') into n from unnest(p_need) x where x between 1 and 72 and not (x = any (s));
  update public.swap_people set spare = s, need = n, all72 = all72 and cardinality(n) = 0, at = now() where id = p_id;
  return jsonb_build_object('ok', true);
end $$;
create or replace function public.swap2_all(p_code text, p_id text, p_token text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap2_auth(p_code, p_id, p_token);
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  update public.swap_people set all72 = true, need = '{}', at = now() where id = p_id;
  return jsonb_build_object('ok', true);
end $$;
revoke all on function public.swap2_all(text, text, text) from public, anon, authenticated;
grant execute on function public.swap2_all(text, text, text) to anon;

-- Offers copied from the game's Card Trade chat (2 Jan 2027): ext = true, at = when the offer was posted. Other guilds only. Listed for two days, then deleted at the next login. Guild mates (ext = false) are never deleted by age.
-- Someone who joins with the same name and UID takes their entry over, and it becomes a normal one.
alter table public.swap_people add column if not exists ext boolean not null default false, add column if not exists guild text not null default '';
create or replace function public.swap2_list(p_code text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.swap_code_ok(p_code) then return jsonb_build_object('error', 'code'); end if;
  return jsonb_build_object('players', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'uid', uid, 'lead', lead, 'spare', spare, 'need', need, 'all', all72,
    'ext', ext, 'guild', guild, 'at', floor(extract(epoch from at) * 1000))) from public.swap_people where not ext or at > now() - interval '2 days'), '[]'::jsonb));
end $$;
create or replace function public.swap2_login(p_code text, p_name text, p_pass text, p_new boolean, p_uid text default null) returns jsonb language plpgsql security definer set search_path = '' as $$
declare n text := regexp_replace(trim(normalize(p_name, NFKC)), '\s+', ' ', 'g'); k text; t text; h text; r public.swap_people;
begin
  if not public.swap_code_ok(p_code) then return jsonb_build_object('error', 'code'); end if;
  if n is null or length(n) not between 1 and 24 or length(p_pass) not between 6 and 40 or p_uid !~ '^\d{6,12}$' or (p_pass is null and p_uid is null) then return jsonb_build_object('error', 'input'); end if;
  k := lower(n); t := encode(extensions.gen_random_bytes(24), 'hex'); h := encode(sha256(convert_to(t, 'UTF8')), 'hex');
  -- p_pass is null for everyone except the guild lead. Hashed first, so long passwords are not cut at bcrypt's 72 bytes
  p_pass := encode(sha256(convert_to(p_pass, 'UTF8')), 'hex');
  delete from public.swap_people where ext and at < now() - interval '2 days';
  if p_new then
    if (select count(*) from public.swap_people) >= 300 then return jsonb_build_object('error', 'full'); end if;
    insert into public.swap_people (id, name, uid, pass, tokens) values (k, n, coalesce(p_uid, ''), extensions.crypt(coalesce(p_pass, t), extensions.gen_salt('bf')), array[h]) on conflict do nothing;
    if not found then return jsonb_build_object('error', 'taken'); end if;
  else
    select * into r from public.swap_people where id = k for update;
    if not found then return jsonb_build_object('error', 'none'); end if;
    if r.locked > now() then return jsonb_build_object('error', 'locked'); end if;
    if r.lead and p_pass is null then return jsonb_build_object('error', 'lead_pass'); end if;
    if (p_pass is null and r.uid <> p_uid) or (p_pass is not null and r.pass <> extensions.crypt(p_pass, r.pass)) then
      update public.swap_people set fails = case when r.fails >= 7 then 0 else r.fails + 1 end,
        locked = case when r.fails >= 7 then now() + interval '10 minutes' end where id = k;
      return jsonb_build_object('error', 'pin');
    end if;
    update public.swap_people set fails = 0, locked = null, ext = false, tokens = (array_prepend(h, tokens))[1:5] where id = k;
  end if;
  return jsonb_build_object('ok', true, 'id', k, 'token', t);
end $$;
