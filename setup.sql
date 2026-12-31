-- Keepsakes card swap: database setup. Run once in Supabase, SQL Editor.
-- FIRST change the guild code on the line marked >>> (at least 6 characters).
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;

create table if not exists public.swap_config (id int primary key check (id = 1), code text not null check (length(code) >= 6));
create table if not exists public.swap_players (
  uid text primary key, name text not null, pin text not null,
  spare int[] not null default '{}', need int[] not null default '{}',
  at timestamptz not null default now(), fails int not null default 0, locked timestamptz);

insert into public.swap_config values (1,
  'CHANGE-ME'   -- >>> your guild code
) on conflict (id) do update set code = excluded.code;

-- Nobody reads or writes the tables directly; the page only uses the functions below.
alter table public.swap_config enable row level security;
alter table public.swap_players enable row level security;
revoke all on public.swap_config, public.swap_players from anon, authenticated;

create or replace function public.swap_code_ok(p_code text) returns boolean language sql stable security definer set search_path = '' as
$$ select exists (select 1 from public.swap_config where lower(code) = lower(trim(p_code))) $$;

-- Checks the code and PIN. Returns 'ok' or the reason. Eight wrong PINs lock that player for 10 minutes.
create or replace function public.swap_auth(p_code text, p_uid text, p_pin text) returns text language plpgsql security definer set search_path = '' as $$
declare r public.swap_players;
begin
  if not public.swap_code_ok(p_code) then return 'code'; end if;
  select * into r from public.swap_players where uid = p_uid for update;
  if not found then return 'none'; end if;
  if r.locked > now() then return 'locked'; end if;
  if r.pin = extensions.crypt(p_pin, r.pin) then
    update public.swap_players set fails = 0, locked = null where uid = p_uid and fails > 0; return 'ok';
  end if;
  update public.swap_players set fails = case when r.fails >= 7 then 0 else r.fails + 1 end,
    locked = case when r.fails >= 7 then now() + interval '10 minutes' end where uid = p_uid;
  return 'pin';
end $$;

create or replace function public.swap_list(p_code text) returns jsonb language plpgsql stable security definer set search_path = '' as $$
begin
  if not public.swap_code_ok(p_code) then return jsonb_build_object('error', 'code'); end if;
  return jsonb_build_object('players', coalesce((select jsonb_agg(jsonb_build_object('uid', uid, 'name', name, 'spare', spare, 'need', need,
    'at', floor(extract(epoch from at) * 1000))) from public.swap_players), '[]'::jsonb));
end $$;

create or replace function public.swap_login(p_code text, p_uid text, p_pin text, p_name text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text;
begin
  if p_uid !~ '^\d{6,12}$' or p_pin !~ '^\d{4,8}$' or length(trim(p_name)) not between 1 and 24 then return jsonb_build_object('error', 'input'); end if;
  a := public.swap_auth(p_code, p_uid, p_pin);
  if a = 'none' then
    if (select count(*) from public.swap_players) >= 300 then return jsonb_build_object('error', 'full'); end if;
    insert into public.swap_players (uid, name, pin) values (p_uid, trim(p_name), extensions.crypt(p_pin, extensions.gen_salt('bf')));
  elsif a <> 'ok' then return jsonb_build_object('error', a);
  else update public.swap_players set name = trim(p_name) where uid = p_uid;
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.swap_save(p_code text, p_uid text, p_pin text, p_spare int[], p_need int[]) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap_auth(p_code, p_uid, p_pin); s int[]; n int[];
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  select coalesce(array_agg(distinct x), '{}') into s from unnest(p_spare) x where x between 1 and 72;
  select coalesce(array_agg(distinct x), '{}') into n from unnest(p_need) x where x between 1 and 72 and not (x = any (s));
  update public.swap_players set spare = s, need = n, at = now() where uid = p_uid;
  return jsonb_build_object('ok', true);
end $$;

-- A finished trade: updates both lists together. p_give null = a gift received. p_undo puts it back.
create or replace function public.swap_done(p_code text, p_uid text, p_pin text, p_other text, p_give int, p_get int, p_undo boolean default false) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap_auth(p_code, p_uid, p_pin);
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  if p_other = p_uid or p_get is null or p_get not between 1 and 72 or p_give not between 1 and 72 then return jsonb_build_object('error', 'input'); end if;
  if p_undo then
    update public.swap_players set need = array_append(array_remove(need, p_get), p_get), spare = case when p_give is null then spare else array_append(array_remove(spare, p_give), p_give) end where uid = p_uid;
    update public.swap_players set spare = array_append(array_remove(spare, p_get), p_get), need = case when p_give is null then need else array_append(array_remove(need, p_give), p_give) end where uid = p_other;
  else
    if not exists (select 1 from public.swap_players where uid = p_other and p_get = any (spare)) then return jsonb_build_object('error', 'gone'); end if;
    update public.swap_players set need = array_remove(need, p_get), spare = array_remove(spare, p_give), at = now() where uid = p_uid;
    update public.swap_players set spare = array_remove(spare, p_get), need = array_remove(need, p_give) where uid = p_other;
  end if;
  return jsonb_build_object('ok', true);
end $$;

create or replace function public.swap_leave(p_code text, p_uid text, p_pin text) returns jsonb language plpgsql security definer set search_path = '' as $$
declare a text := public.swap_auth(p_code, p_uid, p_pin);
begin
  if a <> 'ok' then return jsonb_build_object('error', a); end if;
  delete from public.swap_players where uid = p_uid; return jsonb_build_object('ok', true);
end $$;

revoke all on function public.swap_code_ok(text), public.swap_auth(text, text, text) from public, anon, authenticated;
grant execute on function public.swap_list(text), public.swap_login(text, text, text, text), public.swap_save(text, text, text, int[], int[]),
  public.swap_done(text, text, text, text, int, int, boolean), public.swap_leave(text, text, text) to anon;
