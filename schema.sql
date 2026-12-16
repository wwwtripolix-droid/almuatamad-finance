-- =====================================================================
-- قاعدة بيانات المنظومة المالية - المعتمد الدولي
-- الصق هذا الملف كاملًا في Supabase > SQL Editor ثم اضغط Run.
-- قبل التشغيل: غيّر البريد في السطر الذي فيه CHANGE_ME إلى بريد المدير.
-- يمكن إعادة تشغيله بأمان.
-- =====================================================================

create table if not exists public.app_config (key text primary key, value text);
insert into public.app_config (key, value)
values ('manager_email', 'CHANGE_ME@almuatamad.ly')
on conflict (key) do nothing;

create table if not exists public.counters (key text primary key, val bigint not null default 0);

do $$
declare t text;
begin
  foreach t in array array['accounts','parties','txns','proformas','settings','staff','requests'] loop
    execute format('create table if not exists public.%I (id text primary key, data jsonb not null default ''{}''::jsonb, created_at timestamptz not null default now(), updated_at timestamptz not null default now())', t);
    execute format('alter table public.%I enable row level security', t);
  end loop;
end $$;
alter table public.app_config enable row level security;
alter table public.counters enable row level security;

-- الصلاحية الحالية للمستخدم (manager / supervisor / employee) أو null
create or replace function public.my_role() returns text
language sql stable security definer set search_path = public as $$
  select data->>'role' from public.staff
  where id = auth.uid()::text and coalesce((data->>'active')::boolean, true)
$$;

-- أول دخول: يصبح صاحب البريد المحدد في app_config مديرًا
create or replace function public.bootstrap_manager() returns boolean
language plpgsql security definer set search_path = public as $$
begin
  if auth.uid() is null then return false; end if;
  if exists (select 1 from public.staff) then return false; end if;
  if lower(coalesce(auth.email(), '')) <> lower(coalesce((select value from public.app_config where key = 'manager_email'), '')) then return false; end if;
  insert into public.staff (id, data) values (auth.uid()::text,
    jsonb_build_object('name', coalesce(auth.jwt()->'user_metadata'->>'name', 'المدير'), 'role', 'manager', 'active', true));
  return true;
end $$;

-- ترقيم السندات: رقم متسلسل لا يتكرر
create or replace function public.next_seq(k text) returns bigint
language plpgsql security definer set search_path = public as $$
declare v bigint;
begin
  if public.my_role() is null then raise exception 'not allowed'; end if;
  insert into public.counters (key, val) values (k, 1)
  on conflict (key) do update set val = public.counters.val + 1
  returning val into v;
  return v;
end $$;

revoke all on all tables in schema public from anon;
grant usage on schema public to authenticated;
grant select, insert, update, delete on all tables in schema public to authenticated;
grant execute on function public.my_role(), public.bootstrap_manager(), public.next_seq(text) to authenticated;
revoke all on public.app_config, public.counters from authenticated;

-- ===== السياسات =====
do $$
declare t text;
begin
  for t in select policyname || '|' || tablename from pg_policies where schemaname = 'public' loop
    execute format('drop policy if exists %I on public.%I', split_part(t,'|',1), split_part(t,'|',2));
  end loop;
end $$;

-- الحسابات (خزينة / مصارف)
create policy accounts_read on public.accounts for select to authenticated using (public.my_role() is not null);
create policy accounts_ins  on public.accounts for insert to authenticated with check (public.my_role() in ('manager','supervisor'));
create policy accounts_upd  on public.accounts for update to authenticated using (public.my_role() in ('manager','supervisor'));
create policy accounts_del  on public.accounts for delete to authenticated using (public.my_role() = 'manager');

-- العملاء والموردون
create policy parties_read on public.parties for select to authenticated using (public.my_role() is not null);
create policy parties_ins  on public.parties for insert to authenticated with check (public.my_role() is not null);
create policy parties_upd  on public.parties for update to authenticated using (public.my_role() in ('manager','supervisor'));
create policy parties_del  on public.parties for delete to authenticated using (public.my_role() = 'manager');

-- الحركات: المدير والمشرف يرون الكل، الموظف يرى ما سجّله فقط
create policy txns_read on public.txns for select to authenticated using (
  public.my_role() in ('manager','supervisor') or (public.my_role() = 'employee' and data->>'by' = auth.uid()::text));
create policy txns_ins on public.txns for insert to authenticated with check (
  public.my_role() is not null and data->>'by' = auth.uid()::text
  and (data->>'type' <> 'salary' or public.my_role() = 'manager'));
create policy txns_upd on public.txns for update to authenticated using (public.my_role() in ('manager','supervisor'));
create policy txns_del on public.txns for delete to authenticated using (public.my_role() = 'manager');

-- الفواتير المبدئية وعروض الأسعار
create policy pf_read on public.proformas for select to authenticated using (
  public.my_role() in ('manager','supervisor') or (public.my_role() = 'employee' and data->>'by' = auth.uid()::text));
create policy pf_ins on public.proformas for insert to authenticated with check (
  public.my_role() is not null and data->>'by' = auth.uid()::text);
create policy pf_upd on public.proformas for update to authenticated
  using (public.my_role() in ('manager','supervisor') or (data->>'by' = auth.uid()::text and data->>'status' = 'draft'))
  with check (public.my_role() in ('manager','supervisor') or (data->>'by' = auth.uid()::text and data->>'status' = 'draft'));
create policy pf_del on public.proformas for delete to authenticated using (public.my_role() = 'manager');

-- بيانات الشركة والشعار
create policy settings_read on public.settings for select to authenticated using (public.my_role() is not null);
create policy settings_ins  on public.settings for insert to authenticated with check (public.my_role() = 'manager');
create policy settings_upd  on public.settings for update to authenticated using (public.my_role() = 'manager');
create policy settings_del  on public.settings for delete to authenticated using (public.my_role() = 'manager');

-- فريق العمل
create policy staff_read on public.staff for select to authenticated using (id = auth.uid()::text or public.my_role() is not null);
create policy staff_ins  on public.staff for insert to authenticated with check (public.my_role() = 'manager');
create policy staff_upd  on public.staff for update to authenticated using (public.my_role() = 'manager');
create policy staff_del  on public.staff for delete to authenticated using (public.my_role() = 'manager');

-- طلبات الانضمام
create policy req_read on public.requests for select to authenticated using (id = auth.uid()::text or public.my_role() = 'manager');
create policy req_ins  on public.requests for insert to authenticated with check (id = auth.uid()::text);
create policy req_upd  on public.requests for update to authenticated using (id = auth.uid()::text);
create policy req_del  on public.requests for delete to authenticated using (id = auth.uid()::text or public.my_role() = 'manager');

-- التحديث الفوري بين الأجهزة
do $$
declare t text;
begin
  foreach t in array array['accounts','parties','txns','proformas','settings','staff','requests'] loop
    begin
      execute format('alter publication supabase_realtime add table public.%I', t);
    exception when duplicate_object then null;
    end;
  end loop;
end $$;
