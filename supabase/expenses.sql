-- DuukaBook: expense records
-- Run this once in Supabase SQL Editor for the expenses screen to work.
create table if not exists public.expenses (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  created_by uuid not null default auth.uid() references auth.users(id),
  category text not null check (char_length(trim(category)) between 2 and 80),
  description text not null check (char_length(trim(description)) between 2 and 500),
  amount numeric(14,2) not null check (amount > 0),
  expense_date date not null default current_date,
  created_at timestamptz not null default now()
);

create index if not exists expenses_shop_date_idx
  on public.expenses (shop_id, expense_date desc);

alter table public.expenses enable row level security;

drop policy if exists "Shop members can read expenses" on public.expenses;
create policy "Shop members can read expenses"
on public.expenses for select to authenticated
using (
  exists (
    select 1 from public.shop_memberships m
    where m.shop_id = expenses.shop_id
      and m.user_id = auth.uid()
      and m.active = true
  )
);

drop policy if exists "Shop members can add expenses" on public.expenses;
create policy "Shop members can add expenses"
on public.expenses for insert to authenticated
with check (
  created_by = auth.uid()
  and exists (
    select 1 from public.shop_memberships m
    where m.shop_id = expenses.shop_id
      and m.user_id = auth.uid()
      and m.active = true
  )
);

drop policy if exists "Shop members can update expenses" on public.expenses;
create policy "Shop members can update expenses"
on public.expenses for update to authenticated
using (
  exists (
    select 1 from public.shop_memberships m
    where m.shop_id = expenses.shop_id
      and m.user_id = auth.uid()
      and m.active = true
  )
)
with check (
  exists (
    select 1 from public.shop_memberships m
    where m.shop_id = expenses.shop_id
      and m.user_id = auth.uid()
      and m.active = true
  )
);

drop policy if exists "Shop members can delete expenses" on public.expenses;
create policy "Shop members can delete expenses"
on public.expenses for delete to authenticated
using (
  exists (
    select 1 from public.shop_memberships m
    where m.shop_id = expenses.shop_id
      and m.user_id = auth.uid()
      and m.active = true
  )
);
