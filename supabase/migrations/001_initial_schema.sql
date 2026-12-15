-- DuukaBook initial Supabase schema
-- Apply in the Supabase SQL Editor only after reviewing the project settings.
-- All business data is scoped to a shop. RLS is the security boundary.

create extension if not exists pgcrypto;

create table if not exists public.shops (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(trim(name)) between 2 and 120),
  currency text not null default 'UGX' check (currency ~ '^[A-Z]{3}$'),
  created_at timestamptz not null default now()
);

create table if not exists public.shop_memberships (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  user_id uuid not null references auth.users(id) on delete cascade,
  role text not null check (role in ('owner','employee')),
  permissions jsonb not null default '{}'::jsonb,
  active boolean not null default true,
  created_at timestamptz not null default now(),
  unique (shop_id, user_id)
);

create table if not exists public.products (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  name text not null check (char_length(trim(name)) between 1 and 160),
  sku text,
  category text,
  unit text not null default 'piece',
  cost_price numeric(14,2) not null default 0 check (cost_price >= 0),
  selling_price numeric(14,2) not null default 0 check (selling_price >= 0),
  quantity numeric(14,3) not null default 0 check (quantity >= 0),
  low_stock_level numeric(14,3) not null default 0 check (low_stock_level >= 0),
  active boolean not null default true,
  created_at timestamptz not null default now(),
  updated_at timestamptz not null default now(),
  unique (id, shop_id),
  unique (shop_id, sku)
);

create table if not exists public.customers (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  full_name text not null check (char_length(trim(full_name)) between 1 and 160),
  phone text,
  email text,
  notes text,
  created_at timestamptz not null default now(),
  unique (id, shop_id)
);

create table if not exists public.sales (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  customer_id uuid,
  receipt_number text not null,
  subtotal numeric(14,2) not null default 0 check (subtotal >= 0),
  discount numeric(14,2) not null default 0 check (discount >= 0),
  total numeric(14,2) not null default 0 check (total >= 0),
  amount_paid numeric(14,2) not null default 0 check (amount_paid >= 0),
  payment_status text not null default 'unpaid' check (payment_status in ('paid','partial','unpaid')),
  sold_at timestamptz not null default now(),
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  unique (id, shop_id),
  unique (shop_id, receipt_number),
  foreign key (customer_id, shop_id) references public.customers(id, shop_id)
);

create table if not exists public.sale_items (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  sale_id uuid not null,
  product_id uuid not null,
  product_name text not null,
  quantity numeric(14,3) not null check (quantity > 0),
  unit_cost numeric(14,2) not null check (unit_cost >= 0),
  unit_price numeric(14,2) not null check (unit_price >= 0),
  line_total numeric(14,2) not null check (line_total >= 0),
  foreign key (sale_id, shop_id) references public.sales(id, shop_id) on delete cascade,
  foreign key (product_id, shop_id) references public.products(id, shop_id)
);

create table if not exists public.stock_movements (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  product_id uuid not null,
  movement_type text not null check (movement_type in ('opening','received','sold','adjustment','returned')),
  quantity_change numeric(14,3) not null check (quantity_change <> 0),
  note text,
  reference_id uuid,
  created_by uuid references auth.users(id),
  created_at timestamptz not null default now(),
  foreign key (product_id, shop_id) references public.products(id, shop_id)
);

create table if not exists public.expenses (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  category text not null,
  description text,
  amount numeric(14,2) not null check (amount > 0),
  spent_at timestamptz not null default now(),
  created_by uuid references auth.users(id)
);

create table if not exists public.customer_payments (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  sale_id uuid not null,
  amount numeric(14,2) not null check (amount > 0),
  method text not null check (method in ('cash','mobile_money','bank','other')),
  paid_at timestamptz not null default now(),
  note text,
  created_by uuid references auth.users(id),
  foreign key (sale_id, shop_id) references public.sales(id, shop_id)
);

create table if not exists public.audit_logs (
  id uuid primary key default gen_random_uuid(),
  shop_id uuid not null references public.shops(id) on delete cascade,
  actor_id uuid references auth.users(id),
  action text not null,
  entity_type text not null,
  entity_id uuid,
  details jsonb not null default '{}'::jsonb,
  created_at timestamptz not null default now()
);

-- Security-definer helpers avoid recursive membership-table RLS checks.
create or replace function public.has_shop_access(_shop_id uuid)
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.shop_memberships m
    where m.shop_id = _shop_id and m.user_id = auth.uid() and m.active = true
  );
$$;

create or replace function public.has_shop_permission(_shop_id uuid, _permission text)
returns boolean
language sql stable security definer
set search_path = public
as $$
  select exists (
    select 1 from public.shop_memberships m
    where m.shop_id = _shop_id and m.user_id = auth.uid() and m.active = true
      and (m.role = 'owner' or coalesce((m.permissions ->> _permission)::boolean, false))
  );
$$;

revoke all on function public.has_shop_access(uuid) from public;
revoke all on function public.has_shop_permission(uuid,text) from public;
grant execute on function public.has_shop_access(uuid) to authenticated;
grant execute on function public.has_shop_permission(uuid,text) to authenticated;

-- A signed-in user creates a shop and becomes its owner in one transaction.
create or replace function public.create_shop(_name text)
returns uuid
language plpgsql security definer
set search_path = public
as $$
declare
  new_shop_id uuid;
begin
  if auth.uid() is null then
    raise exception 'You must be signed in to create a shop';
  end if;
  if char_length(trim(coalesce(_name,''))) < 2 or char_length(trim(_name)) > 120 then
    raise exception 'Shop name must be between 2 and 120 characters';
  end if;
  insert into public.shops(name) values (trim(_name)) returning id into new_shop_id;
  insert into public.shop_memberships(shop_id,user_id,role)
  values (new_shop_id,auth.uid(),'owner');
  return new_shop_id;
end;
$$;
revoke all on function public.create_shop(text) from public;
grant execute on function public.create_shop(text) to authenticated;

-- Enable RLS on every tenant-owned table.
alter table public.shops enable row level security;
alter table public.shop_memberships enable row level security;
alter table public.products enable row level security;
alter table public.customers enable row level security;
alter table public.sales enable row level security;
alter table public.sale_items enable row level security;
alter table public.stock_movements enable row level security;
alter table public.expenses enable row level security;
alter table public.customer_payments enable row level security;
alter table public.audit_logs enable row level security;

create policy "Members can view their shops" on public.shops
for select to authenticated using (public.has_shop_access(id));

create policy "Users can view their own membership" on public.shop_memberships
for select to authenticated using (user_id = auth.uid());

create policy "Members can view products" on public.products
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can add products" on public.products
for insert to authenticated with check (public.has_shop_permission(shop_id,'manage_inventory'));
create policy "Permitted staff can update products" on public.products
for update to authenticated using (public.has_shop_permission(shop_id,'manage_inventory'))
with check (public.has_shop_permission(shop_id,'manage_inventory'));

create policy "Members can view customers" on public.customers
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can add customers" on public.customers
for insert to authenticated with check (public.has_shop_permission(shop_id,'manage_customers'));
create policy "Permitted staff can update customers" on public.customers
for update to authenticated using (public.has_shop_permission(shop_id,'manage_customers'))
with check (public.has_shop_permission(shop_id,'manage_customers'));

create policy "Members can view sales" on public.sales
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can create sales" on public.sales
for insert to authenticated with check (public.has_shop_permission(shop_id,'record_sales') and created_by = auth.uid());
create policy "Owners can update sales" on public.sales
for update to authenticated using (public.has_shop_permission(shop_id,'manage_sales'))
with check (public.has_shop_permission(shop_id,'manage_sales'));

create policy "Members can view sale items" on public.sale_items
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can add sale items" on public.sale_items
for insert to authenticated with check (public.has_shop_permission(shop_id,'record_sales'));

create policy "Members can view stock movements" on public.stock_movements
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can record stock movements" on public.stock_movements
for insert to authenticated with check (public.has_shop_permission(shop_id,'manage_inventory') and created_by = auth.uid());

create policy "Members can view expenses" on public.expenses
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can add expenses" on public.expenses
for insert to authenticated with check (public.has_shop_permission(shop_id,'record_expenses') and created_by = auth.uid());

create policy "Members can view customer payments" on public.customer_payments
for select to authenticated using (public.has_shop_access(shop_id));
create policy "Permitted staff can add customer payments" on public.customer_payments
for insert to authenticated with check (public.has_shop_permission(shop_id,'record_sales') and created_by = auth.uid());

create policy "Owners can view audit logs" on public.audit_logs
for select to authenticated using (public.has_shop_permission(shop_id,'view_reports'));
create policy "Members can append audit logs" on public.audit_logs
for insert to authenticated with check (public.has_shop_access(shop_id) and actor_id = auth.uid());

-- Restrict direct access to the anonymous role.
revoke all on public.shops, public.shop_memberships, public.products, public.customers,
  public.sales, public.sale_items, public.stock_movements, public.expenses,
  public.customer_payments, public.audit_logs from anon;

grant select on public.shops, public.shop_memberships, public.products, public.customers,
  public.sales, public.sale_items, public.stock_movements, public.expenses,
  public.customer_payments, public.audit_logs to authenticated;
grant insert, update on public.products, public.customers, public.sales to authenticated;
grant insert on public.sale_items, public.stock_movements, public.expenses,
  public.customer_payments, public.audit_logs to authenticated;

-- Employees receive only the explicitly granted permissions in their membership row.
-- Example permissions JSON:
-- {"record_sales":true,"manage_inventory":false,"manage_customers":true,
--  "record_expenses":false,"manage_sales":false,"view_reports":false}
