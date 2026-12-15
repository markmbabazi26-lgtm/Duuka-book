-- DuukaBook security and transaction hardening
-- PRE-LAUNCH migration. Do not run until reviewed against the live project.
-- This migration assumes 001_initial_schema.sql has been applied to a NEW DuukaBook project.

-- Remove client-side write paths that could create incomplete sales or falsify stock/payment history.
drop policy if exists "Permitted staff can create sales" on public.sales;
drop policy if exists "Owners can update sales" on public.sales;
drop policy if exists "Permitted staff can add sale items" on public.sale_items;
drop policy if exists "Permitted staff can record stock movements" on public.stock_movements;
drop policy if exists "Permitted staff can add customer payments" on public.customer_payments;
drop policy if exists "Members can append audit logs" on public.audit_logs;

revoke insert, update, delete on public.sales from authenticated;
revoke insert, update, delete on public.sale_items from authenticated;
revoke insert, update, delete on public.stock_movements from authenticated;
revoke insert, update, delete on public.customer_payments from authenticated;
revoke insert, update, delete on public.audit_logs from authenticated;

-- Product quantities and shop ownership must only change through trusted functions.
revoke insert, update, delete on public.products from authenticated;
grant update (name, sku, category, unit, cost_price, selling_price, low_stock_level, active)
  on public.products to authenticated;
grant insert on public.customers to authenticated;
revoke update on public.customers from authenticated;
grant update (full_name, phone, email, notes) on public.customers to authenticated;
grant insert on public.expenses to authenticated;

-- Reassert the security-definer helpers with a restricted search path.
create or replace function public.has_shop_access(_shop_id uuid)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select exists (
    select 1
    from public.shop_memberships m
    where m.shop_id = _shop_id
      and m.user_id = auth.uid()
      and m.active = true
  );
$$;

create or replace function public.has_shop_permission(_shop_id uuid, _permission text)
returns boolean
language sql
stable
security definer
set search_path = pg_catalog, public
as $$
  select exists (
    select 1
    from public.shop_memberships m
    where m.shop_id = _shop_id
      and m.user_id = auth.uid()
      and m.active = true
      and (m.role = 'owner' or coalesce((m.permissions ->> _permission)::boolean, false))
  );
$$;

create or replace function public.create_shop(_name text)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  new_shop_id uuid;
begin
  if auth.uid() is null then
    raise exception 'You must be signed in to create a shop';
  end if;
  if char_length(trim(coalesce(_name, ''))) < 2
     or char_length(trim(coalesce(_name, ''))) > 120 then
    raise exception 'Shop name must be between 2 and 120 characters';
  end if;

  insert into public.shops(name)
  values (trim(_name))
  returning id into new_shop_id;

  insert into public.shop_memberships(shop_id, user_id, role)
  values (new_shop_id, auth.uid(), 'owner');

  return new_shop_id;
end;
$$;

revoke all on function public.has_shop_access(uuid) from public, anon;
revoke all on function public.has_shop_permission(uuid, text) from public, anon;
revoke all on function public.create_shop(text) from public, anon;
grant execute on function public.has_shop_access(uuid) to authenticated;
grant execute on function public.has_shop_permission(uuid, text) to authenticated;
grant execute on function public.create_shop(text) to authenticated;

-- Owners can see the member list; employees can see only their own membership row.
create policy "Owners can view shop memberships" on public.shop_memberships
for select to authenticated
using (public.has_shop_permission(shop_id, 'manage_team'));

-- Keep client write grants narrow. No client can change tenant IDs or transaction totals.
revoke insert, update, delete on public.shops, public.shop_memberships from authenticated;

create or replace function public.create_product(
  _shop_id uuid,
  _name text,
  _sku text default null,
  _category text default null,
  _unit text default 'piece',
  _cost_price numeric default 0,
  _selling_price numeric default 0,
  _opening_quantity numeric default 0,
  _low_stock_level numeric default 0
)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_product_id uuid;
begin
  if auth.uid() is null or not public.has_shop_permission(_shop_id, 'manage_inventory') then
    raise exception 'You do not have permission to add products';
  end if;
  if char_length(trim(coalesce(_name, ''))) not between 1 and 160
     or coalesce(_cost_price, -1) < 0
     or coalesce(_selling_price, -1) < 0
     or coalesce(_opening_quantity, -1) < 0
     or coalesce(_low_stock_level, -1) < 0 then
    raise exception 'Please check the product details and quantities';
  end if;

  insert into public.products (
    shop_id, name, sku, category, unit, cost_price, selling_price, quantity, low_stock_level
  ) values (
    _shop_id, trim(_name), nullif(trim(coalesce(_sku, '')), ''),
    nullif(trim(coalesce(_category, '')), ''),
    coalesce(nullif(trim(_unit), ''), 'piece'),
    _cost_price, _selling_price, _opening_quantity, _low_stock_level
  ) returning id into v_product_id;

  if _opening_quantity > 0 then
    insert into public.stock_movements (
      shop_id, product_id, movement_type, quantity_change, note, created_by
    ) values (
      _shop_id, v_product_id, 'opening', _opening_quantity, 'Opening stock', auth.uid()
    );
  end if;

  insert into public.audit_logs (shop_id, actor_id, action, entity_type, entity_id)
  values (_shop_id, auth.uid(), 'product_created', 'product', v_product_id);
  return v_product_id;
end;
$$;

create or replace function public.record_sale(
  _shop_id uuid,
  _receipt_number text,
  _items jsonb,
  _customer_id uuid default null,
  _discount numeric default 0,
  _amount_paid numeric default 0,
  _payment_method text default 'cash',
  _note text default null
)
returns uuid
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_sale_id uuid;
  v_line record;
  v_product public.products%rowtype;
  v_subtotal numeric(14,2) := 0;
  v_line_total numeric(14,2);
  v_total numeric(14,2);
  v_balance numeric(14,2);
begin
  if auth.uid() is null or not public.has_shop_permission(_shop_id, 'record_sales') then
    raise exception 'You do not have permission to record sales';
  end if;
  if char_length(trim(coalesce(_receipt_number, ''))) not between 1 and 80 then
    raise exception 'A valid receipt number is required';
  end if;
  if _items is null or jsonb_typeof(_items) <> 'array' or jsonb_array_length(_items) = 0 then
    raise exception 'Add at least one item to the sale';
  end if;
  if coalesce(_discount, -1) < 0 or coalesce(_amount_paid, -1) < 0 then
    raise exception 'Discount and payment cannot be negative';
  end if;
  if coalesce(_payment_method, '') not in ('cash', 'mobile_money', 'bank', 'other') then
    raise exception 'Unsupported payment method';
  end if;

  -- Aggregate duplicate product rows and lock products in a stable order.
  -- This prevents two simultaneous sales from overselling the same stock.
  for v_line in
    select x.product_id, sum(x.quantity)::numeric(14,3) as quantity
    from jsonb_to_recordset(_items) as x(product_id uuid, quantity numeric)
    group by x.product_id
    order by x.product_id
  loop
    if v_line.product_id is null or v_line.quantity is null or v_line.quantity <= 0 then
      raise exception 'Each sale item needs a product and a quantity greater than zero';
    end if;

    select * into v_product
    from public.products p
    where p.id = v_line.product_id and p.shop_id = _shop_id and p.active = true
    for update;

    if not found then
      raise exception 'A selected product was not found in this shop';
    end if;
    if v_product.quantity < v_line.quantity then
      raise exception 'Not enough stock for product: % (available: %)', v_product.name, v_product.quantity;
    end if;

    v_line_total := round(v_line.quantity * v_product.selling_price, 2);
    v_subtotal := v_subtotal + v_line_total;
  end loop;

  v_subtotal := round(v_subtotal, 2);
  if _discount > v_subtotal then
    raise exception 'Discount cannot be greater than the sale subtotal';
  end if;
  v_total := round(v_subtotal - _discount, 2);
  if _amount_paid > v_total then
    raise exception 'Amount paid cannot be greater than the sale total';
  end if;
  v_balance := v_total - _amount_paid;
  if v_balance > 0 and _customer_id is null then
    raise exception 'Select a customer when recording a sale with an outstanding balance';
  end if;
  if _customer_id is not null and not exists (
    select 1 from public.customers c where c.id = _customer_id and c.shop_id = _shop_id
  ) then
    raise exception 'The selected customer does not belong to this shop';
  end if;

  insert into public.sales (
    shop_id, customer_id, receipt_number, subtotal, discount, total,
    amount_paid, payment_status, created_by
  ) values (
    _shop_id, _customer_id, trim(_receipt_number), v_subtotal, _discount, v_total,
    _amount_paid,
    case when _amount_paid = v_total then 'paid'
         when _amount_paid > 0 then 'partial' else 'unpaid' end,
    auth.uid()
  ) returning id into v_sale_id;

  for v_line in
    select x.product_id, sum(x.quantity)::numeric(14,3) as quantity
    from jsonb_to_recordset(_items) as x(product_id uuid, quantity numeric)
    group by x.product_id
    order by x.product_id
  loop
    select * into v_product
    from public.products p
    where p.id = v_line.product_id and p.shop_id = _shop_id
    for update;

    v_line_total := round(v_line.quantity * v_product.selling_price, 2);

    insert into public.sale_items (
      shop_id, sale_id, product_id, product_name, quantity,
      unit_cost, unit_price, line_total
    ) values (
      _shop_id, v_sale_id, v_product.id, v_product.name, v_line.quantity,
      v_product.cost_price, v_product.selling_price, v_line_total
    );

    update public.products
    set quantity = quantity - v_line.quantity, updated_at = now()
    where id = v_product.id and shop_id = _shop_id;

    insert into public.stock_movements (
      shop_id, product_id, movement_type, quantity_change, note, reference_id, created_by
    ) values (
      _shop_id, v_product.id, 'sold', -v_line.quantity,
      coalesce(_note, 'Sale ' || trim(_receipt_number)), v_sale_id, auth.uid()
    );
  end loop;

  if _amount_paid > 0 then
    insert into public.customer_payments (
      shop_id, sale_id, amount, method, note, created_by
    ) values (
      _shop_id, v_sale_id, _amount_paid, _payment_method, 'Payment received at sale', auth.uid()
    );
  end if;

  insert into public.audit_logs (shop_id, actor_id, action, entity_type, entity_id)
  values (_shop_id, auth.uid(), 'sale_recorded', 'sale', v_sale_id);

  return v_sale_id;
end;
$$;

create or replace function public.change_stock(
  _shop_id uuid,
  _product_id uuid,
  _quantity_change numeric,
  _movement_type text,
  _note text default null
)
returns numeric
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_current numeric(14,3);
  v_new_quantity numeric(14,3);
begin
  if auth.uid() is null or not public.has_shop_permission(_shop_id, 'manage_inventory') then
    raise exception 'You do not have permission to change stock';
  end if;
  if _quantity_change is null or _quantity_change = 0
     or coalesce(_movement_type, '') not in ('received', 'adjustment')
     or (_movement_type = 'received' and _quantity_change < 0) then
    raise exception 'Received stock must be positive; adjustments must be non-zero';
  end if;

  select quantity into v_current
  from public.products
  where id = _product_id and shop_id = _shop_id
  for update;

  if not found then
    raise exception 'Product not found in this shop';
  end if;
  v_new_quantity := v_current + _quantity_change;
  if v_new_quantity < 0 then
    raise exception 'Stock cannot become negative';
  end if;

  update public.products
  set quantity = v_new_quantity, updated_at = now()
  where id = _product_id and shop_id = _shop_id;

  insert into public.stock_movements (
    shop_id, product_id, movement_type, quantity_change, note, created_by
  ) values (
    _shop_id, _product_id, _movement_type, _quantity_change, _note, auth.uid()
  );

  insert into public.audit_logs (shop_id, actor_id, action, entity_type, entity_id)
  values (_shop_id, auth.uid(), 'stock_changed', 'product', _product_id);

  return v_new_quantity;
end;
$$;

create or replace function public.receive_customer_payment(
  _shop_id uuid,
  _sale_id uuid,
  _amount numeric,
  _method text,
  _note text default null
)
returns numeric
language plpgsql
security definer
set search_path = pg_catalog, public
as $$
declare
  v_sale public.sales%rowtype;
  v_new_paid numeric(14,2);
  v_balance numeric(14,2);
begin
  if auth.uid() is null or not public.has_shop_permission(_shop_id, 'record_sales') then
    raise exception 'You do not have permission to record customer payments';
  end if;
  if _amount is null or _amount <= 0
     or coalesce(_method, '') not in ('cash', 'mobile_money', 'bank', 'other') then
    raise exception 'Enter a valid payment amount and method';
  end if;

  select * into v_sale
  from public.sales
  where id = _sale_id and shop_id = _shop_id
  for update;

  if not found then
    raise exception 'Sale not found in this shop';
  end if;
  v_balance := v_sale.total - v_sale.amount_paid;
  if _amount > v_balance then
    raise exception 'Payment cannot be greater than the outstanding balance';
  end if;

  v_new_paid := v_sale.amount_paid + _amount;
  update public.sales
  set amount_paid = v_new_paid,
      payment_status = case when v_new_paid = total then 'paid' else 'partial' end
  where id = _sale_id and shop_id = _shop_id;

  insert into public.customer_payments (
    shop_id, sale_id, amount, method, note, created_by
  ) values (_shop_id, _sale_id, _amount, _method, _note, auth.uid());

  insert into public.audit_logs (shop_id, actor_id, action, entity_type, entity_id)
  values (_shop_id, auth.uid(), 'customer_payment_received', 'sale', _sale_id);

  return v_sale.total - v_new_paid;
end;
$$;

-- SECURITY DEFINER functions are not executable by PUBLIC by default after these revokes.
revoke all on function public.create_product(uuid,text,text,text,text,numeric,numeric,numeric,numeric) from public, anon;
revoke all on function public.record_sale(uuid,text,jsonb,uuid,numeric,numeric,text,text) from public, anon;
revoke all on function public.change_stock(uuid,uuid,numeric,text,text) from public, anon;
revoke all on function public.receive_customer_payment(uuid,uuid,numeric,text,text) from public, anon;

grant execute on function public.create_product(uuid,text,text,text,text,numeric,numeric,numeric,numeric) to authenticated;
grant execute on function public.record_sale(uuid,text,jsonb,uuid,numeric,numeric,text,text) to authenticated;
grant execute on function public.change_stock(uuid,uuid,numeric,text,text) to authenticated;
grant execute on function public.receive_customer_payment(uuid,uuid,numeric,text,text) to authenticated;

-- NOTE: employee invitation, membership permission editing, automated reminders,
-- and scheduled low-stock notifications are intentionally not enabled by this migration.
-- Those require a trusted server-side invitation/notification workflow and separate testing.
