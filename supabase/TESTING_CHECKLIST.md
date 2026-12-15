# DuukaBook database verification checklist

This is a pre-launch checklist for a NEW, empty DuukaBook Supabase project.

## Before applying migrations
- Confirm the project URL belongs to DuukaBook, not Crest Tours and Safaris.
- Confirm this project has no important data. Back up anything important before schema changes.
- Review both files in `supabase/migrations/` in order:
  1. `001_initial_schema.sql`
  2. `002_security_and_transactions.sql`
- Do not paste a secret/service-role key into GitHub, the browser, or chat. The browser will use only the publishable key after authentication is implemented.

## Test accounts and shops
Use two separate test sign-in accounts:
- Account A creates Shop A.
- Account B creates Shop B.

Do not use real customer information during testing.

## Required checks before launch

### Tenant isolation
- Sign in as Account A and create Shop A.
- Sign in as Account B and create Shop B.
- Verify Account A cannot read Shop B's products, customers, sales, expenses, payments, or stock movements.
- Verify Account B cannot read Shop A's records.
- Verify changing a request's `shop_id` does not expose or alter another shop's data.

### Owner and employee permissions
- Confirm the shop creator is an owner.
- Confirm an employee cannot be added from the client yet. Employee invitations and permission editing are intentionally not implemented in these migrations.
- Before building the team screen, implement a trusted invitation flow and test every permission independently.

### Product and stock
- Create a product through `create_product`, including an opening quantity.
- Verify opening stock creates an `opening` stock movement.
- Receive stock using `change_stock` with movement type `received`.
- Adjust stock using `change_stock` with movement type `adjustment`.
- Confirm stock cannot become negative.
- Confirm direct browser updates cannot change product quantity.

### Sales and debts
- Record a sale only through `record_sale`.
- Confirm product selling prices are taken from the database, not from browser-submitted prices.
- Confirm the sale, sale items, stock deductions, stock movements, initial payment, and audit record are created together.
- Attempt to sell more than available stock; the entire transaction must fail without changing stock.
- Attempt to use a product/customer from another shop; the transaction must fail.
- Record a sale with an outstanding balance and a customer; verify the sale is marked unpaid or partial.
- Receive a partial payment through `receive_customer_payment`; verify the balance decreases.
- Attempt to overpay; the payment must fail and the balance must remain unchanged.
- Try two simultaneous sales of the same remaining stock; only sales that can be fulfilled may succeed.

### Expenses and audit history
- Verify staff without `record_expenses` cannot add expenses.
- Verify audit history can be read only by users with the configured report permission.
- Verify clients cannot insert, update, or delete audit history directly.

## Current limitations
These migrations do not yet implement:
- Employee invitations, deactivation, or permission editing.
- Email/SMS/WhatsApp debt reminders.
- Scheduled low-stock alerts.
- Receipt printing, exports, or reporting screens.
- Automated database tests.

Do not treat the application as production-ready until the checks above have been run against the actual Supabase project and the remaining workflows have been implemented and reviewed.
