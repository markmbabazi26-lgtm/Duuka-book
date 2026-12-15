# DuukaBook

A responsive shop-management application for small businesses. Designed for phones and computers.

## Current status

**Stage 2 — Dashboard preview and pre-launch database hardening (not yet connected)**

The first version includes:\n- Supabase schema draft at `supabase/migrations/001_initial_schema.sql` with shop membership, tenant-scoped tables and RLS policies.
- Additional pre-launch hardening at `supabase/migrations/002_security_and_transactions.sql`, including database-side product creation, stock changes, sales and customer-payment functions. These functions are not yet applied or tested against the live project.
- Database verification plan at `supabase/TESTING_CHECKLIST.md`.
- Responsive dashboard layout for desktop and mobile.
- Overview cards for sales, expenses, gross profit and customer debts.
- Illustrative sales chart and recent transactions.
- Low-stock, out-of-stock and overdue-debt alerts.
- Navigation placeholders for Sales, Inventory, Expenses, Customers, Reminders, Reports, Team and Settings.
- A preview sale form.

> Important: The dashboard currently uses sample figures. The sale form is a visual prototype and does not save data. Do not use this preview for real bookkeeping.

## Product decisions

- Each shop has its own private account and records.
- Each shop has an owner and employees.
- Currency default: UGX.
- Supported payment types planned: cash, mobile money and customer credit.

## Planned technology

- Frontend: React + TypeScript (planned migration from the initial HTML prototype).
- Backend and database: Supabase.
- Authentication: Supabase Auth.
- Tenant isolation: every shop-owned record will carry a shop ID; PostgreSQL Row Level Security (RLS) will enforce access boundaries.
- Hosting: a static frontend host plus Supabase services.

## Planned modules

1. Authentication and shop setup.
2. Team invitations, roles and permissions.
3. Products, stock movements and reorder thresholds.
4. Sales, receipts and automatic stock deductions.
5. Expenses and categories.
6. Customers, credit balances, partial payments and due dates.
7. Low-stock and debt reminders (WhatsApp/SMS provider to be selected and configured).
8. Reports: revenue, cost of goods sold, gross profit, expenses and net profit.

## Current database status

The two SQL files are preparation work only. They have **not** been run in Supabase, and the database has not yet passed tenant-isolation or transaction tests. Employee invitations/permission editing and automated reminders are not implemented. Do not enter real shop data yet.

## Security rules before real data is used

- Never put Supabase service-role keys or other secrets in browser code or this repository.
- Enforce shop-level isolation with database Row Level Security policies, not just frontend filters.
- Validate permissions on the server/database for every write.
- Keep an audit trail for important stock, sales, debt and permission changes.
- Obtain consent and configure an approved provider before sending customer messages.

## Run the preview

Open `index.html` in a browser, or enable GitHub Pages for the repository and use the published site URL.

## Development roadmap

- [x] Create initial responsive dashboard preview.
- [x] Draft initial Supabase schema and shop-level RLS policies (not yet applied to a live project).
- [ ] Add sign-up, login and shop creation.
- [ ] Add owner/employee permissions.
- [ ] Implement inventory and sales workflows.
- [ ] Implement expenses, customers and debt tracking.
- [ ] Add reminders and reports.
- [ ] Test on mobile and desktop before launch.
