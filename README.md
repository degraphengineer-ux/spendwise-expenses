# SpendWise

SpendWise is a personal finance dashboard for people who want a clearer picture of where their money goes and a practical way to plan what comes next. Track spending and income together, understand trends, set budgets, and keep savings goals and upcoming bills in one place.

**Live demo:** [nicespend.vercel.app](https://nicespend.vercel.app)

## What you can do

- **See your financial snapshot:** Review monthly spending, budget progress, category totals, and activity on a calendar.
- **Manage expenses:** Add, edit, search, and filter transactions, then export your history as CSV.
- **Understand your habits:** Compare income and expenses over time and see which categories account for the most spending.
- **Plan ahead:** Record one-time or recurring income, schedule recurring expenses, and set weekly or monthly budgets.
- **Work toward goals:** Create savings goals, record contributions, and manage dated reminders for upcoming bills or plans.
- **Personalize your account:** Set a monthly budget, choose a display currency, upload a profile image, and create custom categories.
- **Protect your account:** Register and sign in with email, use password reset, and optionally enable authenticator-app MFA. Google and Microsoft sign-in can be enabled through Supabase.

The app is designed to help organize and understand personal finances; it does not connect to banks or provide financial advice. Currency settings change how amounts are displayed and do not convert saved values. Reminders are shown inside the app; Google Calendar sync and background email or push notifications are not configured.

## Try the live demo

Visit [nicespend.vercel.app](https://nicespend.vercel.app) and create an account to explore the dashboard. The demo does not publish shared login credentials.

## Run locally

### Requirements

- Node.js 18 or later
- npm

### Start the app

```bash
npm install
npm start
```

Open [http://localhost:3000](http://localhost:3000). Run the app through this local server rather than opening `index.html` directly; the dashboard needs the API.

Without Supabase environment variables, local development uses JSON files in `data/`. The development server prints an email-verification link to the terminal when SMTP is not configured. Development authentication helpers are local-only; never enable development bypass settings in a public deployment.

## How it works

- **Frontend:** Responsive HTML, CSS, and vanilla JavaScript, served as static assets.
- **Backend:** Node.js and Express provide the authenticated API.
- **Local storage:** JSON files, useful for local development.
- **Production storage:** Supabase Auth and Postgres with row-level security (RLS). Production requires Supabase; it does not use the local JSON files.
- **UI:** Urbanist typography, a lime-and-neutral visual theme, a locally served Hugeicons sprite, and reduced-motion-aware GSAP animations.

## Configure Supabase

Supabase is required for production deployments. For local Supabase development, apply the SQL migrations in [`supabase/migrations/`](supabase/migrations/) in timestamp order, then configure the environment:

```env
SUPABASE_URL=https://your-project.supabase.co
SUPABASE_PUBLISHABLE_KEY=your-publishable-key
SPENDWISE_STORAGE=supabase
SPENDWISE_APP_URL=http://localhost:3000
```

Put these values in a local `.env` file or set them in your shell. `SUPABASE_ANON_KEY` is also accepted in place of `SUPABASE_PUBLISHABLE_KEY`. Never expose a Supabase service-role key in browser code or commit credentials.

For production, also:

1. Configure Supabase Auth email delivery (SMTP) and allow the app origin in **Authentication → URL Configuration**.
2. Set `SPENDWISE_APP_URL` to the public HTTPS origin and set `SPENDWISE_STORAGE=supabase`.
3. Configure `SPENDWISE_MFA_ENCRYPTION_KEY` with a stable, private random secret if users will enable authenticator MFA.
4. If offering Google or Microsoft sign-in, enable and configure the provider in Supabase Auth and register Supabase's callback URL with the identity provider.
5. Keep `SPENDWISE_DEV_AUTH` and `SPENDWISE_DEV_SKIP_EMAIL_MFA` unset in production.

### Migrate existing local JSON data

The migration command imports legacy JSON data into Supabase. It requires `SUPABASE_SERVICE_ROLE_KEY`; use it only in a private environment, never in the app's public environment.

```bash
npm run migrate:supabase
npm run migrate:supabase -- --apply
```

The first command previews the import. Review the counts before applying it. The import is additive and idempotent per legacy account; imported accounts with generated passwords will need to use password reset to set their own.

## Deploy to Vercel

The repository includes a Vercel Express configuration. Import the repository into Vercel, configure the production environment variables described above, and deploy. Vercel runs `npm run build` to prepare the static frontend assets and deploys the Express API.

Set `SUPABASE_URL`, `SUPABASE_PUBLISHABLE_KEY` (or `SUPABASE_ANON_KEY`), `SPENDWISE_STORAGE=supabase`, and `SPENDWISE_APP_URL` in the relevant Vercel environments. Apply the Supabase migrations and configure Auth redirect URLs for the deployed origin before inviting users.

## Development commands

| Command | Description |
| --- | --- |
| `npm start` | Build and start the server |
| `npm run dev` | Build and restart the server when source files change |
| `npm test` | Run the Node.js test suite |
| `npm run build` | Build the frontend assets for deployment |
| `npm run build:icons` | Regenerate the local Hugeicons SVG sprite |
| `npm run migrate:supabase` | Preview importing legacy JSON data into Supabase |

## License

This project is released under the MIT License. See [`LICENCE`](LICENCE).
