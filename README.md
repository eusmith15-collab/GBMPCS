# Glorious Brethren (Uyo) Multipurpose Cooperative Society - Supabase version

    glorious-brethren-coop/
      package.json  build.js  server.js  netlify.toml  .env.example  .gitignore  README.md
      public/
        index.html          the application
        config.js           placeholder, rewritten at build time from your environment variables
      supabase/
        1-tables.sql        the seven tables (Row Level Security OFF)
        2-login-and-functions.sql   sign-in roles, reviewer codes, guarantor functions
        3-staff.sql         marks the administrator and reviewer logins

Data lives in these Supabase tables: settings, members, tx, loans, pay, lreq (loan requests), wreq (withdrawal requests).
Sign-in uses Supabase Authentication.

## Set-up

1. **SQL**: Supabase -> SQL Editor. Run `1-tables.sql` (already done), then `2-login-and-functions.sql`.
2. **Auth settings**: Authentication -> Sign In / Providers -> Email: turn **Confirm email OFF**; keep sign-ups ON.
3. **Staff logins**: Authentication -> Users -> Add user -> Create new user (tick Auto Confirm User):
   `admin@gbcs.app` and `reviewer@gbcs.app`, each with its own password. Then run `3-staff.sql`; it must list two rows.
4. **Environment variables** (Project Settings -> API has the values):
   - `SUPABASE_URL` = the Project URL
   - `SUPABASE_ANON_KEY` = the anon / publishable key (never the service_role or secret key)
   - On Netlify: Site configuration -> Environment variables -> add both, then Deploys -> Trigger deploy.
     `netlify.toml` already sets build command `npm run build` and publish directory `public`.
   - On your own computer: copy `.env.example` to `.env`, fill it in, run `npm start`, open http://localhost:3000
5. **Import the old records** (optional): sign in as Administrator -> Settings -> Import data -> choose
   `import-data-PRIVATE.json`. Delete the file afterwards and never upload it to GitHub.
6. Sign in once as Reviewer and write down the recovery code shown.

## Important
- The browser cannot read environment variables while running, so `npm run build` copies them into `public/config.js`
  when the site is built. The anon key is public by design.
- **Row Level Security is OFF on the seven data tables.** Anyone who has the anon key (it is visible in the page)
  can read, change or delete every record. Use only test data until RLS is turned on.
- `profiles` and `secrets` keep Row Level Security ON; they hold the reviewer codes and the sign-in roles.
- The old single-table design (`docs`) is no longer used. If you ran that script earlier, the `docs` table can be dropped.
