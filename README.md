# Glorious Brethren (Uyo) Multipurpose Cooperative Society - shared version

All members and officers use the same records through Supabase (database and sign-in), and the
page itself is hosted as a static site.

    glorious-brethren-coop/
      package.json
      server.js              (optional: run locally with npm start)
      .gitignore
      README.md
      public/
        index.html           the application
        config.js            your Supabase address and key (edit this)
      supabase/
        schema.sql           run once in Supabase (tables, access rules, password functions)
        staff.sql            run once after creating the two staff users

## Setup (about 20 minutes, no coding)

1. **Create the project.** Go to supabase.com, sign up, click New project. Choose a name, a strong
   database password (save it) and the region nearest Nigeria. Wait until it finishes.
2. **Create the tables.** Left menu: SQL Editor -> New query. Paste all of `supabase/schema.sql` -> Run.
   It should end with "Success".
3. **Sign-in settings.** Authentication -> Sign In / Providers -> Email:
   - turn OFF "Confirm email"
   - leave "Allow new users to sign up" ON (the app uses it to create member logins)
4. **Create the two staff logins.** Authentication -> Users -> Add user -> Create new user.
   Tick "Auto Confirm User".
   - `admin@gbcs.app` with the administrator's password (at least 6 characters)
   - `reviewer@gbcs.app` with the reviewer's password
5. **Mark them as staff.** SQL Editor -> New query -> paste `supabase/staff.sql` -> Run.
   The result must list two rows: admin and reviewer.
6. **Connect the page.** Project Settings -> API. Copy the Project URL and the `anon` / publishable key
   into `public/config.js`.
7. **Host it.** Push the folder to GitHub, then on Netlify (or Cloudflare Pages) import the repository,
   build command empty, publish directory `public`.
8. **Bring in the old records.** Open the site, sign in as Administrator -> Settings -> Import data ->
   choose `import-data-PRIVATE.json` -> Import. It creates each member's login with the old password.
   Delete that file afterwards. Never upload it to GitHub.
9. **Reviewer first sign-in.** Sign in as Reviewer. A recovery code is shown once. Write it down.

## Check it works
- Administrator and a member sign in on two different devices; a payment recorded on one shows on the other.
- A member sees only their own records.
- Wrong password three times locks that device for 15 minutes.

## Things to know
- **Back up.** Free Supabase projects have no automatic backup and are paused after about a week with no use.
  Use Project -> Database -> Backups if on a paid plan, or export regularly (Table Editor -> docs -> Export CSV).
- **Many logins at once.** Supabase limits sign-ups. Importing many members may pause for a minute and continue.
- **Passwords** are stored as hashes by Supabase, not in the records. The administrator can set a member's
  password but can never read it.
- **Keys.** The anon key in `config.js` is public by design. The access rules in `schema.sql` protect the data.
