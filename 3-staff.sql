-- Run this ONCE, after you have created the two staff users in Supabase
-- (Authentication -> Users -> Add user -> Create new user, with "Auto Confirm User" ticked):
--   admin@gbcs.app      (the administrator's password)
--   reviewer@gbcs.app   (the reviewer's password)
-- If you changed "emailDomain" in public/config.js, use that domain here too.

insert into public.profiles (user_id, role)
  select id, 'admin' from auth.users where lower(email) = 'admin@gbcs.app'
  on conflict (user_id) do update set role = 'admin';

insert into public.profiles (user_id, role)
  select id, 'reviewer' from auth.users where lower(email) = 'reviewer@gbcs.app'
  on conflict (user_id) do update set role = 'reviewer';

select u.email, p.role from public.profiles p join auth.users u on u.id = p.user_id order by p.role;
