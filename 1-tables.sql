-- Glorious Brethren (Uyo) Multipurpose Cooperative Society
-- One table per kind of record. Row Level Security is OFF (testing only).

create table if not exists public.settings (
  id           text primary key default 'main',
  bank         text,
  acname       text,
  acct         text,
  rate         numeric(6,2) not null default 10
);

create table if not exists public.members (
  id           text primary key,
  no           text not null unique,               -- Member ID typed by the administrator
  name         text not null,
  gender       text,
  dob          date,
  phone        text,
  email        text,
  job          text,
  addr         text,
  nok          text,                               -- next of kin
  rel          text,                               -- Spouse, Child, Father, Mother, Sibling, Others
  relo         text,                               -- relationship when "Others"
  nokp         text,                               -- next of kin phone
  idt          text,                               -- means of identification
  ido          text,                               -- type when "Others"
  idn          text,                               -- card details
  joined       date check (joined >= date '2016-07-16'),
  photo        text,                               -- small JPEG as a data URI
  arch         boolean not null default false,     -- deleted and archived
  arch_reason  text,
  arch_date    date,
  clr_status   text check (clr_status in ('requested','declined')),
  clr_date     date,
  clr_note     text,
  clr_decided  date,
  created_at   timestamptz not null default now()
);

-- Every money movement. Balances are worked out from this table.
create table if not exists public.tx (
  id           text primary key,
  mid          text not null references public.members(id) on delete cascade,
  head         text not null check (head in ('shares','thrift','special','refund','loan')),
  type         text not null check (type in ('in','out')),
  amt          numeric(14,2) not null check (amt > 0),
  date         date not null,
  note         text
);

create table if not exists public.loans (
  id           text primary key,
  mid          text not null references public.members(id) on delete cascade,
  amt          numeric(14,2) not null check (amt > 0),
  rate         numeric(6,2) not null default 0,
  int          numeric(14,2) not null default 0,   -- flat interest charged at issue
  date         date not null,
  g1           text references public.members(id) on delete set null,   -- guarantor 1
  g2           text references public.members(id) on delete set null    -- guarantor 2
);

-- Payments members report having made to the cooperative account
create table if not exists public.pay (
  id           text primary key,
  mid          text not null references public.members(id) on delete cascade,
  uno          text,                               -- member ID at the time
  phone        text,
  bank         text,                               -- payee's bank
  head         text not null check (head in ('shares','thrift','special','refund')),
  amt          numeric(14,2) not null check (amt > 0),
  ref          text,
  date         date not null,
  status       text not null default 'pending' check (status in ('pending','confirmed','rejected'))
);

create table if not exists public.lreq (             -- loan requests
  id           text primary key,
  mid          text not null references public.members(id) on delete cascade,
  amt          numeric(14,2) not null check (amt > 0),
  purpose      text,
  g1           text references public.members(id) on delete set null,
  g2           text references public.members(id) on delete set null,
  date         date not null,
  status       text not null default 'pending' check (status in ('pending','approved','rejected')),
  decided      date
);

create table if not exists public.wreq (             -- withdrawal requests
  id           text primary key,
  mid          text not null references public.members(id) on delete cascade,
  head         text not null check (head in ('thrift','special')),
  amt          numeric(14,2) not null check (amt > 0),
  reason       text,
  date         date not null,
  status       text not null default 'pending' check (status in ('pending','approved','rejected')),
  decided      date
);

create index if not exists tx_mid_idx    on public.tx (mid);
create index if not exists loans_mid_idx on public.loans (mid);
create index if not exists pay_mid_idx   on public.pay (mid);
create index if not exists lreq_mid_idx  on public.lreq (mid);
create index if not exists wreq_mid_idx  on public.wreq (mid);

insert into public.settings (id) values ('main') on conflict do nothing;

-- Row Level Security OFF: anyone holding your anon key can read, change and delete everything.
alter table public.settings disable row level security;
alter table public.members  disable row level security;
alter table public.tx       disable row level security;
alter table public.loans    disable row level security;
alter table public.pay      disable row level security;
alter table public.lreq     disable row level security;
alter table public.wreq     disable row level security;
