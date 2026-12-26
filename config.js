// Fill in these two values from Supabase: Project Settings -> API.
// The anon / publishable key is meant to be public. NEVER put the "service_role" or "secret" key here.
window.GBCS_CONFIG = {
  url: 'https://YOUR-PROJECT-ID.supabase.co',
  anonKey: 'YOUR-ANON-PUBLIC-KEY',
  // Sign-in names are built as admin@<domain>, reviewer@<domain>, m.<member-number>@<domain>.
  // They are never emailed. Change only if Supabase refuses the domain.
  emailDomain: 'gbcs.app'
};
