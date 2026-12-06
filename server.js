const express = require('express');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');
const { SUPABASE_URL, SUPABASE_ANON_KEY, SUPABASE_SERVICE_ROLE_KEY } = process.env;
const admin = createClient(SUPABASE_URL, SUPABASE_SERVICE_ROLE_KEY, { auth: { persistSession: false } });
const app = express();
app.use(express.json());

const hash = (a, salt = crypto.randomBytes(16).toString('hex')) =>
  salt + ':' + crypto.scryptSync(a, salt, 32).toString('hex');
const check = (a, h) => {
  const x = Buffer.from(hash(a, h.split(':')[0])), y = Buffer.from(h);
  return x.length === y.length && crypto.timingSafeEqual(x, y);
};

// Public keys only. The service role key never leaves the server.
app.get('/config.js', (q, r) =>
  r.type('js').send('window.CFG=' + JSON.stringify({ url: SUPABASE_URL, key: SUPABASE_ANON_KEY })));

// UptimeRobot pings this. It also touches Supabase so the free project stays awake.
app.get('/health', async (q, r) => {
  const { error } = await admin.from('profiles').select('id').limit(1);
  r.status(error ? 500 : 200).json({ ok: !error });
});

app.post('/api/signup', async (q, r) => {
  const { email, username, password, question, answer } = q.body || {};
  if (!email || !username || !password || password.length < 6 || !question || !answer)
    return r.status(400).json({ error: 'Please fill every field correctly.' });
  const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
  if (error) return r.status(400).json({ error: error.message });
  const { error: e2 } = await admin.from('profiles').insert({
    id: data.user.id, email: email.toLowerCase(), username, question, answer_hash: hash(answer) });
  if (e2) { await admin.auth.admin.deleteUser(data.user.id); return r.status(400).json({ error: 'That username is taken.' }); }
  r.json({ ok: true });
});

app.get('/api/question', async (q, r) => {
  const { data } = await admin.from('profiles').select('question')
    .eq('email', String(q.query.email || '').toLowerCase()).maybeSingle();
  data ? r.json({ question: data.question }) : r.status(404).json({});
});

app.post('/api/reset', async (q, r) => {
  const { email, answer, password } = q.body || {};
  if (!password || password.length < 6) return r.status(400).json({});
  const { data } = await admin.from('profiles').select('id,answer_hash')
    .eq('email', String(email || '').toLowerCase()).maybeSingle();
  if (!data || !check(String(answer || ''), data.answer_hash)) return r.status(403).json({});
  const { error } = await admin.auth.admin.updateUserById(data.id, { password });
  error ? r.status(500).json({}) : r.json({ ok: true });
});

app.use(express.static('public'));
app.listen(process.env.PORT || 3000, () => console.log('Elsea running'));
