const express = require('express');
const crypto = require('crypto');
const { createClient } = require('@supabase/supabase-js');

// Clean the values: remove spaces, quotes and trailing slashes
const clean = v => String(v || '').trim().replace(/^["']|["']$/g, '');
let URL_ = clean(process.env.SUPABASE_URL).replace(/\/+$/, '');
if (URL_ && !/^https?:\/\//.test(URL_)) URL_ = 'https://' + URL_;
const ANON = clean(process.env.SUPABASE_ANON_KEY);
const SRV = clean(process.env.SUPABASE_SERVICE_ROLE_KEY);

// Diagnostics (names only, never the secret values)
console.log('SUPABASE_URL set:', !!URL_, '| ANON set:', !!ANON, '| SERVICE set:', !!SRV);
console.log('Env names containing "supa":', Object.keys(process.env).filter(k => /supa/i.test(k)));

const app = express();
app.use(express.json());

let admin = null, problem = '';
const missing = [];
if (!URL_) missing.push('SUPABASE_URL');
if (!ANON) missing.push('SUPABASE_ANON_KEY');
if (!SRV) missing.push('SUPABASE_SERVICE_ROLE_KEY');
if (missing.length) problem = 'Missing or empty on Render: ' + missing.join(', ');
else if (!/^https:\/\/[a-z0-9-]+\.supabase\.co$/i.test(URL_))
  problem = 'SUPABASE_URL does not look right. It should look like https://abcdefghij.supabase.co';
else {
  try { admin = createClient(URL_, SRV, { auth: { persistSession: false } }); }
  catch (e) { problem = 'Supabase error: ' + e.message; }
}

if (problem) {
  console.error('SETUP PROBLEM:', problem);
  // The server stays up and tells you what is wrong, instead of crashing
  app.use((q, r) => r.status(500).send(
    '<body style="font-family:sans-serif;padding:24px;max-width:520px;margin:auto">' +
    '<h2>Elsea needs one fix</h2><p>' + problem + '</p>' +
    '<p>Open Render, go to your service, click Environment, then fix the variables and save.</p></body>'));
} else {
  const hash = (a, salt = crypto.randomBytes(16).toString('hex')) =>
    salt + ':' + crypto.scryptSync(a, salt, 32).toString('hex');
  const check = (a, h) => {
    const x = Buffer.from(hash(a, h.split(':')[0])), y = Buffer.from(h);
    return x.length === y.length && crypto.timingSafeEqual(x, y);
  };

  // Public keys only. The service role key never leaves the server.
  app.get('/config.js', (q, r) =>
    r.type('js').send('window.CFG=' + JSON.stringify({ url: URL_, key: ANON })));

  // UptimeRobot pings this. It also touches Supabase so the free project stays awake.
  app.get('/health', async (q, r) => {
    const { error } = await admin.from('profiles').select('id').limit(1);
    r.status(error ? 500 : 200).json({ ok: !error, detail: error ? error.message : undefined });
  });

  app.post('/api/signup', async (q, r) => {
    const { email, username, password, question, answer } = q.body || {};
    if (!email || !username || !password || password.length < 6 || !question || !answer)
      return r.status(400).json({ error: 'Please fill every field correctly.' });
    const { data, error } = await admin.auth.admin.createUser({ email, password, email_confirm: true });
    if (error) return r.status(400).json({ error: error.message });
    const { error: e2 } = await admin.from('profiles').insert({
      id: data.user.id, email: email.toLowerCase(), username, question, answer_hash: hash(answer) });
    if (e2) {
      await admin.auth.admin.deleteUser(data.user.id);
      return r.status(400).json({ error: 'That username is taken.' });
    }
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

  app.post('/api/resolve', async (q, r) => {
    const u = String((q.body || {}).username || '').trim().replace(/[%_\\]/g, '\\$&');
    if (!u) return r.json({ email: null });
    const { data } = await admin.from('profiles').select('email').ilike('username', u).maybeSingle();
    r.json({ email: data ? data.email : null });
  });

  app.use(express.static('public'));
}

app.listen(process.env.PORT || 3000, () => console.log('Elsea running'));
