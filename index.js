require('dotenv').config();
const express = require('express');
const axios   = require('axios');
const crypto  = require('crypto');
const app     = express();
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// allow self-signed cert while testing
process.env["NODE_TLS_REJECT_UNAUTHORIZED"] = 0;

/* ---------- TOTP verifier (6-digit, 30-s, base32) ---------- */
function validateTOTP(token) {
  const digits = 6, period = 30;
  const base32 = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567';
  const key = Buffer.from(process.env.TOTP_SECRET.toUpperCase(), 'base32');
  const epoch = Math.floor(Date.now() / 1000);
  for (let i = -1; i <= 1; i++) {
    const t = Buffer.allocUnsafe(8);
    t.writeBigUInt64BE(BigInt(Math.floor(epoch / period) + i), 0);
    const hmac = crypto.createHmac('sha1', key).update(t).digest();
    const offset = hmac[hmac.length - 1] & 0x0f;
    const code = (hmac.readUInt32BE(offset) & 0x7fffffff) % 10 ** digits;
    if (code === parseInt(token)) return true;
  }
  return false;
}

/* ---------- UniFi session ---------- */
let cookieJar = '';
async function login() {
  const { headers } = await axios.post(
    `${process.env.UNIFI_CONTROLLER}/api/login`,
    { username: process.env.UNIFI_USERNAME, password: process.env.UNIFI_PASSWORD },
    { validateStatus: null }
  );
  const setCookie = headers['set-cookie'];
  if (setCookie) cookieJar = setCookie.map(c => c.split(';')[0]).join('; ');
}
async function authorizeGuest(mac, minutes = 60) {
  if (!cookieJar) await login();
  await axios.post(
    `${process.env.UNIFI_CONTROLLER}/api/s/${process.env.UNIFI_SITE}/cmd/stamgr`,
    { cmd: 'authorize-guest', mac: mac.toLowerCase(), minutes },
    { headers: { Cookie: cookieJar } }
  );
}

/* ---------- routes ---------- */
app.get('/', (req, res) => res.sendFile(__dirname + '/public/index.html'));

app.post('/authorize', async (req, res) => {
  const { code, mac } = req.body;
  if (!validateTOTP(code)) return res.status(403).send('Invalid code');
  try {
    await authorizeGuest(mac);
    res.redirect('/success');
  } catch (e) {
    console.error(e);
    res.status(500).send('Auth failed');
  }
});

app.get('/success', (req, res) => res.sendFile(__dirname + '/public/success.html'));

const PORT = process.env.PORT || 3000;
app.listen(PORT, () => console.log(`Portal on :${PORT}`));