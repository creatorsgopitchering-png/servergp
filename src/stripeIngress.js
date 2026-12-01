'use strict';

// Verificador EGA. Montar ANTES de bodyParser.json(). Recepcion OFF salvo habilitacion explicita.
const { createHmac, timingSafeEqual } = require('node:crypto');
const TYPES = new Set([
  'charge.dispute.created', 'charge.dispute.updated', 'charge.dispute.closed',
  'charge.dispute.funds_withdrawn', 'charge.dispute.funds_reinstated',
  'refund.created', 'refund.updated', 'refund.failed'
]);
const AUDIENCE = 'EGA_GHL_STRIPE_DISPUTES_V1';
const TTL = 900;

function buildCore({ stripe, signingSecret, relayKey, account, live, now = () => Math.floor(Date.now()/1000) }) {
  if (!signingSecret?.startsWith('whsec_') || !/^[a-f0-9]{64}$/.test(relayKey || '') ||
      !/^acct_[a-zA-Z0-9]+$/.test(account || '') || typeof live !== 'boolean') throw Error('CONFIG');
  const key = Buffer.from(relayKey, 'hex');
  const mac = payload => createHmac('sha256', key).update(payload).digest();
  function validateClaims(c) {
    if (c.v !== 1 || c.aud !== AUDIENCE || c.account !== account || c.livemode !== live ||
        !/^evt_[a-zA-Z0-9]+$/.test(c.event_id || '') || !TYPES.has(c.type) ||
        !Number.isSafeInteger(c.iat) || !Number.isSafeInteger(c.exp) || c.exp-c.iat !== TTL ||
        c.iat > now()+60 || c.exp <= now() ||
        !Number.isSafeInteger(c.event_created) || c.event_created < 0 ||
        !(c.type.startsWith('charge.dispute.') ? /^(dp|du)_[a-zA-Z0-9]+$/ : /^(re|pyr)_[a-zA-Z0-9]+$/).test(c.object_id || '')) throw Error('INVALID');
    return c;
  }
  return {
    issue(raw, signature) {
      if (!Buffer.isBuffer(raw) || typeof signature !== 'string') throw Error('INVALID');
      const event = stripe.webhooks.constructEvent(raw, signature, signingSecret, 300);
      const t = Number(signature.split(',').find(s => s.startsWith('t='))?.slice(2));
      if (!Number.isSafeInteger(t) || t > now()+60) throw Error('INVALID');
      if (event.object !== 'event' || !TYPES.has(event.type) || event.livemode !== live ||
          (event.account !== undefined && event.account !== account) || event.context !== undefined) throw Error('INVALID');
      // Own-account events can omit account. Its binding MUST be verified when provisioning this endpoint secret.
      const issuedAt = now();
      const c = validateClaims({v:1, aud:AUDIENCE, account, livemode:live,
        event_id:event.id, type:event.type, object_id:event.data?.object?.id,
        event_created:event.created, iat:issuedAt, exp:issuedAt+TTL});
      const payload = Buffer.from(JSON.stringify(c)).toString('base64url');
      return payload+'.'+mac(payload).toString('base64url');
    },
    verify(token) {
      if (typeof token !== 'string' || token.length>4096 || !/^[A-Za-z0-9_-]+\.[A-Za-z0-9_-]{43}$/.test(token)) throw Error('INVALID');
      const [payload, signature] = token.split('.');
      const given = Buffer.from(signature, 'base64url');
      const expected = mac(payload);
      if (given.length !== expected.length || !timingSafeEqual(given, expected)) throw Error('INVALID');
      const c = validateClaims(JSON.parse(Buffer.from(payload, 'base64url').toString('utf8')));
      return { verified:true, account:c.account, livemode:c.livemode, event_id:c.event_id,
        type:c.type, object_id:c.object_id, event_created:c.event_created };
    }
  };
}

function register(app, express, env=process.env) {
  const receive='/webhook/stripe/disputes';
  const verify='/webhook/stripe/disputes/verify';
  const unavailable=(_req,res)=>res.status(503).json({error:'STRIPE_INGRESS_OFF'});
  if (env.EGA_STRIPE_INGRESS_ENABLED !== 'true') {
    app.post(receive, unavailable); app.post(verify, unavailable); return;
  }
  let core, destination, axios;
  try {
    if (!['true','false'].includes(env.EGA_STRIPE_LIVEMODE)) throw Error('CONFIG');
    destination=new URL(env.EGA_STRIPE_GHL_INBOUND_URL);
    if (destination.protocol!=='https:' || destination.username || destination.password ||
        destination.hash || destination.port || destination.hostname!==env.EGA_STRIPE_GHL_HOST) throw Error('CONFIG');
    core=buildCore({stripe:require('stripe'),signingSecret:env.EGA_STRIPE_ENDPOINT_SECRET,
      relayKey:env.EGA_STRIPE_RELAY_KEY,account:env.EGA_STRIPE_ACCOUNT,live:env.EGA_STRIPE_LIVEMODE==='true'});
    axios=require('axios');
  } catch (_) {
    // Never fail startup of unrelated routes because Stripe is misconfigured.
    console.error('EGA_STRIPE_CONFIG_INVALID');
    app.post(receive, unavailable); app.post(verify, unavailable); return;
  }
  app.post(receive, express.raw({type:'application/json', limit:'1mb', inflate:false}), async (req,res)=>{
    let token;
    try { token=core.issue(req.body,req.get('stripe-signature')); }
    catch (_) { return res.status(400).json({error:'INVALID_STRIPE_EVENT'}); }
    try {
      // Fixed destination. Do not log token, headers, body, URL, or Axios error objects.
      await axios.post(destination.href,{token},{timeout:8000,maxRedirects:0,
        maxContentLength:65536,validateStatus:s=>s>=200&&s<300});
      return res.status(200).json({accepted:true});
    } catch (_) { return res.status(503).json({error:'GHL_NOT_ACKNOWLEDGED'}); }
  });
  app.post(verify, express.json({limit:'8kb',inflate:false}), (req,res)=>{
    res.set('Cache-Control','no-store');
    try { return res.json(core.verify(req.body?.token)); }
    catch (_) { return res.status(401).json({verified:false}); }
  });
}
module.exports={register,buildCore};
