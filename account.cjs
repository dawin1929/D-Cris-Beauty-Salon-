const {ROUTES,createAppointmentStore,appointmentRoute}=require('./appointments.cjs');
const { randomBytes, randomUUID, createHash, createHmac, scrypt, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');
const scryptAsync = promisify(scrypt);
const COOKIE = '__Host-dcris_session';
const CSRF_COOKIE = '__Host-dcris_csrf';
const PASSWORD_SCRIPT = `document.querySelectorAll('input[type="password"]').forEach(function(input) {
  const wrap = document.createElement('span');
  wrap.className = 'password-wrap';
  input.parentNode.insertBefore(wrap, input);
  wrap.appendChild(input);
  const button = document.createElement('button');
  button.type = 'button';
  button.className = 'password-toggle';
  const fieldName = input.name === 'code' ? 'código' : 'contraseña';
  const label = input.name === 'confirmation' ? 'confirmación de contraseña' : fieldName;
  function render() {
    const visible = input.type === 'text';
    button.setAttribute('aria-label', (visible ? 'Ocultar ' : 'Mostrar ') + label);
    button.setAttribute('aria-pressed', String(visible));
    button.title = (visible ? 'Ocultar ' : 'Mostrar ') + label;
    button.innerHTML = visible
      ? '<svg viewBox="0 0 24 24" aria-hidden="true" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M3 3l18 18M10.6 10.7a2 2 0 002.7 2.7M9.5 5.4A10.7 10.7 0 0112 5c4.8 0 8.5 4 10 7a14 14 0 01-4 4.6M6.2 6.2A15 15 0 002 12c1.5 3 5.2 7 10 7a10 10 0 004-.8"/></svg>'
      : '<svg viewBox="0 0 24 24" aria-hidden="true" width="22" height="22" fill="none" stroke="currentColor" stroke-width="1.8" stroke-linecap="round" stroke-linejoin="round"><path d="M2 12c1.5-3 5.2-7 10-7s8.5 4 10 7c-1.5 3-5.2 7-10 7S3.5 15 2 12z"/><circle cx="12" cy="12" r="3"/></svg>';
  }
  button.addEventListener('click', function(event) {
    event.preventDefault();
    input.type = input.type === 'password' ? 'text' : 'password';
    render();
  });
  render();
  wrap.appendChild(button);
});`;
const TTL = 8 * 60 * 60;
const PARAMS = { N: 32768, r: 8, p: 3, maxmem: 64 * 1024 * 1024 };
const HOME = 'https://d-cris-beauty-salon.onrender.com';
const DUMMY = 'scrypt-v1:' + '01'.repeat(16) + ':' + '00'.repeat(32);
let runningHashes = 0;
class HttpError extends Error { constructor(status, message) { super(message); this.status = status; } }
function hashToken(value) { return createHash('sha256').update(value).digest('hex'); }
function safeEqual(a,b) { return timingSafeEqual(Buffer.from(hashToken(a),'hex'), Buffer.from(hashToken(b),'hex')); }
function emailValue(value) {
  const email = String(value || '').trim().toLowerCase();
  return email.length <= 254 && /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) ? email : '';
}
function acceptablePassword(value) {
  return typeof value === 'string' && [...value].length >= 12 && [...value].length <= 128 && Buffer.byteLength(value) <= 512;
}
async function derive(password, salt) {
  if (runningHashes >= 2) throw new HttpError(429, 'Hay demasiados intentos. Inténtalo en unos segundos.');
  runningHashes++;
  try { return await scryptAsync(password, salt, 32, PARAMS); } finally { runningHashes--; }
}
async function passwordHash(password) {
  if (!acceptablePassword(password)) throw new HttpError(400,'Usa una contraseña de 12 a 128 caracteres.');
  const salt = randomBytes(16);
  return 'scrypt-v1:' + salt.toString('hex') + ':' + (await derive(password, salt)).toString('hex');
}
async function verifyPassword(password, stored = DUMMY) {
  if (typeof password !== 'string' || Buffer.byteLength(password) > 512 || !password) return false;
  const parts = stored.split(':');
  if (parts.length !== 3 || parts[0] !== 'scrypt-v1' || !/^[0-9a-f]{32}$/.test(parts[1]) || !/^[0-9a-f]{64}$/.test(parts[2])) return false;
  const actual = await derive(password, Buffer.from(parts[1],'hex'));
  return timingSafeEqual(actual, Buffer.from(parts[2],'hex'));
}
function readTokenCookie(req,name) {
  const matches = (req.headers.cookie || '').split(';').map(x=>x.trim()).filter(x=>x.startsWith(name+'='));
  const value = matches.length === 1 ? matches[0].slice(name.length+1) : '';
  return /^[a-zA-Z0-9_-]{43}$/.test(value) ? value : '';
}
function cookieToken(req) { return readTokenCookie(req,COOKIE); }
function appendCookie(res,value) {
  const previous = res.getHeader('Set-Cookie');
  res.setHeader('Set-Cookie',previous ? [...(Array.isArray(previous)?previous:[previous]),value] : value);
}
function cookie(value, age=TTL) { return COOKIE+'='+value+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+age; }
function escapeHtml(value='') {
  return String(value).replace(/[&<>"']/g, x=>({'&':'&amp;','<':'&lt;','>':'&gt;','"':'&quot;',"'":'&#39;'}[x]));
}
function document(title, inner) {
  return '<!doctype html><html lang="es"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><meta name="robots" content="noindex,nofollow"><meta name="theme-color" content="#a51b50"><title>'+escapeHtml(title)+' · D’ Cris Beauty Salón</title><style>'+
  '*{box-sizing:border-box}body{margin:0;background:#fff8f5;color:#432637;font:16px system-ui,sans-serif;padding:24px 18px}main{max-width:520px;margin:0 auto}header{margin:8px 0 24px;text-align:center;font:italic 30px Georgia;color:#98234e}section{border:1px solid #f0dce3;background:#fffdf9;border-radius:24px;padding:26px 22px;box-shadow:0 6px 24px #79203f0b}h1{font:italic 30px Georgia;color:#79203f;margin:0 0 14px}h2{font:600 22px Georgia;color:#79203f}p,li{line-height:1.6}label{font-weight:600;display:grid;gap:6px}form{display:grid;gap:15px}input{font:inherit;padding:13px 12px;border:1px solid #d8a5b7;background:#fff;border-radius:11px;width:100%;min-width:0;color:#432637}button,.btn{font:600 16px system-ui;border:0;border-radius:14px;padding:14px;text-align:center;background:#a51b50;color:white;cursor:pointer;text-decoration:none;display:block;width:100%}a{color:#8e1748;font-weight:600}a:focus-visible,button:focus-visible,input:focus-visible{outline:3px solid #a51b50;outline-offset:3px}.back{display:block;margin:20px 0;text-align:center}.note{font-size:14px;color:#785064}.message{border-radius:12px;background:#fbe7ee;color:#79203f;padding:12px;margin-bottom:18px}.links{display:flex;justify-content:space-between;gap:12px;flex-wrap:wrap}.row{border-bottom:1px solid #f0dce3;padding:10px 0;overflow-wrap:anywhere}.secondary{background:#fce8ef;color:#8e1748}.password-wrap{position:relative;display:block}.password-wrap input{padding-right:54px}.password-toggle{position:absolute;right:6px;top:50%;transform:translateY(-50%);display:grid;place-items:center;width:42px;height:42px;padding:0;background:transparent;color:#8e1748;border-radius:9px}.password-toggle svg{pointer-events:none}footer{text-align:center;color:#785064;font-size:13px;margin-top:24px}</style><script src="/password-visibility.js" defer></script></head><body><main><header>D’ Cris Beauty Salón</header><section>'+inner+'</section><a class="back" href="'+HOME+'">Volver a la página principal</a><footer>Acceso privado · República Dominicana</footer></main></body></html>';
}
function notice(msg) { return msg ? '<div class="message" role="status">'+escapeHtml(msg)+'</div>' : ''; }
function loginPage(msg='') {
  return document('Iniciar sesión','<h1>Mi cuenta</h1><p>Ingresa para acceder a tu cuenta personal.</p>'+notice(msg)+'<form action="/login" method="post"><label>Correo electrónico<input name="email" type="email" autocomplete="username" required maxlength="254"></label><label>Contraseña<input name="password" type="password" autocomplete="current-password" required maxlength="128"></label><button type="submit">Iniciar sesión</button></form><p>¿No tienes cuenta? <a href="/registro">Crear cuenta</a></p>');
}
function registerPage(msg='') {
  return document('Crear cuenta','<h1>Crear mi cuenta</h1>'+notice(msg)+'<form action="/registro" method="post"><label>Nombre completo<input name="name" autocomplete="name" required maxlength="100"></label><label>Correo electrónico<input name="email" type="email" autocomplete="email" required maxlength="254"></label><label>Contraseña<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"></label><label>Repite tu contraseña<input name="confirmation" type="password" autocomplete="new-password" required minlength="12" maxlength="128"></label><p class="note">Utiliza una contraseña única de al menos 12 caracteres. Guardaremos tu nombre y correo únicamente para administrar tu cuenta. La verificación de correo y la recuperación automática aún no están disponibles.</p><button type="submit">Crear cuenta</button></form><p>¿Ya tienes cuenta? <a href="/login">Inicia sesión</a></p>');
}
function setupPage(msg='') {
  return document('Activación administrativa','<h1>Activación administrativa</h1>'+notice(msg)+'<p>Solo para la administradora autorizada del salón.</p><form action="/admin/activar" method="post"><label>Correo de administración<input name="email" type="email" autocomplete="username" required maxlength="254"></label><label>Código de activación de Render<input name="code" type="password" autocomplete="off" required maxlength="256"></label><label>Nueva contraseña<input name="password" type="password" autocomplete="new-password" required minlength="12" maxlength="128"></label><label>Repite tu contraseña<input name="confirmation" type="password" autocomplete="new-password" required minlength="12" maxlength="128"></label><button type="submit">Activar cuenta</button></form><p><a href="/login">Volver a iniciar sesión</a></p>');
}
function accountPage(user, clients) {
  const isAdmin = user.role === 'admin';
  const rows = isAdmin ? '<h2>Gestión del salón</h2><p><a class="btn" href="/admin/citas">Administrar citas</a></p><p><a class="btn secondary" href="/admin/horarios">Horario del salón</a></p><p><a class="btn secondary" href="/admin/servicios">Servicios y precios</a></p><p><a class="btn secondary" href="/admin/depositos">Depósito para citas</a></p><h2>Cuentas de clientes</h2><p class="note">El correo aún no se verifica. No debe usarse como prueba de identidad.</p>'+ (clients.length ? clients.map(c=>'<div class="row"><strong>'+escapeHtml(c.name)+'</strong><br><span class="note">'+escapeHtml(c.email)+'</span></div>').join(''):'<p>No hay clientes registrados todavía.</p>')+'<p class="note">Se muestran las 100 cuentas más recientes.</p>' :
    '<h2>Mis citas y beneficios</h2><p>Tu cuenta está activa. Solicita citas y consulta su estado aquí.</p><a class="btn" href="/citas">Mis citas</a><p><a href="'+HOME+'/#citas">Consultar disponibilidad por WhatsApp</a></p><p class="note">Los beneficios todavía no están disponibles.</p>';
  return document(isAdmin?'Administración':'Mi cuenta','<h1>'+ (isAdmin?'Administración':'Mi cuenta')+'</h1><p>¡Hola, '+escapeHtml(user.name)+'!</p><p class="note">'+escapeHtml(user.email)+'</p>'+rows+'<form action="/logout" method="post" style="margin-top:24px"><button type="submit">Cerrar sesión</button></form>');
}
async function readForm(req) {
  if ((req.headers['content-type'] || '').split(';')[0].trim().toLowerCase() !== 'application/x-www-form-urlencoded') throw new HttpError(415,'Formato no admitido.');
  let len = 0; const parts = [];
  if (Number(req.headers['content-length']) > 8192) throw new HttpError(413,'Solicitud demasiado grande.');
  for await (const part of req) {
    len += part.length; if(len > 8192) throw new HttpError(413,'Solicitud demasiado grande.'); parts.push(part);
  }
  const params = new URLSearchParams(Buffer.concat(parts).toString('utf8'));
  const result = Object.create(null);
  for (const [key,val] of params) {
    if (Object.hasOwn(result,key)) throw new HttpError(400,'Formulario inválido.');
    result[key] = val;
  }
  return result;
}
function createStore(pool) {
  const appointments=createAppointmentStore(pool);
  let initialized = false, pending;
  async function ready() {
    if (initialized) return;
    if (!pending) pending = (async()=>{
      const client = await pool.connect();
      try {
        await client.query('BEGIN');
        await client.query('SELECT pg_advisory_xact_lock(50712026)');
        await client.query(`CREATE TABLE IF NOT EXISTS dc_users (
          id UUID PRIMARY KEY, name VARCHAR(100) NOT NULL, email VARCHAR(254) NOT NULL UNIQUE,
          password_hash TEXT NOT NULL, role VARCHAR(16) NOT NULL CHECK (role IN ('client','admin')),
          created_at TIMESTAMPTZ NOT NULL DEFAULT now()
        );
        CREATE UNIQUE INDEX IF NOT EXISTS dc_single_admin ON dc_users(role) WHERE role='admin';
        CREATE TABLE IF NOT EXISTS dc_sessions (
          token_hash CHAR(64) PRIMARY KEY, user_id UUID NOT NULL REFERENCES dc_users(id) ON DELETE CASCADE,
          expires_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS dc_sessions_expiry ON dc_sessions(expires_at);
        CREATE TABLE IF NOT EXISTS dc_auth_limits (
          key TEXT PRIMARY KEY, count INTEGER NOT NULL, until_at TIMESTAMPTZ NOT NULL
        );
        CREATE INDEX IF NOT EXISTS dc_auth_limits_expiry ON dc_auth_limits(until_at);`);
        await appointments.migrate(client);
        await client.query('COMMIT');
        initialized = true;
      } catch(e) { await client.query('ROLLBACK').catch(()=>{}); throw e; }
      finally { client.release(); }
    })().finally(()=>{pending=null;});
    return pending;
  }
  return {
    ready,appointments,
    async health(){await ready(); await pool.query('SELECT 1');},
    async rate(key,max) {
      await ready();
      const r = await pool.query(`INSERT INTO dc_auth_limits(key,count,until_at) VALUES($1,1,now()+interval '15 minutes')
       ON CONFLICT(key) DO UPDATE SET count=CASE WHEN dc_auth_limits.until_at<=now() THEN 1 ELSE LEAST(dc_auth_limits.count+1,100000) END,
       until_at=CASE WHEN dc_auth_limits.until_at<=now() THEN now()+interval '15 minutes' ELSE dc_auth_limits.until_at END
       RETURNING count`,[key]);
      return r.rows[0].count <= max;
    },
    async clean(){await ready();await pool.query('DELETE FROM dc_sessions WHERE expires_at<=now()');await pool.query('DELETE FROM dc_auth_limits WHERE until_at<=now()');},
    async byEmail(email){const r=await pool.query('SELECT id,name,email,password_hash,role FROM dc_users WHERE email=$1',[email]);return r.rows[0]||null;},
    async hasAdmin(){const r=await pool.query("SELECT 1 FROM dc_users WHERE role='admin' LIMIT 1");return r.rowCount>0;},
    async addUser(user){const r=await pool.query('INSERT INTO dc_users(id,name,email,password_hash,role) VALUES($1,$2,$3,$4,$5) ON CONFLICT DO NOTHING RETURNING id',[user.id,user.name,user.email,user.password_hash,user.role]);return r.rowCount===1;},
    async makeSession(token,userId){await pool.query("INSERT INTO dc_sessions(token_hash,user_id,expires_at) VALUES($1,$2,now()+interval '8 hours')",[token,userId]);},
    async session(token){const r=await pool.query('SELECT u.id,u.name,u.email,u.role FROM dc_sessions s JOIN dc_users u ON u.id=s.user_id WHERE s.token_hash=$1 AND s.expires_at>now()',[token]);return r.rows[0]||null;},
    async logout(token){await pool.query('DELETE FROM dc_sessions WHERE token_hash=$1',[token]);},
    async clients(){const r=await pool.query("SELECT name,email FROM dc_users WHERE role='client' ORDER BY created_at DESC LIMIT 100");return r.rows;}
  };
}
function createHandler(store, config={}) {
  const origin = config.origin || 'https://d-cris-beauty-api.onrender.com';
  const adminEmail = emailValue(config.adminEmail);
  const adminName = config.adminName || 'Crimely Vargas';
  const setupToken = config.setupToken || '';
  // Use an independent persistent secret in production. A process-local random
  // fallback supports development without ever allowing unsigned CSRF tokens.
  const csrfSecret = config.csrfSecret || randomBytes(32);
  function csrfSignature(anon,session) {
    return createHmac('sha256',csrfSecret).update('v1:'+anon+':'+session).digest('base64url');
  }
  let lastClean = 0;
  function redirect(res,url) {res.writeHead(303,{Location:url});res.end();}
  function userToken(req){const t=cookieToken(req);return t?hashToken(t):null;}
  async function current(req){const t=userToken(req);return t?store.session(t):null;}
  async function rate(req, scope, email, limit) {
    // Render's edge forwards requests; additionally limit each account independently of IP.
    const forwarded = String(req.headers['x-forwarded-for']||'').split(',').pop().trim();
    const ip = forwarded.slice(0,128) || req.socket.remoteAddress || 'unknown';
    if(!await store.rate('ip:'+scope+':'+hashToken(ip),30) ||
       !await store.rate('identity:'+scope+':'+hashToken(email||'invalid'),limit))
      throw new HttpError(429,'Demasiados intentos. Vuelve a intentarlo en unos minutos.');
  }
  return async (req,res) => {
    const suppliedCsrfCookie = readTokenCookie(req,CSRF_COOKIE);
    const csrfCookie = suppliedCsrfCookie || randomBytes(32).toString('base64url');
    const expectedCsrf = csrfSignature(csrfCookie,cookieToken(req));
    function respond(res,status,body,type='text/html; charset=utf-8') {
      if (type.startsWith('text/html') && /<form\b/i.test(body)) {
        if (!suppliedCsrfCookie) appendCookie(res,CSRF_COOKIE+'='+csrfCookie+'; Path=/; HttpOnly; Secure; SameSite=Lax; Max-Age='+TTL);
        body=body.replace(/<form\b[^>]*>/gi,tag=>tag+'<input type="hidden" name="_csrf" value="'+expectedCsrf+'">');
      }
      res.writeHead(status,{'Content-Type':type});res.end(body);
    }
    res.setHeader('Cache-Control','no-store');
    res.setHeader('Content-Security-Policy',"default-src 'none'; style-src 'unsafe-inline'; script-src 'self'; form-action 'self'; frame-ancestors 'none'; base-uri 'none'");
    res.setHeader('X-Content-Type-Options','nosniff');
    res.setHeader('Referrer-Policy','same-origin');
    res.setHeader('X-Frame-Options','DENY');
    res.setHeader('Strict-Transport-Security','max-age=31536000');
    res.setHeader('X-Robots-Tag','noindex, nofollow');
    let path = '/';
    try {
      path = new URL(req.url, origin).pathname;
      if (req.method==='GET' && path==='/password-visibility.js') return respond(res,200,PASSWORD_SCRIPT,'application/javascript; charset=utf-8');
      if (req.method==='GET' && path==='/health') {
        try {await store.health();return respond(res,200,JSON.stringify({database:'connected',accounts:'ready',...(store.appointments?{appointments:'ready',deposits:'ready'}:{})}),'application/json');}
        catch(e){console.error('Account database unavailable:',e.code||'unavailable');return respond(res,503,JSON.stringify({database:'not_ready',accounts:'not_ready'}),'application/json');}
      }
      const routes = ['/','/login','/registro','/cuenta','/admin','/admin/activar','/logout',...ROUTES];
      if (!routes.includes(path)) return respond(res,404,document('No encontrado','<h1>Página no encontrada</h1>'));
      if (!['GET','POST'].includes(req.method)) return respond(res,405,document('No permitido','<h1>Método no permitido</h1>'));
      // Some privacy-conscious browsers omit Origin or report 'null'. An explicit
      // foreign Origin is still rejected; all POSTs also require a valid,
      // session-bound signed form token, so a missing header is not a bypass.
      if (req.method==='POST' && req.headers.origin && req.headers.origin!=='null' && req.headers.origin!==origin) throw new HttpError(403,'Solicitud no autorizada. Vuelve a abrir el formulario.');
      await store.ready();
      if (Date.now()-lastClean>60*60*1000) {lastClean=Date.now(); await store.clean();}
      if(ROUTES.includes(path)&&req.method==='GET'){
        return await appointmentRoute({path,method:req.method,user:await current(req),store:store.appointments,document,escapeHtml,notice,respond:(status,body)=>respond(res,status,body),redirect:url=>redirect(res,url)});
      }
      if(req.method==='GET') {
        if(path==='/') return redirect(res,'/cuenta');
        if(path==='/login') {
          if(await current(req)) return redirect(res,'/cuenta');
          return respond(res,200,loginPage());
        }
        if(path==='/registro') {
          if(await current(req)) return redirect(res,'/cuenta');
          return respond(res,200,registerPage());
        }
        if(path==='/admin/activar') {
          if(!adminEmail||setupToken.length<32||await store.hasAdmin()) return respond(res,404,document('No disponible','<h1>Activación no disponible</h1><p><a href="/login">Iniciar sesión</a></p>'));
          return respond(res,200,setupPage());
        }
        if(path==='/cuenta'||path==='/admin'){
          const user=await current(req);
          if(!user)return redirect(res,'/login');
          if(path==='/admin'&&user.role!=='admin')throw new HttpError(403,'No tienes permiso para acceder a esta sección.');
          return respond(res,200,accountPage(user,user.role==='admin'?await store.clients():[]));
        }
        return respond(res,405,document('No permitido','<h1>Método no permitido</h1>'));
      }
      const f=await readForm(req);
      if (!suppliedCsrfCookie || typeof f._csrf!=='string' || !/^[a-zA-Z0-9_-]{43}$/.test(f._csrf) || !safeEqual(f._csrf,expectedCsrf)) throw new HttpError(403,'Tu formulario venció o no pudo validarse. Abre el formulario de nuevo e inténtalo otra vez.');
      if(ROUTES.includes(path)){
        const user=await current(req);
        return await appointmentRoute({path,method:req.method,user,f,store:store.appointments,document,escapeHtml,notice,respond:(status,body)=>respond(res,status,body),redirect:url=>redirect(res,url),rate:()=>rate(req,'appointments',user.id,30)});
      }
      const email=emailValue(f.email);
      if(path==='/logout') {
        const token=userToken(req);if(token)await store.logout(token);
        appendCookie(res,cookie('',0));return redirect(res,'/login');
      }
      if(path==='/login'){
        await rate(req,'login',email,8);
        const user=email?await store.byEmail(email):null;
        const valid=await verifyPassword(f.password,user?.password_hash||DUMMY);
        if(!user||!valid)return respond(res,401,loginPage('Correo o contraseña incorrectos.'));
        const old=userToken(req);if(old)await store.logout(old);
        const token=randomBytes(32).toString('base64url');
        await store.makeSession(hashToken(token),user.id);
        appendCookie(res,cookie(token));
        return redirect(res,'/cuenta');
      }
      if(path==='/registro'){
        await rate(req,'register',email,5);
        const name=String(f.name||'').trim();
        if(!email||!name||name.length>100) return respond(res,400,registerPage('Completa tu nombre y un correo válido.'));
        if(!acceptablePassword(f.password)||f.password!==f.confirmation)return respond(res,400,registerPage('Usa de 12 a 128 caracteres y repite exactamente la contraseña.'));
        const ph=await passwordHash(f.password);
        // This address is reserved even before admin activation.
        if(email!==adminEmail) await store.addUser({id:randomUUID(),name,email,password_hash:ph,role:'client'});
        return respond(res,200,loginPage('Si la cuenta es nueva, ya puedes iniciar sesión. Si ya existía, utiliza tu contraseña anterior.'));
      }
      if(path==='/admin/activar') {
        await rate(req,'setup',email,5);
        if(!adminEmail||setupToken.length<32||await store.hasAdmin())return respond(res,404,document('No disponible','<h1>Activación no disponible</h1><p><a href="/login">Iniciar sesión</a></p>'));
        if(email!==adminEmail||!f.code||!safeEqual(f.code,setupToken))return respond(res,403,setupPage('No se pudo validar la activación.'));
        if(!acceptablePassword(f.password)||f.password!==f.confirmation)return respond(res,400,setupPage('Usa de 12 a 128 caracteres y repite exactamente la contraseña.'));
        const ph=await passwordHash(f.password);
        if(!await store.addUser({id:randomUUID(),name:adminName,email,password_hash:ph,role:'admin'}))return respond(res,409,setupPage('La activación no está disponible. Contacta al administrador técnico.'));
        return respond(res,200,loginPage('Activación completada. Inicia sesión con tu nueva contraseña.'));
      }
      return respond(res,405,document('No permitido','<h1>Método no permitido</h1>'));
    } catch(e) {
      const status=e.status||503;
      if (!e.status)console.error('Account request failed:',e.code||'unavailable');
      const msg=e.status?e.message:'El servicio de cuentas no está disponible en este momento. Inténtalo más tarde.';
      if(res.headersSent){res.end();return;}
      const retry=['/login','/registro','/admin/activar',...ROUTES].includes(path)?path:'/login';
      const retryText=ROUTES.includes(retry)?'Volver al formulario':retry==='/admin/activar'?'Volver a activar la cuenta':retry==='/registro'?'Volver a crear cuenta':'Volver a iniciar sesión';
      return respond(res,status,document('Aviso','<h1>Un momento</h1>'+notice(msg)+'<p><a href="'+retry+'">'+retryText+'</a></p>'));
    }
  };
}
module.exports={createHandler,createStore,passwordHash,verifyPassword,emailValue,acceptablePassword,hashToken};
