const test = require('node:test');
const assert = require('node:assert/strict');
const http = require('node:http');
const {once} = require('node:events');
const {createHandler,passwordHash,verifyPassword,hashToken} = require('./account.cjs');
const ORIGIN='https://d-cris-beauty-api.onrender.com';
const PW='Test password only 2026!'; // synthetic test data; never used in production
const ADMIN='admin@example.invalid';
const SECRET='test-only-'.repeat(7);
function fakeStore(){
  const users=new Map(), sessions=new Map(), rates=new Map();
  return {users,sessions,ready:async()=>{},health:async()=>{},clean:async()=>{},
    rate:async(k,max)=>{const n=(rates.get(k)||0)+1;rates.set(k,n);return n<=max;},
    byEmail:async(e)=>users.get(e)||null,
    hasAdmin:async()=>[...users.values()].some(u=>u.role==='admin'),
    addUser:async(u)=>{if(users.has(u.email)||(u.role==='admin'&&[...users.values()].some(x=>x.role==='admin')))return false;users.set(u.email,u);return true;},
    makeSession:async(t,u)=>sessions.set(t,u),
    session:async(t)=>[...users.values()].find(u=>u.id===sessions.get(t))||null,
    logout:async(t)=>sessions.delete(t),
    clients:async()=>[...users.values()].filter(u=>u.role==='client').map(({name,email})=>({name,email}))
  };
}
test('scrypt hashes are salted, reject wrong passwords and cannot be used as plaintext',async()=>{
  const h=await passwordHash(PW), other=await passwordHash(PW);
  assert.notEqual(h,other);
  assert.ok(!h.includes(PW));
  assert.equal(await verifyPassword(PW,h),true);
  assert.equal(await verifyPassword(PW+'x',h),false);
  await assert.rejects(passwordHash('short'));
});
test('registration, login, logout, protected admin and one-time activation',async(t)=>{
  const store=fakeStore();
  const s=http.createServer(createHandler(store,{origin:ORIGIN,adminEmail:ADMIN,setupToken:SECRET,adminName:'Test admin'}));
  s.listen(0,'127.0.0.1'); await once(s,'listening');
  t.after(()=>s.close());
  const base='http://127.0.0.1:'+s.address().port;
  let csrfCookie='';
  async function request(path,{form,cookie,origin=ORIGIN}={}){
    const headers={}; headers.Cookie=[csrfCookie,cookie].filter(Boolean).join('; ');
    if(form){if(origin!==null)headers.Origin=origin;headers['Content-Type']='application/x-www-form-urlencoded';}
    const r=await fetch(base+path,{method:form?'POST':'GET',headers,body:form?new URLSearchParams(form):undefined,redirect:'manual'});
    for(const v of r.headers.getSetCookie()) {
      if(v.startsWith('__Host-dcris_csrf='))csrfCookie=v.split(';')[0];
    }
    return {status:r.status,body:await r.text(),headers:r.headers};
  }
  async function call(path,{form,cookie,origin=ORIGIN,csrf=true}={}){
    if(form&&csrf) {
      const page=await request(cookie?'/cuenta':'/login',{cookie});
      const token=page.body.match(/name="_csrf" value="([A-Za-z0-9_-]{43})"/)?.[1];
      assert.ok(token,'signed form token exists');
      form={...form,_csrf:token};
    }
    return request(path,{form,cookie,origin});
  }
  assert.equal((await call('/health')).status,200);
  assert.equal((await call('/cuenta')).headers.get('location'),'/login');
  assert.equal((await call('/admin')).headers.get('location'),'/login');
  const register=await call('/registro');
  assert.equal(register.status,200);
  assert.match(register.body,/password-visibility.js/);
  assert.match(register.headers.get('content-security-policy'),/script-src 'self'/);
  assert.match((await call('/password-visibility.js')).body,/Mostrar/);
  const missing=await call('/registro',{form:{name:'Test',email:'client@example.invalid',password:PW,confirmation:PW},origin:null,csrf:false});
  assert.equal(missing.status,403);assert.equal(store.users.size,0);
  const forged=await call('/registro',{form:{name:'Test',email:'client@example.invalid',password:PW,confirmation:PW,_csrf:'A'.repeat(43)},origin:'null',csrf:false});
  assert.equal(forged.status,403);assert.equal(store.users.size,0);
  let r=await call('/registro',{form:{name:'Test',email:'client@example.invalid',password:PW,confirmation:PW},origin:'https://untrusted.example.invalid'});
  assert.equal(r.status,403);assert.equal(store.users.size,0);
  r=await call('/registro',{form:{name:'Test',email:'client@example.invalid',password:PW,confirmation:'wrong'}});
  assert.equal(r.status,400);assert.equal(store.users.size,0);
  r=await call('/registro',{form:{name:'Test <script>',email:'CLIENT@example.invalid',password:PW,confirmation:PW},origin:'null'});
  assert.equal(r.status,200);assert.equal(store.users.size,1);
  assert.notEqual(store.users.get('client@example.invalid').password_hash,PW);
  r=await call('/registro',{form:{name:'Impostor',email:ADMIN,password:PW,confirmation:PW}});
  assert.equal(r.status,200);assert.equal(store.users.size,1);
  r=await call('/login',{form:{email:'client@example.invalid',password:'wrong'}});
  assert.equal(r.status,401);
  r=await call('/login',{form:{email:'client@example.invalid',password:PW},origin:null});
  assert.equal(r.status,303);const raw=r.headers.get('set-cookie');
  assert.match(raw,/HttpOnly/);assert.match(raw,/Secure/);assert.match(raw,/SameSite=Lax/);
  const ck=raw.split(';')[0];assert.ok(store.sessions.has(hashToken(ck.slice(ck.indexOf('=')+1))));
  r=await call('/cuenta',{cookie:ck});assert.equal(r.status,200);assert.ok(r.body.includes('Test &lt;script&gt;'));assert.ok(!r.body.includes('Test <script>'));
  assert.equal((await call('/admin',{cookie:ck})).status,403);
  const oldForm=await call('/login');
  const anonToken=oldForm.body.match(/name="_csrf" value="([A-Za-z0-9_-]{43})"/)[1];
  const badLogout=await call('/logout',{form:{_csrf:anonToken},cookie:ck,origin:null,csrf:false});
  assert.equal(badLogout.status,403);
  r=await call('/logout',{form:{},cookie:ck,origin:'null'});assert.equal(r.status,303);
  assert.equal((await call('/cuenta',{cookie:ck})).headers.get('location'),'/login');
  r=await call('/admin/activar',{form:{email:ADMIN,code:'wrong',password:PW,confirmation:PW}});
  assert.equal(r.status,403);
  r=await call('/admin/activar',{form:{email:ADMIN,code:SECRET,password:PW,confirmation:PW},origin:'null'});
  assert.equal(r.status,200);assert.equal(store.users.get(ADMIN).role,'admin');
  assert.equal((await call('/admin/activar')).status,404);
  assert.equal((await call('/admin/activar',{form:{email:ADMIN,code:SECRET,password:PW,confirmation:PW}})).status,404);
  r=await call('/login',{form:{email:ADMIN,password:PW}});assert.equal(r.status,303);
  r=await call('/admin',{cookie:r.headers.get('set-cookie').split(';')[0]});assert.equal(r.status,200);assert.ok(r.body.includes('client@example.invalid'));assert.ok(!r.body.includes(SECRET));assert.ok(!r.body.includes('scrypt-v1'));
  for(let n=0;n<8;n++)await call('/login',{form:{email:'unknown@example.invalid',password:'bad'}});
  assert.equal((await call('/login',{form:{email:'unknown@example.invalid',password:'bad'}})).status,429);
});
