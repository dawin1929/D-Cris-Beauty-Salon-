const test=require('node:test');
const assert=require('node:assert/strict');
const http=require('node:http');
const {once}=require('node:events');
const {createHandler,hashToken}=require('./account.cjs');
const {SERVICES,checkSlot,checkDate,serviceForm,hoursForm,localNow,createAppointmentStore}=require('./appointments.cjs');
test('13 services and settings validation',()=>{
  assert.equal(SERVICES.length,13);
  assert.ok(SERVICES.includes('Color de pelo'));assert.ok(!SERVICES.some(s=>/uñas/i.test(s)));
  assert.deepEqual(serviceForm({id:'6',duration:'90',price:'1200.50'}),{id:6,duration:90,price:'1200.50'});
  assert.deepEqual(serviceForm({id:'6',duration:'',price:''}),{id:6,duration:null,price:null});
  assert.throws(()=>serviceForm({id:'6',duration:'0',price:'12'}));
  assert.throws(()=>serviceForm({id:'6',duration:'30',price:'-1'}));
  assert.equal(hoursForm({}).every(h=>!h.is_open),true);
  assert.throws(()=>hoursForm({open1:'on',from1:'18:00',to1:'09:00'}));
});
test('Dominican timezone, valid dates, opening hours and duration',()=>{
  const now=new Date('2026-12-22T02:00:00Z');
  assert.deepEqual(localNow(now),{date:'2026-12-21',minute:1320});
  const hours=[{day:2,is_open:true,opens:540,closes:1020}];
  assert.doesNotThrow(()=>checkSlot('2026-12-22',540,60,hours,now));
  assert.throws(()=>checkSlot('2026-12-22',1000,60,hours,now));
  assert.throws(()=>checkSlot('2026-12-23',540,60,hours,now));
  assert.throws(()=>checkDate('2027-02-30',now));
  assert.throws(()=>checkDate('2026-12-20',now));
});
test('booking is blocked by occupied confirmed slot and rolled back',async()=>{
  const queryLog=[];
  const now=localNow().date;
  const tomorrow=new Date(new Date(now+'T00:00:00Z').getTime()+86400000).toISOString().slice(0,10);
  const day=new Date(tomorrow+'T00:00:00Z').getUTCDay();
  const client={release(){},async query(sql,args){
    queryLog.push(sql);
    if(sql.startsWith('SELECT id,name'))return {rows:[{id:6,duration:60,price:'500'}]};
    if(sql.startsWith('SELECT day'))return {rows:[{day,is_open:true,opens:540,closes:1020}]};
    if(sql.includes("status='confirmed'"))return {rowCount:1,rows:[{}]};
    return {rowCount:0,rows:[]};
  }};
  const store=createAppointmentStore({connect:async()=>client});
  await assert.rejects(store.book({id:'test'}, {service:'6',date:tomorrow,time:'10:00'}),/ya está reservado/);
  assert.ok(queryLog.some(q=>q.includes('pg_advisory_xact_lock')));
  assert.ok(queryLog.includes('ROLLBACK'));assert.ok(!queryLog.includes('COMMIT'));
  assert.ok(!queryLog.some(q=>q.startsWith('INSERT INTO dc_appointments')));
});
test('HTTP routes enforce customer/admin roles and signed CSRF',async t=>{
  const adminToken='a'.repeat(43),clientToken='b'.repeat(43);
  const admin={id:'admin',role:'admin',name:'Admin',email:'admin@example.invalid'};
  const customer={id:'customer',role:'client',name:'Customer',email:'customer@example.invalid'};
  const writes=[];
  const store={ready:async()=>{},clean:async()=>{},rate:async()=>true,clients:async()=>[],session:async token=>token===hashToken(adminToken)?admin:token===hashToken(clientToken)?customer:null,
    appointments:{services:async()=>SERVICES.map((name,i)=>({name,id:i+1,duration:30,price:null})),hours:async()=>Array.from({length:7},(_,day)=>({day,is_open:true,opens:540,closes:1020})),list:async()=>[],saveService:async s=>writes.push(s),book:async(u,f)=>writes.push({id:u.id,service:f.service})}};
  const server=http.createServer(createHandler(store));server.listen(0,'127.0.0.1');await once(server,'listening');t.after(()=>server.close());
  let csrfCookie='';
  async function req(path,token,form){
    const hdr={Cookie:[csrfCookie,token&&'__Host-dcris_session='+token].filter(Boolean).join('; ')};
    if(form)hdr['Content-Type']='application/x-www-form-urlencoded';
    const r=await fetch('http://127.0.0.1:'+server.address().port+path,{headers:hdr,redirect:'manual',method:form?'POST':'GET',body:form?new URLSearchParams(form):undefined});
    for(const cookie of r.headers.getSetCookie())if(cookie.startsWith('__Host-dcris_csrf='))csrfCookie=cookie.split(';')[0];
    return {status:r.status,location:r.headers.get('location'),body:await r.text()};
  }
  const csrf=r=>r.body.match(/name="_csrf" value="([^"]+)"/)?.[1];
  assert.equal((await req('/admin/citas')).location,'/login');
  assert.equal((await req('/admin/servicios',clientToken)).status,403);
  const own=await req('/citas',clientToken);assert.equal(own.status,200);assert.match(own.body,/Mis citas/);
  assert.equal((await req('/admin/servicios',clientToken,{_csrf:csrf(own),id:'1',duration:'30',price:'100'})).status,403);
  assert.equal((await req('/citas',clientToken,{action:'book',service:'6'})).status,403);
  assert.equal((await req('/citas',clientToken,{_csrf:csrf(own),action:'book',service:'6'})).status,303);
  const settings=await req('/admin/servicios',adminToken);
  assert.equal(settings.status,200);assert.match(settings.body,/Color de pelo/);assert.match(settings.body,/Pestañas/);
  assert.equal((await req('/admin/servicios',adminToken,{_csrf:csrf(settings),id:'6',duration:'90',price:'1200'})).status,303);
  assert.deepEqual(writes,[{id:'customer',service:'6'},{id:6,duration:90,price:'1200'}]);
});
