const {randomUUID}=require('node:crypto');
const SERVICES=['Lavado con línea y normal','Secado','Plancha','Cirugía capilar','Cortes básicos','Color de pelo','Keratina','Célula madre capilar','Botox capilar','Highlights','Balayage','Cejas','Pestañas'];
const DAYS=['Domingo','Lunes','Martes','Miércoles','Jueves','Viernes','Sábado'];
const ROUTES=['/citas','/admin/citas','/admin/horarios','/admin/servicios','/admin/depositos'];
const STATUS={pending:'Pendiente',confirmed:'Confirmada',cancelled:'Cancelada'};
function fail(message,status=400){throw Object.assign(new Error(message),{status});}
function minute(value){
  if(typeof value!=='string'||!/^([01]\d|2[0-3]):[0-5]\d$/.test(value))fail('Selecciona una hora válida.');
  const [h,m]=value.split(':').map(Number);return h*60+m;
}
function localNow(now=new Date()){
  const parts=new Intl.DateTimeFormat('en-CA',{timeZone:'America/Santo_Domingo',year:'numeric',month:'2-digit',day:'2-digit',hour:'2-digit',minute:'2-digit',hourCycle:'h23'}).formatToParts(now);
  const p=Object.fromEntries(parts.map(x=>[x.type,x.value]));
  return {date:p.year+'-'+p.month+'-'+p.day,minute:Number(p.hour)*60+Number(p.minute)};
}
function checkDate(date,now=new Date()){
  if(typeof date!=='string'||!/^\d{4}-\d{2}-\d{2}$/.test(date))fail('Selecciona una fecha válida.');
  const d=new Date(date+'T00:00:00Z');
  if(!Number.isFinite(+d)||d.toISOString().slice(0,10)!==date)fail('Selecciona una fecha válida.');
  const today=localNow(now).date;
  if(date<today||+d>+new Date(today+'T00:00:00Z')+180*86400000)fail('Selecciona una fecha entre hoy y los próximos 180 días.');
  return d.getUTCDay();
}
function checkSlot(date,start,duration,hours,now=new Date()){
  const day=checkDate(date,now), t=localNow(now);
  const h=hours.find(x=>Number(x.day)===day);
  if(!Number.isInteger(start)||!Number.isInteger(duration)||duration<15||duration>480)fail('El servicio aún no tiene duración configurada.');
  if(date===t.date&&start<=t.minute)fail('Selecciona una hora futura.');
  if(!h||!h.is_open||start<Number(h.opens)||start+duration>Number(h.closes))fail('La cita debe estar dentro del horario disponible del salón.');
}
function serviceForm(f){
  const id=Number(f.id), duration=f.duration===''?null:Number(f.duration);
  if(!Number.isInteger(id)||id<1||id>SERVICES.length)fail('Servicio inválido.');
  if(duration!==null&&(!Number.isInteger(duration)||duration<15||duration>480))fail('La duración debe ser de 15 a 480 minutos.');
  if(typeof f.price!=='string'||(f.price!==''&&!/^\d{1,6}(\.\d{1,2})?$/.test(f.price)))fail('Escribe un precio válido en pesos dominicanos.');
  return {id,duration,price:f.price===''?null:f.price};
}
function hoursForm(f){
  return DAYS.map((_,day)=>{
    const is_open=f['open'+day]==='on';
    const opens=is_open?minute(f['from'+day]):null;
    const closes=is_open?minute(f['to'+day]):null;
    if(is_open&&closes<=opens)fail('La hora de cierre debe ser posterior a la de apertura.');
    return {day,is_open,opens,closes};
  });
}
// Store amounts as exact decimal strings in PostgreSQL and compare integer cents.
function cents(v){
  if(typeof v!=='string'||!/^\d{1,6}(\.\d{1,2})?$/.test(v))fail('Escribe un monto válido en pesos dominicanos.');
  const [w,d='']=v.split('.');return Number(w)*100+Number(d.padEnd(2,'0'));
}
const decimal=n=>(n/100).toFixed(2);
function depositForm(f){
  const enabled=f.enabled==='on';
  const minimum=f.minimum===''?null:decimal(cents(f.minimum));
  if(enabled&&(minimum===null||cents(minimum)<=0))fail('Configura un depósito mínimo mayor que cero.');
  return {enabled,minimum:minimum!==null&&cents(minimum)>0?minimum:null};
}
function depositFor(policy,service){
  if(!policy.enabled)return '0.00';
  const minimum=cents(String(policy.minimum));
  // Never require an advance higher than the published service price.
  return decimal(service.price==null?minimum:Math.min(minimum,cents(String(service.price))));
}
function depositPending(a){return Number(a.deposit_due)>0&&!a.deposit_waived&&a.deposit_received==null;}
function checkDeposit(a){if(depositPending(a))fail('Primero verifica el depósito recibido o exonera este depósito.',409);}
function validateDepositRecord(a,f){
  if(a.status!=='pending'||!depositPending(a))fail('El depósito de esta cita ya no está pendiente.',409);
  if(f.action==='waive')return {waived:true,received:null};
  if(f.action!=='receive')fail('Acción inválida.');
  const amount=cents(f.received);
  if(amount<cents(String(a.deposit_due)))fail('El monto recibido debe cubrir el depósito mínimo de la cita.');
  return {waived:false,received:decimal(amount)};
}
function createAppointmentStore(pool){
  async function transaction(fn){
    const c=await pool.connect();
    try{await c.query('BEGIN');await c.query('SELECT pg_advisory_xact_lock(50712027)');const result=await fn(c);await c.query('COMMIT');return result;}
    catch(e){await c.query('ROLLBACK').catch(()=>{});throw e;}finally{c.release();}
  }
  async function hours(c=pool){return (await c.query('SELECT day,is_open,opens,closes FROM dc_weekly_hours ORDER BY day')).rows;}
  async function services(c=pool){return (await c.query('SELECT id,name,duration,price FROM dc_services ORDER BY id')).rows;}
  async function getDepositPolicy(c=pool){
    const r=await c.query('SELECT enabled,minimum FROM dc_deposit_settings WHERE id=1');
    if(!r.rows[0])throw Error('Deposit settings not initialized');
    return r.rows[0];
  }
  async function occupied(c,date,start,duration){
    const r=await c.query("SELECT 1 FROM dc_appointments WHERE appointment_date=$1::date AND status='confirmed' AND start_min<$2 AND start_min+duration>$3 LIMIT 1",[date,start+duration,start]);
    if(r.rowCount)fail('Ese horario ya está reservado. Selecciona otra hora.',409);
  }
  return {
    async migrate(c){
      await c.query(`CREATE TABLE IF NOT EXISTS dc_services (
        id INTEGER PRIMARY KEY,name TEXT NOT NULL,duration INTEGER CHECK(duration BETWEEN 15 AND 480),
        price NUMERIC(8,2) CHECK(price>=0)
      );
      CREATE TABLE IF NOT EXISTS dc_weekly_hours (
        day INTEGER PRIMARY KEY CHECK(day BETWEEN 0 AND 6),is_open BOOLEAN NOT NULL DEFAULT false,
        opens INTEGER,closes INTEGER,
        CHECK ((NOT is_open AND opens IS NULL AND closes IS NULL) OR (is_open AND opens>=0 AND closes<=1439 AND opens<closes))
      );
      CREATE TABLE IF NOT EXISTS dc_appointments (
        id UUID PRIMARY KEY,user_id UUID NOT NULL REFERENCES dc_users(id),
        service_id INTEGER NOT NULL REFERENCES dc_services(id),appointment_date DATE NOT NULL,
        start_min INTEGER NOT NULL CHECK(start_min BETWEEN 0 AND 1439),
        duration INTEGER NOT NULL CHECK(duration BETWEEN 15 AND 480),
        price NUMERIC(8,2),status TEXT NOT NULL DEFAULT 'pending' CHECK(status IN ('pending','confirmed','cancelled')),
        created_at TIMESTAMPTZ NOT NULL DEFAULT now(),CHECK(start_min+duration<=1440)
      );
      CREATE INDEX IF NOT EXISTS dc_appts_date ON dc_appointments(appointment_date,start_min);
      CREATE INDEX IF NOT EXISTS dc_appts_user ON dc_appointments(user_id,appointment_date);
      CREATE TABLE IF NOT EXISTS dc_deposit_settings (
        id INTEGER PRIMARY KEY CHECK(id=1), enabled BOOLEAN NOT NULL DEFAULT false,
        minimum NUMERIC(8,2) CHECK(minimum>0),
        CHECK(NOT enabled OR minimum IS NOT NULL)
      );
      ALTER TABLE dc_appointments ADD COLUMN IF NOT EXISTS deposit_due NUMERIC(8,2) NOT NULL DEFAULT 0 CHECK(deposit_due>=0);
      ALTER TABLE dc_appointments ADD COLUMN IF NOT EXISTS deposit_received NUMERIC(8,2) CHECK(deposit_received>=0);
      ALTER TABLE dc_appointments ADD COLUMN IF NOT EXISTS deposit_waived BOOLEAN NOT NULL DEFAULT false;
      ALTER TABLE dc_appointments ADD COLUMN IF NOT EXISTS deposit_resolved_at TIMESTAMPTZ;
      ALTER TABLE dc_appointments ADD COLUMN IF NOT EXISTS deposit_resolved_by UUID REFERENCES dc_users(id);
      INSERT INTO dc_deposit_settings(id) VALUES(1) ON CONFLICT DO NOTHING;`);
      for(let i=0;i<SERVICES.length;i++)await c.query('INSERT INTO dc_services(id,name) VALUES($1,$2) ON CONFLICT DO NOTHING',[i+1,SERVICES[i]]);
      for(let i=0;i<7;i++)await c.query('INSERT INTO dc_weekly_hours(day) VALUES($1) ON CONFLICT DO NOTHING',[i]);
    },
    hours,services,getDepositPolicy,
    async saveDepositPolicy(p){
      await transaction(c=>c.query('UPDATE dc_deposit_settings SET enabled=$1,minimum=$2 WHERE id=1',[p.enabled,p.minimum]));
    },
    async recordDeposit(user,f){
      if(user.role!=='admin')fail('No tienes permiso.',403);
      if(!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(f.id||''))fail('Cita inválida.');
      return transaction(async c=>{
        const a=(await c.query('SELECT * FROM dc_appointments WHERE id=$1',[f.id])).rows[0];
        if(!a)fail('Cita no encontrada.',404);
        const record=validateDepositRecord(a,f);
        await c.query('UPDATE dc_appointments SET deposit_received=$2,deposit_waived=$3,deposit_resolved_at=now(),deposit_resolved_by=$4 WHERE id=$1',[a.id,record.received,record.waived,user.id]);
      });
    },
    async saveService(s){await transaction(c=>c.query('UPDATE dc_services SET duration=$2,price=$3 WHERE id=$1',[s.id,s.duration,s.price]));},
    async saveHours(rows){await transaction(async c=>{for(const h of rows)await c.query('UPDATE dc_weekly_hours SET is_open=$2,opens=$3,closes=$4 WHERE day=$1',[h.day,h.is_open,h.opens,h.closes]);});},
    async list(user){
      const admin=user.role==='admin';
      return (await pool.query(`SELECT a.id,a.appointment_date::text AS date,a.start_min,a.duration,a.price,a.status,a.deposit_due,a.deposit_received,a.deposit_waived,s.name AS service,u.name AS client,u.email
        FROM dc_appointments a JOIN dc_services s ON s.id=a.service_id JOIN dc_users u ON u.id=a.user_id
        ${admin?'':'WHERE a.user_id=$1'} ORDER BY a.appointment_date DESC,a.start_min DESC LIMIT 200`,admin?[]:[user.id])).rows;
    },
    async book(user,f){
      const id=Number(f.service),start=minute(f.time),date=f.date;
      if(!Number.isInteger(id)||id<1||id>SERVICES.length)fail('Selecciona un servicio válido.');
      return transaction(async c=>{
        const s=(await services(c)).find(x=>x.id===id);
        if(!s||s.duration===null)fail('Este servicio aún no tiene duración configurada.');
        checkSlot(date,start,s.duration,await hours(c));
        await occupied(c,date,start,s.duration);
        const r=await c.query("SELECT count(*)::int AS n FROM dc_appointments WHERE user_id=$1 AND status='pending'",[user.id]);
        if(r.rows[0].n>=5)fail('Tienes cinco solicitudes pendientes. Espera la respuesta del salón.');
        const duplicate=await c.query("SELECT 1 FROM dc_appointments WHERE user_id=$1 AND appointment_date=$2::date AND start_min=$3 AND service_id=$4 AND status='pending'",[user.id,date,start,id]);
        if(duplicate.rowCount)fail('Ya solicitaste esa cita.');
        const policy=await getDepositPolicy(c), deposit=depositFor(policy,s);
        // If the amount changed after opening the booking form, require a fresh review.
        if((Number(deposit)>0||f['deposit_'+id]!==undefined)&&f['deposit_'+id]!==deposit)
          fail('El depósito ha cambiado. Vuelve al formulario para revisar el monto antes de solicitar la cita.',409);
        await c.query("INSERT INTO dc_appointments(id,user_id,service_id,appointment_date,start_min,duration,price,deposit_due) VALUES($1,$2,$3,$4::date,$5,$6,$7,$8)",[randomUUID(),user.id,id,date,start,s.duration,s.price,deposit]);
      });
    },
    async change(user,f){
      if(!/^[0-9a-f]{8}-(?:[0-9a-f]{4}-){3}[0-9a-f]{12}$/i.test(f.id||'')||!['confirmed','cancelled'].includes(f.status))fail('Solicitud inválida.');
      if(user.role!=='admin'&&f.status!=='cancelled')fail('No tienes permiso.',403);
      return transaction(async c=>{
        const a=(await c.query('SELECT *,appointment_date::text AS date FROM dc_appointments WHERE id=$1',[f.id])).rows[0];
        if(!a||(user.role!=='admin'&&a.user_id!==user.id))fail('Cita no encontrada.',404);
        if(a.status==='cancelled'||a.status===f.status)fail('La cita ya tiene ese estado.');
        if(f.status==='confirmed'){
          if(a.status!=='pending')fail('Solo se pueden confirmar solicitudes pendientes.');
          checkDeposit(a);
          checkSlot(a.date,a.start_min,a.duration,await hours(c));await occupied(c,a.date,a.start_min,a.duration);
        }
        await c.query('UPDATE dc_appointments SET status=$2 WHERE id=$1',[a.id,f.status]);
      });
    }
  };
}
const hhmm=m=>String(Math.floor(m/60)).padStart(2,'0')+':'+String(m%60).padStart(2,'0');
const money=p=>p==null?'Precio por confirmar':'RD$ '+Number(p).toLocaleString('es-DO',{minimumFractionDigits:2,maximumFractionDigits:2});
async function appointmentRoute({path,method,user,f,store,document,escapeHtml:e,notice,respond,redirect,rate}){
  if(!user)return redirect('/login');
  const admin=user.role==='admin';
  if(path.startsWith('/admin/')&&!admin)fail('No tienes permiso para acceder a esta sección.',403);
  if(path==='/citas'&&admin)return redirect('/admin/citas');
  const back='<p><a href="/cuenta">Volver a mi cuenta</a></p>';
  const show=(title,html)=>respond(200,document(title,'<h1>'+title+'</h1>'+html+back));
  if(method==='POST'){
    await rate();
    if(path==='/admin/depositos')await store.saveDepositPolicy(depositForm(f));
    else if(path==='/admin/servicios')await store.saveService(serviceForm(f));
    else if(path==='/admin/horarios')await store.saveHours(hoursForm(f));
    else if(path==='/admin/citas'&&['receive','waive'].includes(f.action))await store.recordDeposit(user,f);
    else if(path==='/admin/citas')await store.change(user,f);
    else if(f.action==='cancel')await store.change(user,f);
    else if(f.action==='book')await store.book(user,f);
    else fail('Solicitud inválida.');
    return redirect(path);
  }
  if(path==='/admin/depositos'){
    const p=await store.getDepositPolicy();
    return show('Depósito para citas','<p>Estado: <strong>'+(p.enabled?'Obligatorio':'Desactivado')+'</strong></p><form action="/admin/depositos" method="post"><label style="display:flex;align-items:center"><input style="width:auto" type="checkbox" name="enabled" '+(p.enabled?'checked':'')+'> Exigir depósito para confirmar citas</label><label>Depósito mínimo (RD$)<input type="number" name="minimum" min="0.01" max="999999.99" step="0.01" value="'+e(p.minimum??'')+'"></label><button>Guardar configuración</button></form><p class="note">Se aplica a las nuevas solicitudes. Si el precio publicado del servicio es menor, solo se exigirá hasta ese precio. Puedes exonerar una cita individual desde Administración de citas.</p><p class="note">Por ahora, los depósitos se coordinan con el salón y tú registras únicamente los pagos que hayas comprobado. No hay cobro automático, verificación bancaria ni reembolsos automáticos.</p><p><a href="/admin/citas">Administrar citas</a></p>');
  }
  if(path==='/admin/servicios'){
    return show('Servicios y precios','<p>Configura los 13 servicios. Deja el precio vacío si se confirma por consulta y la duración vacía para no aceptar solicitudes en línea.</p>'+ (await store.services()).map(s=>'<div class="row"><h2>'+e(s.name)+'</h2><form method="post" action="/admin/servicios"><input type="hidden" name="id" value="'+s.id+'"><label>Precio (RD$)<input name="price" type="number" min="0" max="999999.99" step="0.01" value="'+e(s.price??'')+'"></label><label>Duración (minutos)<input type="number" name="duration" min="15" max="480" value="'+e(s.duration??'')+'"></label><button>Guardar servicio</button></form></div>').join(''));
  }
  if(path==='/admin/horarios'){
    return show('Horario del salón','<p>Activa los días de atención y ajusta las horas. Las citas existentes no se eliminan al cambiar el horario.</p><form method="post" action="/admin/horarios">'+(await store.hours()).map(h=>'<div class="row"><h2>'+DAYS[h.day]+'</h2><label style="display:flex;align-items:center"><input style="width:auto" type="checkbox" name="open'+h.day+'" '+(h.is_open?'checked':'')+'> Abierto</label><label>Entrada<input type="time" name="from'+h.day+'" value="'+(h.opens==null?'':hhmm(h.opens))+'"></label><label>Salida<input type="time" name="to'+h.day+'" value="'+(h.closes==null?'':hhmm(h.closes))+'"></label></div>').join('')+'<button>Guardar horario</button></form>');
  }
  const rows=await store.list(user);
  const button=(a,status,label)=>'<form method="post" action="'+path+'" style="margin-top:10px"><input type="hidden" name="id" value="'+e(a.id)+'"><input type="hidden" name="status" value="'+status+'"><input type="hidden" name="action" value="cancel"><button class="'+(status==='cancelled'?'secondary':'')+'">'+label+'</button></form>';
  function depositDetails(a){
    if(!Number(a.deposit_due))return '<p class="note">Sin depósito obligatorio.</p>';
    const pending=depositPending(a);
    const state=a.deposit_waived?'Exonerado':pending?'Pendiente de verificar':'Recibido: '+money(a.deposit_received);
    let html='<p>Depósito mínimo: <strong>'+e(money(a.deposit_due))+'</strong><br>'+e(state)+'</p>';
    if(a.status==='cancelled')return html+(a.deposit_received!=null?'<p class="note">El registro del pago se conserva. La devolución debe coordinarse con el salón.</p>':'');
    if(admin&&a.status==='pending'&&pending){
      html+='<form action="/admin/citas" method="post"><input type="hidden" name="id" value="'+e(a.id)+'"><input type="hidden" name="action" value="receive"><label>Monto realmente recibido (RD$)<input type="number" name="received" min="'+e(a.deposit_due)+'" max="999999.99" step="0.01" required></label><p class="note">Comprueba que el dinero llegó antes de registrar el pago.</p><button>Registrar depósito recibido</button></form><form action="/admin/citas" method="post" style="margin-top:10px"><input type="hidden" name="id" value="'+e(a.id)+'"><input type="hidden" name="action" value="waive"><button class="secondary">Exonerar depósito de esta cita</button></form>';
    }else if(!admin&&pending){
      const message='Hola, quiero confirmar disponibilidad y recibir las instrucciones de depósito para mi cita '+a.id.slice(0,8)+'.';
      html+='<p class="note">Antes de transferir, consulta la disponibilidad y las instrucciones de pago con el salón. La cita no está reservada hasta su confirmación.</p><a class="btn secondary" href="https://wa.me/18298569111?text='+e(encodeURIComponent(message))+'">Consultar depósito por WhatsApp</a>';
    }
    return html;
  }
  const list=rows.length?rows.map(a=>'<div class="row"><strong>'+e(a.service)+'</strong><p>Referencia: '+e(a.id.slice(0,8))+'<br>'+e(a.date)+' · '+hhmm(a.start_min)+' · '+a.duration+' min<br>'+e(money(a.price))+'<br><strong>'+STATUS[a.status]+'</strong>'+(admin?'<br>'+e(a.client)+'<br><span class="note">'+e(a.email)+'</span>':'')+'</p>'+depositDetails(a)+(admin&&a.status==='pending'&&!depositPending(a)?button(a,'confirmed','Confirmar cita'):'')+(a.status!=='cancelled'?button(a,'cancelled','Cancelar cita'):'')+'</div>').join(''):'<p>No hay citas registradas en la aplicación.</p>';
  if(admin)return show('Administrar citas','<p>Confirma o cancela las solicitudes. No se permite confirmar horarios que se superponen ni citas con depósito obligatorio pendiente.</p><p><a href="/admin/horarios">Horario del salón</a> · <a href="/admin/servicios">Servicios y precios</a> · <a href="/admin/depositos">Configurar depósito</a></p>'+list);
  const ss=(await store.services()).filter(s=>s.duration!==null), hs=(await store.hours()).filter(h=>h.is_open), policy=await store.getDepositPolicy();
  const depositNote=policy.enabled?'<div class="message"><strong>Depósito para confirmar citas</strong><p>Mínimo habitual: '+e(money(policy.minimum))+'. El monto correspondiente se muestra junto a cada servicio. Coordina el pago con el salón después de solicitar tu cita; no transfieras hasta verificar disponibilidad.</p></div>':'<p class="note">No se exige depósito para solicitar una cita.</p>';
  const form=ss.length&&hs.length?depositNote+'<p class="note">Horarios: '+hs.map(h=>DAYS[h.day]+' '+hhmm(h.opens)+'–'+hhmm(h.closes)).join('; ')+'</p><form method="post" action="/citas"><input type="hidden" name="action" value="book">'+ss.map(s=>'<input type="hidden" name="deposit_'+s.id+'" value="'+e(depositFor(policy,s))+'">').join('')+'<label>Servicio<select style="font:inherit;width:100%;padding:12px;border:1px solid #d8a5b7;border-radius:11px" name="service" required>'+ss.map(s=>'<option value="'+s.id+'">'+e(s.name+' · '+money(s.price)+' · '+s.duration+' min'+(policy.enabled?' · Depósito: '+money(depositFor(policy,s)):''))+'</option>').join('')+'</select></label><label>Fecha<input type="date" name="date" min="'+localNow().date+'" required></label><label>Hora de República Dominicana<input type="time" name="time" required></label><button>Solicitar cita</button></form><p class="note">La solicitud queda pendiente hasta que el salón confirme disponibilidad y valide el depósito cuando se exija. Consulta el estado aquí.</p>':'<p>El salón todavía está configurando su horario y duración de servicios. Por ahora puedes consultar disponibilidad por WhatsApp desde la página principal.</p>';
  return show('Mis citas',form+'<h2>Historial de citas</h2>'+list);
}
module.exports={SERVICES,ROUTES,createAppointmentStore,appointmentRoute,checkSlot,checkDate,localNow,minute,serviceForm,hoursForm,depositForm,depositFor,depositPending,checkDeposit,validateDepositRecord};
