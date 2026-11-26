// Central privada de câmeras autorizadas — Node.js 20+
const express = require('express');
const http = require('http');
const WebSocket = require('ws');
const Database = require('better-sqlite3');
const bcrypt = require('bcryptjs');
const crypto = require('crypto');
const cookie = require('cookie');
const path = require('path');

const PORT = Number(process.env.PORT || 8080);
const ADMIN_EMAIL = (process.env.ADMIN_EMAIL || '').trim().toLowerCase();
const ADMIN_PASSWORD_HASH = process.env.ADMIN_PASSWORD_HASH || '';
const SESSION_SECRET = process.env.SESSION_SECRET || '';
const APP_ORIGIN = process.env.APP_ORIGIN || '';
const MAX_CAMERAS = Math.min(10, Math.max(1, Number(process.env.MAX_CAMERAS || 10)));
const DB_PATH = process.env.DB_PATH || './data.sqlite';
const TURN_URL = process.env.TURN_URL || '';
const TURN_USERNAME = process.env.TURN_USERNAME || '';
const TURN_CREDENTIAL = process.env.TURN_CREDENTIAL || '';

if (!ADMIN_EMAIL || !ADMIN_PASSWORD_HASH || SESSION_SECRET.length < 32) {
  console.error('Configure ADMIN_EMAIL, ADMIN_PASSWORD_HASH e SESSION_SECRET (mínimo 32 caracteres).');
  process.exit(1);
}

const db = new Database(DB_PATH);
db.pragma('journal_mode = WAL');
db.exec(`
CREATE TABLE IF NOT EXISTS invites (
  token_hash TEXT PRIMARY KEY, label TEXT NOT NULL, created_at INTEGER NOT NULL,
  expires_at INTEGER NOT NULL, revoked INTEGER NOT NULL DEFAULT 0
);
`);
const app = express();
app.disable('x-powered-by');
app.set('trust proxy', 1);
app.use(express.json({limit:'20kb'}));
app.use((req,res,next) => {
  res.setHeader('X-Content-Type-Options','nosniff');
  res.setHeader('Referrer-Policy','no-referrer');
  res.setHeader('X-Frame-Options','DENY');
  res.setHeader('Permissions-Policy','camera=(self), microphone=()');
  res.setHeader('Cache-Control','no-store');
  next();
});
app.use(express.static(path.join(__dirname,'public'), {index:'index.html', etag:false}));

const sessions = new Map(); // sessões em memória: invalidadas ao reiniciar; para um único processo.
const activeCameras = new Map();
const viewers = new Set();
const attempts = new Map();

function hash(s){ return crypto.createHash('sha256').update(s).digest('hex'); }
function randomToken(){ return crypto.randomBytes(32).toString('base64url'); }
function safeEqual(a,b){ const aa=Buffer.from(a), bb=Buffer.from(b); return aa.length===bb.length && crypto.timingSafeEqual(aa,bb); }
function makeSession(){
  const token=randomToken(), expires=Date.now()+12*60*60*1000;
  sessions.set(hash(token), expires);
  return {token, expires};
}
function validSession(req){
  const raw=req.headers.cookie || '';
  const parsed=cookie.parse(raw);
  const token=parsed.admin_session || '';
  const exp=sessions.get(hash(token));
  return !!token && !!exp && exp>Date.now();
}
function requireAdmin(req,res,next){ if(!validSession(req)) return res.status(401).json({error:'Faça login novamente.'}); next(); }
function tooManyAttempts(key){
  const now=Date.now(), arr=(attempts.get(key)||[]).filter(t=>now-t<15*60*1000);
  if(arr.length>=8){attempts.set(key,arr);return true}
  arr.push(now);attempts.set(key,arr);return false;
}
function cookieOptions(){return {httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'strict',path:'/',maxAge:12*60*60*1000};}
app.get('/api/config',(req,res)=>res.json({maxCameras:MAX_CAMERAS,turnConfigured:!!(TURN_URL&&TURN_USERNAME&&TURN_CREDENTIAL)}));
app.post('/api/login', async (req,res)=>{
  const ip=req.ip || 'unknown';
  if(tooManyAttempts(ip)) return res.status(429).json({error:'Muitas tentativas. Aguarde 15 minutos.'});
  const email=String(req.body.email||'').trim().toLowerCase();
  const password=String(req.body.password||'');
  let ok=false;
  try{ok=email===ADMIN_EMAIL && await bcrypt.compare(password,ADMIN_PASSWORD_HASH)}catch{}
  if(!ok) return res.status(401).json({error:'E-mail ou senha incorretos.'});
  attempts.delete(ip);
  const s=makeSession();
  res.cookie('admin_session',s.token,cookieOptions());
  res.json({ok:true});
});
app.post('/api/logout',requireAdmin,(req,res)=>{
  const token=cookie.parse(req.headers.cookie||'').admin_session||'';
  sessions.delete(hash(token));res.clearCookie('admin_session',{httpOnly:true,secure:process.env.NODE_ENV==='production',sameSite:'strict',path:'/'});
  res.json({ok:true});
});
app.get('/api/me',requireAdmin,(req,res)=>res.json({email:ADMIN_EMAIL}));
app.get('/api/invites',requireAdmin,(req,res)=>{
  const rows=db.prepare('SELECT label,created_at,expires_at,revoked FROM invites ORDER BY created_at DESC').all();
  res.json({invites:rows,active:[...activeCameras.values()].map(c=>({id:c.id,label:c.label,connectedAt:c.connectedAt}))});
});
app.post('/api/invites',requireAdmin,(req,res)=>{
  const label=String(req.body.label||'Câmera').replace(/[<>]/g,'').trim().slice(0,48)||'Câmera';
  const hours=Math.min(168,Math.max(1,Number(req.body.hours||24)));
  const token=randomToken(), now=Date.now(), expires=now+hours*3600000;
  db.prepare('INSERT INTO invites(token_hash,label,created_at,expires_at,revoked) VALUES(?,?,?,?,0)').run(hash(token),label,now,expires);
  const base=APP_ORIGIN || `${req.protocol}://${req.get('host')}`;
  res.json({url:`${base}/camera.html#${token}`,expiresAt:expires});
});
app.post('/api/invites/revoke',requireAdmin,(req,res)=>{
  const label=String(req.body.label||'');
  db.prepare('UPDATE invites SET revoked=1 WHERE label=?').run(label);
  for(const [id,c] of activeCameras) if(c.label===label) c.ws.close(4001,'Convite revogado');
  res.json({ok:true});
});
app.get('/api/ice',requireAdmin,(req,res)=>res.json({iceServers:iceServers()}));

function iceServers(){
  const list=[{urls:['stun:stun.l.google.com:19302']}];
  if(TURN_URL&&TURN_USERNAME&&TURN_CREDENTIAL) list.push({urls:TURN_URL.split(',').map(x=>x.trim()),username:TURN_USERNAME,credential:TURN_CREDENTIAL});
  return list;
}
const server=http.createServer(app);
const wss=new WebSocket.Server({noServer:true,maxPayload:64*1024});
function getCookieSession(req){
  const token=cookie.parse(req.headers.cookie||'').admin_session||'';
  const exp=sessions.get(hash(token));
  return token&&exp&&exp>Date.now();
}
function getInvite(token){
  if(!token || token.length>200)return null;
  const row=db.prepare('SELECT * FROM invites WHERE token_hash=?').get(hash(token));
  return row && !row.revoked && row.expires_at>Date.now() ? row : null;
}
server.on('upgrade',(req,socket,head)=>{
  const pathname=new URL(req.url,'http://localhost').pathname;
  if(pathname!=='/ws'){socket.destroy();return}
  const url=new URL(req.url,'http://localhost');
  const role=url.searchParams.get('role');
  if(role==='viewer' && getCookieSession(req)){
    wss.handleUpgrade(req,socket,head,ws=>wss.emit('connection',ws,{role:'viewer'}));
  }else if(role==='camera' && getInvite(url.searchParams.get('invite'))){
    wss.handleUpgrade(req,socket,head,ws=>wss.emit('connection',ws,{role:'camera',invite:url.searchParams.get('invite')}));
  }else socket.destroy();
});
function send(ws,obj){if(ws.readyState===WebSocket.OPEN)ws.send(JSON.stringify(obj))}
function closeCamera(id){
  const c=activeCameras.get(id);if(!c)return;
  activeCameras.delete(id);
  for(const v of viewers)send(v,{type:'camera-left',id});
}
wss.on('connection',(ws,auth)=>{
  if(auth.role==='viewer'){
    viewers.add(ws);
    send(ws,{type:'hello',cameras:[...activeCameras.values()].map(c=>({id:c.id,label:c.label}))});
    ws.on('message',raw=>{
      let m;try{m=JSON.parse(raw)}catch{return}
      if(m.type==='watch' && typeof m.id==='string'){
        const cam=activeCameras.get(m.id);if(cam)send(cam.ws,{type:'watch',viewerId:viewerId(ws)});
      }else if(m.type==='signal' && typeof m.to==='string' && m.data && ['offer','answer','candidate'].includes(m.data.type)){
        const cam=activeCameras.get(m.to);if(cam)send(cam.ws,{type:'signal',from:'admin',data:m.data});
      }
    });
    ws.on('close',()=>viewers.delete(ws));
    return;
  }
  const invite=getInvite(auth.invite);
  if(!invite){ws.close(4003,'Convite inválido ou expirado');return}
  if(activeCameras.size>=MAX_CAMERAS){ws.close(4004,'Limite de câmeras atingido');return}
  const id=crypto.randomUUID();
  const entry={id,label:invite.label,ws,connectedAt:Date.now()};
  activeCameras.set(id,entry);
  send(ws,{type:'hello',id,label:invite.label,iceServers:iceServers()});
  for(const v of viewers)send(v,{type:'camera-joined',id,label:invite.label});
  ws.on('message',raw=>{
    let m;try{m=JSON.parse(raw)}catch{return}
    if(m.type==='signal' && m.data && ['offer','answer','candidate'].includes(m.data.type)){
      for(const v of viewers)send(v,{type:'signal',from:id,data:m.data});
    }
    if(m.type==='heartbeat')send(ws,{type:'heartbeat-ok'});
  });
  ws.on('close',()=>closeCamera(id));
});
function viewerId(ws){return 'admin'}
server.listen(PORT,()=>console.log(`Central de câmeras ativa na porta ${PORT}`));
