import {createServer} from 'node:http';
import {DatabaseSync} from 'node:sqlite';
import {randomBytes,scrypt,timingSafeEqual,createHash} from 'node:crypto';
import {promisify} from 'node:util';
import {fileURLToPath} from 'node:url';
import {resolve} from 'node:path';

const derive=promisify(scrypt), digest=s=>createHash('sha256').update(s).digest('hex');
class BadRequest extends Error {}
async function body(req){
  const chunks=[];let bytes=0;
  for await(const chunk of req){bytes+=chunk.length;if(bytes<=8192)chunks.push(chunk);}
  if(bytes>8192)throw new BadRequest('Request too large');
  try{const data=JSON.parse(Buffer.concat(chunks).toString('utf8'));if(!data||typeof data!=='object'||Array.isArray(data))throw Error();return data;}catch{throw new BadRequest('Invalid JSON object');}
}
function credentials(data){
  const email=typeof data.email==='string'?data.email.trim().toLowerCase():'', password=data.password;
  if(email.length>254||!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)||typeof password!=='string'||password.length<12||password.length>128)throw new BadRequest('Valid email and password of 12–128 characters required');
  return {email,password};
}
export function createApp(path=':memory:'){
  const db=new DatabaseSync(path);
  db.exec('PRAGMA foreign_keys=ON; CREATE TABLE IF NOT EXISTS users(id INTEGER PRIMARY KEY,email TEXT UNIQUE NOT NULL,salt TEXT NOT NULL,hash TEXT NOT NULL); CREATE TABLE IF NOT EXISTS sessions(token TEXT PRIMARY KEY,user_id INTEGER REFERENCES users(id),expires INTEGER NOT NULL); CREATE TABLE IF NOT EXISTS notes(id INTEGER PRIMARY KEY,user_id INTEGER REFERENCES users(id),text TEXT NOT NULL)');
  const attempts=new Map();
  function allowed(ip){const now=Date.now();for(const [key,entry] of attempts)if(entry.until<=now)attempts.delete(key);const entry=attempts.get(ip)||{count:0,until:now+60000};if(!attempts.has(ip)&&attempts.size>=10000)return false;entry.count++;attempts.set(ip,entry);return entry.count<=10;}
  const server=createServer({requestTimeout:15000,headersTimeout:10000},async(req,res)=>{
    const send=(status,data)=>{res.writeHead(status,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store','X-Content-Type-Options':'nosniff'});res.end(JSON.stringify(data));};
    try{
      if(!/^(?:localhost|127\.0\.0\.1|\[::1\])(?::\d{1,5})?$/i.test(req.headers.host||''))return send(403,{error:'Local host required'});
      const route=new URL(req.url,'http://localhost').pathname;
      if(['POST','DELETE'].includes(req.method)&&req.headers['sec-fetch-site']==='cross-site')return send(403,{error:'Cross-site request rejected'});
      if(req.method==='POST'&&route!=='/auth/logout'&&!/^application\/json(?:\s*;|$)/i.test(req.headers['content-type']||''))return send(415,{error:'Expected application/json'});
      if(req.method==='GET'&&route==='/health')return send(200,{status:'ok'});
      if(req.method==='POST'&&['/auth/register','/auth/login'].includes(route)){
        if(!allowed(req.socket.remoteAddress)){res.setHeader('Retry-After','60');return send(429,{error:'Too many attempts'});}
        const {email,password}=credentials(await body(req));
        if(route.endsWith('register')){
          const salt=randomBytes(16).toString('hex'),hash=(await derive(password,salt,64)).toString('hex');
          const result=db.prepare('INSERT INTO users(email,salt,hash) VALUES(?,?,?) ON CONFLICT(email) DO NOTHING').run(email,salt,hash);
          if(!result.changes)return send(409,{error:'Account already exists'});
          return send(201,{created:true});
        }
        const user=db.prepare('SELECT * FROM users WHERE email=?').get(email);
        const computed=await derive(password,user?.salt||'00000000000000000000000000000000',64);
        if(!user||!timingSafeEqual(computed,Buffer.from(user.hash,'hex')))return send(401,{error:'Invalid credentials'});
        const token=randomBytes(32).toString('hex'),expires=Date.now()+3600000;
        db.prepare('DELETE FROM sessions WHERE expires<=?').run(Date.now());
        db.prepare('INSERT INTO sessions(token,user_id,expires) VALUES(?,?,?)').run(digest(token),user.id,expires);
        return send(200,{token,expires_at:new Date(expires).toISOString()});
      }
      const bearer=req.headers.authorization?.match(/^Bearer ([a-f0-9]{64})$/), hashed=bearer?digest(bearer[1]):null;
      const session=hashed&&db.prepare('SELECT user_id FROM sessions WHERE token=? AND expires>?').get(hashed,Date.now());
      if(!session){res.setHeader('WWW-Authenticate','Bearer');return send(401,{error:'Authentication required'});}
      const user=session.user_id;
      if(route==='/auth/logout'&&req.method==='POST'){db.prepare('DELETE FROM sessions WHERE token=?').run(hashed);return send(200,{revoked:true});}
      if(route==='/api/notes'){
        if(req.method==='GET')return send(200,db.prepare('SELECT id,text FROM notes WHERE user_id=? ORDER BY id DESC LIMIT 100').all(user));
        if(req.method==='POST'){const data=await body(req);if(typeof data.text!=='string'||!data.text.trim()||data.text.length>2000)throw new BadRequest('Text must be 1–2000 characters');const result=db.prepare('INSERT INTO notes(user_id,text) VALUES(?,?)').run(user,data.text.trim());return send(201,{id:Number(result.lastInsertRowid),text:data.text.trim()});}
      }
      const match=route.match(/^\/api\/notes\/(\d+)$/);
      if(match&&req.method==='DELETE'){const id=Number(match[1]);if(!Number.isSafeInteger(id))return send(400,{error:'Invalid note ID'});const result=db.prepare('DELETE FROM notes WHERE id=? AND user_id=?').run(id,user);return result.changes?send(200,{deleted:true}):send(404,{error:'Not found'});}
      return send(404,{error:'Not found'});
    }catch(e){if(e instanceof BadRequest)return send(400,{error:e.message});console.error(e);return send(500,{error:'Internal server error'});}
  });
  server.on('close',()=>db.close());return server;
}
if(process.argv[1]&&resolve(process.argv[1])===fileURLToPath(import.meta.url))createApp(process.env.DB_PATH||'apiforge.sqlite').listen(4000,'127.0.0.1',()=>console.log('APIForge: http://127.0.0.1:4000'));
