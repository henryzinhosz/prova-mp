const salt="8cb546f8e10eec129306f303be29a511",hash="a680cf8fc2c0d053dd5824277ad05b4c3c894053a3ce5707a75eaf91a2b7baaca51cc7951456938ecf0a205d844f772c11116b76d5b114f34db1643b54807df5",secret="eea6862df2b8530e8b8a55a889f00ecadb545d7187b894234d45a52bc198270a2d29bb552b66503b2ce7618e5f75acf4";
const keys=[["C","Regulamento do MP, art. 2º, III"],["A","Regulamento do MP, art. 2º, III"],["D","Regulamento do MP, art. 2º, IV"],["B","Regulamento do MP, art. 4º, I"],["B","Regulamento do MP, art. 2º, II e IV","Dar prioridade ao pedido pelo impacto na participação em concurso. O prazo de 24 horas termina na terça-feira às 14h. Já às 17h de segunda, ao constatar o impedimento, o responsável deve apresentar justificativa fundamentada para o atraso."],["B","Regulamento do MP, art. 11-A, III"],["D","Regulamento do MP, art. 11-A, II"],["A","Regulamento do MP, art. 22"],["C","Regulamento do MP, art. 5º, I"],["D","Regulamento do MP, art. 23, I e §§ 1º e 2º","Recusar a inspeção presencial e a exigência de acesso imediato. Formalizar representação ou notícia de fato na Corregedoria ou no controle interno competente. Aguardar o trâmite administrativo no órgão responsável."],["D","Decreto-Lei 001/2026, art. 1º, IV"],["B","Decreto-Lei 002/2026, art. 1º"],["C","Decreto-Lei 003/2026, art. 3º, I"],["A","Decreto-Lei 010/2026, art. 2º, II"],["A","Regulamento do MP, art. 3º, II e III • Decreto-Lei 002/2026, art. 1º","Não apoiar a prisão apenas pelos antecedentes, que têm caráter complementar. Exigir indícios suficientes de autoria, materialidade e nexo causal. Solicitar à unidade investigativa da Polícia Civil diligências que esclareçam o vínculo com o novo fato."],["A","Jurisprudência 001/2026"],["C","Jurisprudência 002/2026"],["B","Jurisprudência 003/2026"],["D","Jurisprudência 005/2026"],["C","Decreto-Lei 009/2026, art. 1º e § 1º • Jurisprudência 004/2026","A rotina não justifica algemas sem resistência, receio fundado de fuga ou risco à integridade física. A equipe deve registrar motivos concretos por escrito no boletim. Pode haver responsabilização disciplinar ou nulidade do ato."],["B","Regimento do TJ, art. 14, II"],["D","Regimento do TJ, art. 15, III"],["A","Regimento do TJ, art. 41, I"],["C","Regimento do TJ, art. 43, § 1º"],["B","Regimento do TJ, arts. 41, IV e parágrafo único, e 42, §§ 1º a 3º","O delegado não pode recorrer diretamente. Deve encaminhar ao MP comunicação formal com fundamentação técnica e elementos de convicção. Cabe exclusivamente ao MP avaliar o suporte jurídico e probatório, a conveniência institucional, o interesse público e a legalidade para decidir se recorre."]];
const c=require('node:crypto'),{promisify}=require('node:util'),env=process.env;
const url=env.UPSTASH_REDIS_REST_URL||env.KV_REST_API_URL,token=env.UPSTASH_REDIS_REST_TOKEN||env.KV_REST_API_TOKEN;
const remote=!!(url&&token),table='bc:mp:2026:v2';
const sign=x=>c.createHmac('sha256',secret).update(JSON.stringify(x)).digest('hex');
const same=(a,b)=>typeof a==='string'&&Buffer.byteLength(a)===Buffer.byteLength(b)&&c.timingSafeEqual(Buffer.from(a),Buffer.from(b));
const issue=data=>({data,signature:sign(data)});
const valid=f=>f&&f.data&&same(f.signature,sign(f.data));
async function db(...cmd){
 const r=await fetch(url,{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json'},body:JSON.stringify(cmd),signal:AbortSignal.timeout(6500)});
 const v=await r.json();if(!r.ok||v.error)throw Error();return v.result
}
const failed=new Map();
module.exports=async(req,res)=>{
 res.setHeader('Cache-Control','private, no-store');
 const send=(x,n=200)=>res.status(n).json(x),fail=(error,n=400)=>send({error},n);
 if(req.method!=='POST'||!req.headers['content-type']?.startsWith('application/json'))return fail('Método inválido.',405);
 if(req.headers.origin&&new URL(req.headers.origin).host!==req.headers.host)return fail('Origem inválida.',403);
 const {action,user,password,exam,file,marks}=req.body||{};
 const cookie=(v,t)=>res.setHeader('Set-Cookie','bcadmin='+v+'; Path=/api; HttpOnly; Secure; SameSite=Strict; Max-Age='+t);
 try{
 if(action==='submit'){
 if(!exam||!['text','auto'].includes(exam.mode)||![exam.name,exam.oab].every(v=>typeof v==='string'&&v.trim()&&v.length<=70))return fail('Confira o nome e a OAB.');
 const answers={};for(let i=1;i<=25;i++){
 const v=exam.answers?.[i]??'';if(typeof v!=='string'||(i%5===0&&exam.mode==='text'?v.length>490:!/^([A-D])?$/.test(v)))return fail('Resposta inválida na questão '+i);
 answers[i]=v.trim()}
 const receipt=issue({id:c.randomUUID(),name:exam.name.trim(),oab:exam.oab.trim(),mode:exam.mode,answers,end:new Date().toLocaleString('pt-BR',{timeZone:'America/Sao_Paulo'}),marks:{},revision:0});
 let sent=false;if(remote)try{await db('HSET',table,receipt.data.id,JSON.stringify(receipt));sent=true}catch{}
 return send({receipt,sent})}
 if(action==='logout'){cookie('',0);return send({ok:true})}
 if(action==='login'){
 const ip=req.headers['x-vercel-forwarded-for']||req.socket?.remoteAddress||'local',now=Date.now();
 const attempts=(failed.get(ip)||[]).filter(t=>t>now-600000);
 if(attempts.length>=6)return fail('Muitas tentativas. Aguarde 10 minutos.',429);
 failed.set(ip,[...attempts,now]);
 if(typeof password!=='string'||password.length>150)return fail('Dados inválidos.');
 const test=await promisify(c.scrypt)(password,salt,64,{N:131072,r:8,p:1,maxmem:256*1024**2});
 if(!same(test.toString('hex'),hash)||user!=='henryzinhosz')return fail('Usuário ou senha incorretos.',401);
 failed.delete(ip);const exp=Date.now()+3600000;cookie(exp+'.'+sign(['admin',exp]),3600);return send({ok:true})}
 const [exp,mac]=(req.headers.cookie?.match(/(?:^|; *)bcadmin=([^;]+)/)?.[1]||'').split('.');
 if(!(Number(exp)>Date.now())||!same(mac,sign(['admin',Number(exp)])))return fail('Entre novamente para acessar a banca.',401);
 if(action==='list'){
 let files=[],offline=false;
 if(remote)try{files=(await db('HVALS',table)).map(x=>JSON.parse(x)).filter(valid)}catch{offline=true}
 return send({files,keys,remote,offline})}
 if(!valid(file))return fail('Arquivo inválido ou alterado. Importe o JSON original desta seleção.');
 if(action==='import')return send({file});
 if(action==='review'){
 const grades={};for(let i=5;i<=25;i+=5){const m=marks?.[i];if(m!=null&&file.data.answers[i]&&file.data.mode==='text'){
 if(!Number.isInteger(m*10)||m<0||m>1)return fail('Nota inválida.');grades[i]=m}}
 const updated=issue({...file.data,marks:grades,revision:file.data.revision+1});
 if(remote){const prior=await db('HGET',table,file.data.id);
 if(prior&&JSON.parse(prior).data.revision>file.data.revision)return fail('Já existe uma versão mais nova. Atualize a lista.');
 await db('HSET',table,file.data.id,JSON.stringify(updated))}
 return send({file:updated})}
 return fail('Ação inválida.')
 }catch{return fail('Serviço indisponível. Tente novamente.',503)}
}
