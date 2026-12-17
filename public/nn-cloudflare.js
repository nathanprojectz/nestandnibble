/* Nest & Nibble — Cloudflare D1 bridge. Uses the Firestore-shaped interface expected by index.html. */
(() => {
  const API = '/api';
  const listeners = new Set();
  const cache = new Map();
  const headers = {'content-type':'application/json'};
  const TK='nn_auth_token_v2';
  const getTk=()=>{try{return localStorage.getItem(TK)||''}catch(e){return ''}};
  const setTk=v=>{try{v?localStorage.setItem(TK,v):localStorage.removeItem(TK)}catch(e){}};
  const wait=ms=>new Promise(r=>setTimeout(r,ms));
  /* Permintaan ke server: ada batas waktu (20 dtk) dan coba ulang otomatis untuk gangguan jaringan / error server (5xx).
     Aman diulang karena semua permintaan bersifat idempoten (GET, PUT menimpa, DELETE). */
  async function request(path, options={}) {
    let lastErr=null;
    for(let attempt=0;attempt<3;attempt++){
      const tk=getTk(),ac=typeof AbortController!=='undefined'?new AbortController():null,timer=ac?setTimeout(()=>ac.abort(),20000):0;
      try{
        const res = await fetch(API + path, {...options, signal:ac?ac.signal:undefined, headers:{...headers,...(tk?{authorization:'Bearer '+tk}:{}),...options.headers}});
        if (res.status === 401) { setTk(''); showAuth(); const e=new Error('Perlu masuk'); e.noRetry=true; throw e; }
        if (res.status >= 500 && attempt<2) { lastErr=new Error('HTTP '+res.status); await res.text().catch(()=>{}); }
        else {
          if (!res.ok) { const e=new Error((await res.text().catch(()=>'')) || `HTTP ${res.status}`); e.noRetry=true; throw e; }
          return res.status === 204 ? null : await res.json();
        }
      }catch(e){
        if(e&&e.noRetry)throw e;
        lastErr=e;
        if(attempt>=2)break;
      }finally{ if(timer)clearTimeout(timer); }
      await wait(700*(attempt+1)*(attempt+1));
    }
    throw lastErr||new Error('Gagal terhubung');
  }
  /* ---- layar masuk lewat kode email ---- */
  let authEl=null;
  function showAuth(){
    if(authEl||!document.body)return;
    authEl=document.createElement('div');
    authEl.style.cssText='position:fixed;inset:0;z-index:2147483000;background:#051a16f2;display:flex;align-items:center;justify-content:center;padding:20px;font-family:system-ui,sans-serif;color:#fff';
    authEl.innerHTML='<div style="width:100%;max-width:340px;background:#0b3b31;border:1px solid #2a6b5c;border-radius:18px;padding:22px;text-align:center">'+
      '<h2 style="margin:0 0 6px">Verifikasi perangkat</h2>'+
      '<div id="nnA1" style="font-size:14px;opacity:.85;margin-bottom:14px">Kode 6 angka akan dikirim ke email pemilik. Setelah berhasil, perangkat ini tetap masuk 30 hari.</div>'+
      '<input id="nnAc" inputmode="numeric" maxlength="6" placeholder="Kode 6 angka" autocomplete="one-time-code" style="display:none;width:100%;box-sizing:border-box;text-align:center;font-size:24px;letter-spacing:6px;padding:10px;border-radius:12px;border:1px solid #2a6b5c;background:#051a16;color:#fff;margin-bottom:10px">'+
      '<div id="nnAe" style="color:#ff8a7a;font-size:13px;min-height:18px;margin-bottom:8px"></div>'+
      '<button id="nnAb" style="width:100%;padding:12px;border:0;border-radius:12px;background:#e9c46a;color:#1b1b1b;font-weight:800;font-size:16px">Kirim kode ke email</button>'+
      '<button id="nnAk" style="margin-top:10px;background:none;border:0;color:#9fd;font-size:12px;text-decoration:underline">Pakai kode akses</button></div>';
    document.body.appendChild(authEl);
    const $=i=>authEl.querySelector('#'+i);let id=null,busy=false;
    const err=t=>{$('nnAe').textContent=t||''};
    $('nnAb').onclick=async()=>{
      if(busy)return;busy=true;err('');const b=$('nnAb'),t0=b.textContent;b.textContent='Mohon tunggu…';
      try{
        if(!id){
          const r=await fetch(API+'/auth/send',{method:'POST',headers,body:'{}'}),j=await r.json().catch(()=>({}));
          if(j.ok&&j.id){id=j.id;$('nnA1').textContent='Kode dikirim ke '+(j.mask||'email pemilik')+'. Masukkan kodenya.';$('nnAc').style.display='block';$('nnAc').focus();b.textContent='Masuk';busy=false;return}
          err(j.msg||j.error||('Gagal mengirim kode (HTTP '+r.status+')'));
        }else{
          const c=$('nnAc').value.trim();if(!/^\d{6}$/.test(c)){err('Isi 6 angka kode');b.textContent=t0;busy=false;return}
          const r=await fetch(API+'/auth/verify',{method:'POST',headers,body:JSON.stringify({id,code:c})}),j=await r.json().catch(()=>({}));
          if(j.ok&&j.token){setTk(j.token);authEl.remove();authEl=null;listeners.forEach(l=>refresh(l.collection,l.field,l.value).catch(()=>{}));document.dispatchEvent(new Event('nn-cloud-online'));return}
          err(j.msg||'Kode salah');if(/kedaluwarsa|banyak/.test(j.msg||'')){id=null;$('nnAc').style.display='none';b.textContent='Kirim kode ke email';busy=false;return}
        }
      }catch(e){err('Tidak bisa terhubung. Cek internet.')}
      b.textContent=id?'Masuk':t0;busy=false;
    };
    $('nnAk').onclick=()=>{const k=prompt('Masukkan kode akses (dari pemilik)');if(k&&k.trim()){setTk(k.trim());authEl.remove();authEl=null;listeners.forEach(l=>refresh(l.collection,l.field,l.value).catch(()=>{}))}};
  }
  const snap = rows => ({docs: rows.map(row => ({id:row.id,data:()=>row.data})), metadata:{fromCache:false}});
  function notify(collection, rows) {
    const value=snap(rows);
    for (const item of listeners) if(item.collection===collection) {
      try { item.callback(value); } catch(e) { console.error(e); }
    }
  }
  /* respons lama yang tiba terlambat (setelah respons yang lebih baru) dibuang, supaya data tidak "mundur" */
  let reqSeq=0;const applied=new Map();
  async function refresh(collection, field, value) {
    const qs=new URLSearchParams({collection});
    if(field){qs.set('field',field);qs.set('gte',value);}
    const key=collection+'|'+(field||''),rid=++reqSeq;
    const rows=await request('/records?'+qs.toString());
    if(rid<(applied.get(key)||0))return rows;
    applied.set(key,rid);
    cache.set(collection,rows); notify(collection,rows); return rows;
  }
  function subscribe(collection, field, value, callback, error) {
    const item={collection,field,value,callback}; listeners.add(item);
    let active=true,inFlight=false;
    const run=()=>{if(!active||inFlight)return;inFlight=true;refresh(collection,field,value).catch(e=>{if(active&&error)try{error(e)}catch(x){}}).finally(()=>{inFlight=false;});};
    run();const timer=setInterval(run,15000);
    const onl=()=>run();window.addEventListener('online',onl);window.addEventListener('nn-repoll',onl);
    return ()=>{active=false;listeners.delete(item);clearInterval(timer);window.removeEventListener('online',onl);window.removeEventListener('nn-repoll',onl);};
  }
  const db={
    doc(path) {
      const [collection,...parts]=path.split('/'); const id=parts.join('/');
      const patch=(fn)=>{const rows=(cache.get(collection)||[]).filter(x=>x.id!==id);const r=fn(rows);cache.set(collection,r||rows)};
      return {
        async set(data) {
          await request('/records/'+encodeURIComponent(collection)+'/'+encodeURIComponent(id),{
            method:'PUT',body:JSON.stringify(data)
          });
          patch(rows=>rows.concat([{id,data}]));
        },
        async delete() {
          await request('/records/'+encodeURIComponent(collection)+'/'+encodeURIComponent(id),{method:'DELETE'});
          patch(rows=>rows);
        },
        onSnapshot(callback,error) {
          let active=true,inFlight=false;
          const run=()=>{if(!active||inFlight)return;inFlight=true;refresh(collection,null,null).then(rows=>{
            if(active) { const row=rows.find(x=>x.id===id); callback({exists:!!row,data:()=>row?.data, metadata:{fromCache:false}}); }
          }).catch(e=>{if(active&&error)error(e);}).finally(()=>{inFlight=false;});};
          run();const timer=setInterval(run,15000);const onl=()=>run();window.addEventListener('online',onl);window.addEventListener('nn-repoll',onl);
          return ()=>{active=false;clearInterval(timer);window.removeEventListener('online',onl);window.removeEventListener('nn-repoll',onl);};
        }
      };
    },
    collection(name) {
      return {where(field,op,value) {
        if(op!=='>=') throw new Error('Operator not supported');
        return {onSnapshot(callback,error){return subscribe(name,field,value,callback,error);}};
      }};
    }
  };
  window.claude = window.claude || {};
  window.claude.use = async name => name==='db' ? db : name==='user' ? null : null;
  window.addEventListener('online',()=>document.dispatchEvent(new Event('nn-cloud-online')));
})();