const CACHE='wuxian-shuku-v3';
self.addEventListener('install',e=>{e.waitUntil(caches.open(CACHE).then(c=>c.addAll(['./','data/index.json'])).then(()=>self.skipWaiting()))});
self.addEventListener('activate',e=>{e.waitUntil(caches.keys().then(ks=>Promise.all(ks.filter(k=>k!==CACHE).map(k=>caches.delete(k)))).then(()=>self.clients.claim()))});
self.addEventListener('fetch',e=>{
  if(e.request.method!=='GET')return;
  const url=new URL(e.request.url);
  if(url.origin!==self.location.origin)return;
  // 页面本体 network-first：新版 index.html 立刻生效，离线才回退缓存
  const isPage=e.request.mode==='navigate'||url.pathname.endsWith('/')||url.pathname.endsWith('/index.html');
  if(isPage){
    e.respondWith(fetch(e.request).then(r=>{
      if(r.ok){const copy=r.clone();caches.open(CACHE).then(c=>c.put('./',copy));}
      return r;
    }).catch(()=>caches.match('./',{ignoreSearch:true})));
    return;
  }
  // 数据分片等静态资源 stale-while-revalidate
  e.respondWith(caches.open(CACHE).then(async cache=>{
    const cached=await cache.match(e.request,{ignoreSearch:true});
    const network=fetch(e.request).then(r=>{if(r.ok)cache.put(e.request,r.clone());return r;}).catch(()=>cached);
    return cached||network;
  }));
});
