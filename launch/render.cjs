// node render.cjs            -> build/video.mp4 (all frames)
// node render.cjs 0 150 300  -> build/still-<frame>.png
const {chromium}=require('playwright-core'),fs=require('fs'),path=require('path'),{spawn}=require('child_process');
(async()=>{
  const cues=JSON.parse(fs.readFileSync(path.join(__dirname,'cues.json'))),dir=path.join(__dirname,'build');fs.mkdirSync(dir,{recursive:true});
  const launch=()=>chromium.launch({channel:'chrome',headless:true,args:['--force-color-profile=srgb']});
  const browsers=[await launch()],browser=browsers[0];
  const open=async(b=browser)=>{const p=await b.newPage({viewport:{width:1920,height:1080}});p.on('pageerror',e=>{console.error(e);process.exit(1)});await p.addInitScript(c=>window.CUES=c,cues);await p.goto('file://'+path.join(__dirname,'index.html'));await p.evaluate(()=>Promise.all([...document.images].map(i=>i.decode())));return p};
  const shot=async(p,f,o)=>{await p.evaluate(f=>new Promise(r=>{seek(f);requestAnimationFrame(()=>r())}),f);return p.screenshot(o)};
  const stills=process.argv.slice(2).map(Number);
  if(stills.length){const p=await open();for(const f of stills)await shot(p,f,{path:path.join(dir,`still-${String(f).padStart(4,'0')}.png`)});return browser.close()}
  const ff=spawn('ffmpeg',['-y','-v','error','-f','image2pipe','-framerate',String(cues.fps),'-c:v','png','-i','-','-vf','scale=out_color_matrix=bt709:out_range=tv,format=yuv420p','-c:v','libx264','-preset','slow','-crf','15','-colorspace','bt709','-color_primaries','bt709','-color_trc','bt709',path.join(dir,'video.mp4')],{stdio:['pipe','inherit','inherit']});
  while(browsers.length<3)browsers.push(await launch()); // a browser captures one page at a time
  const N=6,pages=await Promise.all(Array.from({length:N},(_,i)=>open(browsers[i%3])));
  for(let f=0;f<cues.frames;f+=N){const bufs=await Promise.all(pages.map((p,i)=>f+i<cues.frames?shot(p,f+i,{type:'png'}):null));for(const b of bufs)if(b&&!ff.stdin.write(b))await new Promise(r=>ff.stdin.once('drain',r));if(f%120===0)console.log(f)}
  ff.stdin.end();const code=await new Promise(r=>ff.on('close',r));await Promise.all(browsers.map(b=>b.close()));process.exit(code);
})();
