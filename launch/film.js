// Deterministic film: seek(frame) draws any frame from cues.json alone.
const $=s=>document.querySelector(s), clamp=(x,a=0,b=1)=>Math.min(b,Math.max(a,x));
const out=(f,start,len)=>1-Math.pow(1-clamp((f-start)/len),4);
const smooth=x=>{x=clamp(x);return x*x*(3-2*x)};
const hash=(a,b)=>{let n=Math.imul(a*374761393+b*668265263|0,1274126177);n^=n>>>15;n=Math.imul(n,2246822519);return((n^n>>>13)>>>0)/4294967296};

// Canary sprite, same pixels as the app's CanaryMark (light palette).
const BIRD=["......oooo....",".....oyyyyo...","....oyyyyko...","....oyyyyyorr.","....oyyyywo...","...oyyyyyyo...","o.ooyyyyyyo...","oyggggyywwo...",".oyggyywwo....","..ooywwwo.....","....oooo......",".....o.o......","....oo.oo....."];
const UP=["......oooo....",".....oyyyyo...",".oo.oyyyyko...",".ogooyyyyyorr.",".oggoyyyywo...","..oggyyyyyo...","o.oggyyyyyo...","oyoyyyyywwo...",".oyyyyywwo....","..ooywwwo.....","....oooo......","....o.o.......",".............."];
const COL={o:'#28251e',k:'#000',y:'#ffcf33',r:'#ff9500',g:'#e68c17',w:'#fff0a1'};
function makeBird(sec,x,ground,px){
  const c=document.createElement('canvas');c.className='bird';c.width=14;c.height=13;
  c.style.cssText=`width:${14*px}px;height:${13*px}px;left:${x-7*px}px;top:${ground-13*px}px`;sec.append(c);
  return (dy=0,{flap=false,blink=false,squash=0,dx=0,flip=false}={})=>{
    const g=c.getContext('2d');g.clearRect(0,0,14,13);
    (flap?UP:BIRD).forEach((row,y)=>[...row].forEach((p,x)=>{if(p==='k'&&blink)p='g';if(COL[p]){g.fillStyle=COL[p];g.fillRect(x,y,1,1)}}));
        c.style.transform=`translate(${dx}px,${dy}px) scale(${(flip?-1:1)*(1+squash)},${1-squash})`;
  }}
const hop=(f,s,len,h)=>{const t=(f-s)/len;return t>0&&t<1?-4*h*t*(1-t):0};
const land=(f,s)=>f>=s&&f<s+12?.16*(1-(f-s)/12):0;
const blink=f=>f%134>126;

// Bayer-dithered pixel landscape.
const B8=[0,32,8,40,2,34,10,42,48,16,56,24,50,18,58,26,12,44,4,36,14,46,6,38,60,28,52,20,62,30,54,22,3,35,11,43,1,33,9,41,51,19,59,27,49,17,57,25,15,47,7,39,13,45,5,37,63,31,55,23,61,29,53,21];
const rgb=h=>[1,3,5].map(i=>parseInt(h.slice(i,i+2),16));
function landscape(sec,pal,{sun,stars}={}){
  const W=496,H=279,c=document.createElement('canvas');c.className='land';c.width=W;c.height=H;const g=c.getContext('2d'),im=g.createImageData(W,H);
  const sky=pal.sky.map(rgb),hills=pal.hills.map(p=>p.map(rgb));
  const pick=(ramp,t,x,y)=>{t=clamp(t)*(ramp.length-1)*5;const k=Math.floor(t)+(t%1>(B8[(y&7)*8+(x&7)]+.5)/64?1:0),i=Math.min(ramp.length-2,Math.floor(k/5)),u=k/5-i;return ramp[i].map((v,j)=>v+(ramp[i+1][j]-v)*u)};
  const ridge=[x=>172+13*Math.sin(x/62+.6)+7*Math.sin(x/27),x=>198+17*Math.sin(x/78+3.4)+5*Math.sin(x/31+1),x=>232+15*Math.sin(x/90+1.2)+4*Math.sin(x/37)];
  for(let y=0;y<H;y++)for(let x=0;x<W;x++){
    let p=pick(sky,y/195,x,y);
    if(stars&&y<150&&hash(x,y)>.9982)p=[252,253,251];
    if(sun){const d=Math.hypot(x-sun[0],y-sun[1]);if(d<sun[2])p=rgb(pal.sun);else if(d<sun[2]*2.4&&1-(d-sun[2])/(sun[2]*1.4)>.35+(B8[(y&7)*8+(x&7)]+.5)/64)p=rgb(pal.glow)}
    ridge.forEach((r,i)=>{const d=y-r(x);if(d>=0)p=pick(hills[i],d/62+.16*Math.sin(x/40+i*2),x,y)});
    im.data.set([...p,255],(y*W+x)*4)}
  g.putImageData(im,0,0);sec.prepend(c);return c}
function cloud(sec,x,y,s,color){const c=document.createElement('canvas');c.width=60;c.height=20;c.style.cssText=`position:absolute;image-rendering:pixelated;left:${x}px;top:${y}px;width:${60*s}px;height:${20*s}px`;const g=c.getContext('2d');g.fillStyle=color;
  for(let j=0;j<20;j++)for(let i=0;i<60;i++){const d=Math.max(1-Math.hypot((i-22)/17,(j-13)/7),1-Math.hypot((i-35)/14,(j-10)/9),1-Math.hypot((i-44)/14,(j-14)/5));if(d>.28*(B8[(j&7)*8+(i&7)]/64)&&j<18)g.fillRect(i,j,1,1)}
  sec.children[0].after(c);return c}

const day={sky:['#8fb4e6','#b9cfec','#f3dfcb','#f8e6b8'],sun:'#fff3cf',glow:'#fbe9b9',hills:[['#dfe0b0','#bccb92'],['#c3d296','#93b277'],['#a3c07f','#6f9a63']]};
const gold={sky:['#f6cf74','#f8dc9b','#fbeac4','#fdf3dd'],sun:'#fffbea',glow:'#fdf1c8',hills:[['#f0cd84','#dfb265'],['#e6b965','#cc9548'],['#d5a050','#a97534']]};
const dusk={sky:['#e9bda5','#f0cdb6','#f7e0cd','#faead9'],sun:'#fff3df',glow:'#fbe5cb',hills:[['#e5bd9f','#d19f7f'],['#d6a583','#b98464'],['#c08c69','#94664c']]};
const night={sky:['#27376f','#3c5192','#6478b4','#93a2cd'],sun:'#fdeebc',glow:'#7d8fc4',hills:[['#6d80b8','#4e639f'],['#4f659f','#384c86'],['#3a4d87','#26366a']]};

const S=[1,2,3,4,5,6,8,7].map(i=>$('#s'+i));
landscape(S[2],day,{sun:[470,140,15]});landscape(S[3],gold,{sun:[32,150,17]});landscape(S[4],dusk,{sun:[470,140,15]});landscape(S[5],night,{sun:[446,38,14],stars:true});
const clouds=[cloud(S[2],60,110,5,'#fcfdfb'),cloud(S[2],1590,60,4.4,'#fcfdfb'),cloud(S[3],1560,130,5,'#fffaf0'),cloud(S[4],70,120,5,'#fff6ee'),cloud(S[5],130,430,5,'#a9b6dc')];
const b2=makeBird(S[1],960,470,20),b3=makeBird(S[2],1650,293,9),b4=makeBird(S[3],1570,375,11),b5=makeBird(S[4],270,293,9),b6=makeBird(S[5],1670,879,12),b7=makeBird(S[7],960,440,18);

function clues(f){
  document.querySelectorAll('.clue').forEach((el,i)=>{
    const t=out(f,CUES.spikes[i]-3,15);
    el.style.opacity=t;el.style.transform='translateY('+18*(1-t)+'px)';
  });
}

function packets(f){const g=$('#packets').getContext('2d');g.clearRect(0,0,1920,1080);const c=['#28251e','#ffcf33','#e68c17','#8fb0f5'];
  for(let i=0;i<34;i++){const s=72+hash(i,1)*34,t=(f-s)/58;if(t<0||t>1)continue;const x=1120+hash(i,2)*560+t*t*760*(.5+hash(i,3)),y=470-(1-(1-t)**2)*(120+hash(i,4)*280),z=hash(i,5)>.6?16:10;g.globalAlpha=t>.65?1-(t-.65)/.35:1;g.fillStyle=c[i%4];g.fillRect(Math.round(x/5)*5,Math.round(y/5)*5,z,z)}g.globalAlpha=1}

const rise=(el,f,s,d=26,len=30)=>{const e=out(f,s,len);el.style.opacity=clamp((f-s+1)/8);el.style.transform=`translateY(${d*(1-e)}px)`};
const CUT=[0,144,288,432,720,864,1008,1152,1368];
window.seek=f=>{
  const k=CUT.findIndex((c,i)=>f>=c&&f<CUT[i+1]);S.forEach((s,i)=>s.hidden=i!==k);S.forEach((s,i)=>s.style.display=i===k?'':'none');
  clouds.forEach((c,i)=>c.style.transform=`translateX(${Math.round((f-CUT[k])*(.12+.03*i)/2)*2}px)`);
  const push=(s,a)=>1+a*(1-out(f,s,40)); // small settle after each cut
  if(k===0){S[0].querySelectorAll('span').forEach((e,i)=>{const s=CUES.words[i];e.style.opacity=f<s?0:clamp((f-s+4)/9);e.style.transform=`translateY(${22*(1-out(f,s-3,26))}px)`});packets(f)}
  if(k===1){const h=S[1].querySelector('h1');h.style.transform=`scale(${push(144,.035)})`;rise(S[1].querySelector('p'),f,216);
    b2(hop(f,180,24,60),{squash:land(f,144)+land(f,204),blink:blink(f),flap:f>=180&&f<204&&(f-180)%12<6})}
  if(k===2){S[2].querySelector('h1').style.transform=`scale(${push(288,.035)})`;const w=S[2].querySelector('.win'),y=70*(1-out(f,288,44))-.12*(f-288);w.style.transform=`translate(-50%,${y}px)`;
    b3(y+hop(f,336,24,40),{squash:land(f,360),blink:blink(f+40),flap:f>=336&&f<360&&(f-336)%12<6})}
  if(k===3){const A=576,sw=f>=A,a=$('#h4a'),b=$('#h4b');a.style.display=sw?'none':'';b.style.display=sw?'':'none';a.style.transform=`scale(${push(432,.035)})`;b.style.transform=`scale(${push(A,.035)})`;
    const y=40*(1-out(f,432,40));$('#chart').style.transform=`translateY(${y}px)`;clues(f);const al=$('#alert');al.style.display=sw?'':'none';al.style.transform=`translateY(${34*(1-out(f,A,30))}px)`;
    const js=CUES.spikes.map(s=>hop(f,s,16,22)).reduce((p,q)=>p+q),jump=hop(f,A,30,90);b4(y+js+jump,{flap:jump<0&&(f-A)%10<6,squash:land(f,A+30),blink:blink(f+20)})}
  if(k===4){S[4].querySelector('h1').style.transform=`scale(${push(720,.035)})`;const w=S[4].querySelector('.win'),y=70*(1-out(f,720,44))-.12*(f-720);w.style.transform=`translate(-50%,${y}px)`;b5(y,{blink:blink(f+70)})}
  if(k===5){
    S[5].querySelector('h1').style.transform='scale('+push(864,.025)+')';
    S[5].querySelectorAll('.hide').forEach((el,i)=>rise(el,f,884+i*12,12,16));
    b6(hop(f,936,24,34),{blink:blink(f),squash:land(f,960)})}
  if(k===6){
    S[6].querySelector('h1').style.transform='scale('+push(1008,.025)+')';
    S[6].querySelectorAll('.opt').forEach((el,i)=>rise(el,f,1030+i*16,12,16))}
  if(k===7){S[7].querySelector('h1').style.transform=`scale(${push(1152,.035)})`;rise(S[7].querySelectorAll('p')[0],f,1188);rise(S[7].querySelectorAll('p')[1],f,1206,12);
    b7(hop(f,1224,24,54),{squash:land(f,1152)+land(f,1248),flap:f>=1224&&f<1248&&(f-1224)%12<6,blink:blink(f+90)})}
};
