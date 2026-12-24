export default `:root{--bg:#141312;--card:#1b1a18;--fg:#faf9f7;--mut:#a29d97;--line:#2c2a27;--brand:#f38020;--good:#4ade80;--warn:#e8b959;--bad:#f87171;
--sans:"Google Sans Flex",system-ui,sans-serif;--mono:"Google Sans Code",ui-monospace,Menlo,monospace;--band:clamp(88px,12vw,144px);color-scheme:dark}
*{box-sizing:border-box}
html{background:var(--bg);-webkit-text-size-adjust:100%}
body{margin:0;background:var(--bg);color:var(--fg);font:400 18px/1.6 var(--sans);-webkit-font-smoothing:antialiased}
h1,h2,h3,p,pre,ul,ol,dl,dd,table,fieldset{margin:0;padding:0;border:0}
ul,ol{list-style:none}
[hidden]{display:none!important}
a{color:inherit;text-decoration-color:var(--brand);text-decoration-thickness:1px;text-underline-offset:.28em}
a:hover{color:var(--warn)}
button,input,select{font:inherit;color:inherit;background:none;border:0;border-radius:0;padding:0}
button{cursor:pointer}
:focus-visible{outline:2px solid var(--warn);outline-offset:4px}
.page{max-width:980px;margin:0 auto;padding:0 clamp(20px,4vw,40px)}
.top{display:flex;flex-wrap:wrap;justify-content:space-between;align-items:center;gap:14px 28px;padding-top:32px}
.name{display:flex;align-items:center;gap:12px;font-weight:600;text-decoration:none}
.name svg{width:30px;height:30px}
.ring{display:flex;flex-wrap:wrap;gap:0 22px;color:var(--mut)}
.ring a{text-decoration:none;padding:8px 0}
.ring a:hover{color:var(--fg)}
h1{margin-top:clamp(72px,10vw,120px);max-width:12em;font-size:clamp(40px,6.4vw,68px);line-height:1.06;font-weight:600;letter-spacing:-.03em;text-wrap:balance}
.lead{margin-top:28px;max-width:33em;font-size:20px;color:var(--mut);text-wrap:pretty}
.tabs{display:flex;gap:36px;margin-top:clamp(64px,8vw,96px);border-bottom:1px solid var(--line)}
.tabs button{padding:12px 0 14px;margin-bottom:-1px;border-bottom:2px solid transparent;color:var(--mut);text-align:left}
.tabs button:hover{color:var(--fg)}
.tabs [aria-selected=true]{color:var(--fg);border-color:var(--brand)}
.lane{padding-top:56px}
h2{font-size:32px;line-height:1.2;font-weight:600;letter-spacing:-.02em;text-wrap:balance}
h3{font-size:18px;font-weight:600}
.about{margin-top:20px;max-width:35em;color:var(--mut);text-wrap:pretty}
.run{display:flex;flex-wrap:wrap;align-items:center;gap:16px 28px;margin-top:36px}
.go{min-height:50px;padding:0 24px;background:var(--brand);color:var(--bg);font-weight:600}
.go:hover{background:var(--warn)}
.go:disabled{background:var(--line);color:var(--mut);cursor:default}
.said{color:var(--mut);font-variant-numeric:tabular-nums}
.pick{display:flex;gap:24px}
.pick label{display:flex;align-items:center;gap:10px;min-height:44px;cursor:pointer}
.pick input,.kinds input{appearance:none;width:18px;height:18px;border:1px solid var(--mut);border-radius:50%;margin:0}
.pick input:checked,.kinds input:checked{border:5px solid var(--brand)}
table{width:100%;margin-top:48px;border-collapse:collapse;text-align:left}
th,td{padding:18px 24px 18px 0;border-top:1px solid var(--line);vertical-align:top;font-weight:400}
thead th{border:0;padding-bottom:12px;color:var(--mut)}
th:first-child{width:46%}
td:last-child,thead th:last-child{padding-right:0}
code,.mono{font-family:var(--mono);font-size:16px;overflow-wrap:anywhere}
th code{display:block;margin-top:4px;color:var(--mut)}
.good{color:var(--good)}.bad{color:var(--bad)}.warn{color:var(--warn)}
.sub{margin-top:56px}
.list li{display:flex;gap:4px 24px;justify-content:space-between;padding:16px 0;border-bottom:1px solid var(--line)}
.sub .list{margin-top:8px}
.recent-list{margin-top:24px}
.recent-list li{display:flex;flex-wrap:wrap;align-items:baseline;justify-content:space-between;gap:6px 20px;padding:14px 0;border-bottom:1px solid var(--line)}
.recent-id{font-family:var(--mono);font-size:15px;overflow-wrap:anywhere}
.recent-meta{color:var(--mut);font-size:15px;flex:1 1 auto}
.grid{margin-top:40px}
canvas{display:block}
#grid{cursor:pointer;touch-action:manipulation}
.key{display:flex;flex-wrap:wrap;gap:8px 28px;margin-top:20px;color:var(--mut)}
.key i{display:inline-block;width:12px;height:12px;margin-right:10px}
.one{display:grid;grid-template-columns:minmax(0,1fr) minmax(0,1.3fr);gap:28px 48px;margin-top:48px;align-items:start}
.card{border:1px solid var(--line);background:var(--card);min-width:0}
label.field{display:block;color:var(--mut)}
.field input,.field select{display:block;width:100%;min-height:48px;margin-top:8px;padding:0 14px;border:1px solid var(--line);background:var(--bg);color:var(--fg);font-size:16px}
.field select{appearance:none;background:var(--bg) linear-gradient(45deg,transparent 50%,var(--mut) 50%) calc(100% - 18px) 20px/7px 7px no-repeat}
.field input:hover,.field select:hover{border-color:var(--mut)}
.receipt{margin-top:var(--band)}
.verdict{margin-top:8px;font-size:clamp(40px,6vw,60px);line-height:1.1;font-weight:600;letter-spacing:-.03em}
.claim{margin-top:20px;max-width:35em;font-size:20px;text-wrap:pretty}
.two{display:grid;grid-template-columns:minmax(0,1.15fr) minmax(0,1fr);gap:40px 48px;margin-top:44px;align-items:start}
.wire{margin-top:16px;color:var(--mut)}
.wire code{display:block;margin-top:6px}
.facts{display:grid;grid-template-columns:auto minmax(0,1fr);gap:10px 24px}
.facts dt{color:var(--mut)}
.facts dd{overflow-wrap:anywhere}
.not{margin-top:56px;padding:32px;border:1px solid var(--warn)}
.points{margin-top:16px;display:grid;gap:12px;max-width:42em}
.points li{padding-left:22px;position:relative}
.points li::before{content:"";position:absolute;left:0;top:.72em;width:8px;height:1px;background:var(--mut)}
.did{margin-top:48px}
.acts{display:flex;flex-wrap:wrap;gap:12px 28px;align-items:center;margin-top:40px}
.link{min-height:44px;text-decoration:underline;text-decoration-color:var(--brand);text-decoration-thickness:1px;text-underline-offset:.28em;display:inline-flex;align-items:center}
.link:hover{color:var(--warn)}
.form{margin-top:36px;padding:32px;border:1px solid var(--line);background:var(--card)}
.kinds{display:flex;flex-wrap:wrap;gap:4px 28px}
.kinds label{display:flex;align-items:center;gap:10px;min-height:44px;cursor:pointer}
.fields{display:grid;grid-template-columns:repeat(2,minmax(0,1fr));gap:20px;margin-top:20px}
.fields .wide{grid-column:1/-1}
.hint{margin-top:14px;color:var(--mut);max-width:36em}
.form .run{margin-top:24px}
.tried li{padding:16px 0;border-bottom:1px solid var(--line)}
.tried{margin-top:8px}
.band{margin-top:var(--band)}
.snip{margin-top:32px;padding:28px 32px;border:1px solid var(--line);background:var(--card);font:400 16px/1.8 var(--mono);white-space:pre-wrap;overflow-wrap:anywhere}
.snip b{font-weight:400;color:var(--mut)}
footer{margin-top:var(--band);padding:36px 0 72px;border-top:1px solid var(--line);color:var(--mut)}
footer .ring{margin-top:12px}
@media(max-width:720px){
body{font-size:17px}.lead,.claim{font-size:19px}
.one,.two,.fields{grid-template-columns:minmax(0,1fr)}
.not,.form,.snip{padding:24px 20px}
table,tbody,tr,th,td{display:block}thead{display:none}
th:first-child{width:auto}
tr{padding:18px 0;border-top:1px solid var(--line)}
th,td,td:last-child{padding:0;border:0}td{margin-top:8px}
td::before{content:attr(data-of) ": ";color:var(--mut)}
}
`;
