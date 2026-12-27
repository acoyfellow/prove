export default `<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>prove: check a fix, then let anyone challenge it</title>
<meta name="description" content="Run the old code, the new code and a few broken copies through one check. Share the result as a permanent link anyone can verify or challenge.">
<meta name="theme-color" content="#141312">
<link rel="icon" href="data:image/svg+xml,%3Csvg xmlns='http://www.w3.org/2000/svg' viewBox='0 0 64 64'%3E%3Cpath d='M12 34 27 49 54 17' fill='none' stroke='%23f38020' stroke-width='10'/%3E%3C/svg%3E">
<link rel="preconnect" href="https://fonts.gstatic.com" crossorigin>
<link rel="stylesheet" href="https://fonts.googleapis.com/css2?family=Google+Sans+Code&amp;family=Google+Sans+Flex:wght@400;600&amp;display=swap">
<style>/*CSS*/</style>
</head>
<body>
<div class="page">
<header class="top"><a class="name" id="home" href="./"><svg viewBox="0 0 64 64" aria-hidden="true"><path d="M12 34 27 49 54 17" fill="none" stroke="#f38020" stroke-width="10"/></svg>prove</a></header>
<main>
<h1 id="title">Don’t take the code’s word for it.</h1>
<p class="lead" id="lead">prove runs the old version, the new version and a few deliberately broken copies through one check. If a broken copy gets past, the check can’t be trusted. Every result is a link that anyone can run again or challenge.</p>

<div class="tabs" role="tablist" aria-label="What to check">
<button type="button" role="tab" id="t-pr" aria-controls="l-pr">Still Broken</button>
<button type="button" role="tab" id="t-fleet" aria-controls="l-fleet">Proving Ground</button>
</div>

<section class="lane" id="l-pr" role="tabpanel" aria-labelledby="t-pr">
<h2>Did this pull request fix the bug?</h2>
<p class="about">In the npm package cookie, a cookie’s name could add extra fields to the cookie (<a href="https://github.com/advisories/GHSA-pxg6-pf52-xh8x">CVE-2024-47764</a>). <a href="https://github.com/jshttp/cookie/pull/167">Pull request 167</a> says it fixes that. This runs the real code from npm, before and after.</p>
<div class="run"><button type="button" class="go" id="go-pr">Run Verification</button><p class="said" id="say-pr" role="status"></p></div>
<table><thead><tr><th scope="col">Input</th><th scope="col">Before, 0.6.0</th><th scope="col">After, 0.7.0</th></tr></thead><tbody id="rows"></tbody></table>
<div class="sub"><h3>Broken copies of the fix</h3><ul class="list" id="copies-pr"></ul></div>
<div id="receipt-pr"></div>
</section>

<section class="lane" id="l-fleet" role="tabpanel" aria-labelledby="t-fleet" hidden>
<h2>Does it still work next to bad neighbours?</h2>
<p class="about">A small ledger program, compiled from Blood or C, runs on 1,000 tiny RISC-V computers. One in ten loops forever. Every other computer has to keep printing the right card.</p>
<div class="run">
<fieldset class="pick"><legend hidden>Language</legend><label><input type="radio" name="lang" value="blood" checked>Blood</label><label><input type="radio" name="lang" value="c">C</label></fieldset>
<button type="button" class="go" id="go-fleet">Run 1,000 computers</button><p class="said" id="say-fleet" role="status"></p></div>
<div class="grid" id="gridbox"><canvas id="grid" role="img" aria-label="One square for each computer. Choose one by number below."></canvas></div>
<p class="key"><span><i style="background:#4ade80"></i>right card</span><span><i style="background:#e8b959"></i>looping, cut off every tick</span><span><i style="background:#f87171"></i>wrong or stopped</span></p>
<div class="one"><div><label class="field">Computer<input id="pick" type="number" inputmode="numeric" min="0" max="999" value="417"></label><p class="hint" id="about-one"></p></div><div><div class="card"><canvas id="one"></canvas></div><p class="wire" id="one-wire"></p></div></div>
<p class="about sub">This is the rv32i lane, for Blood and C. zerolang and Rattle produce native x86-64 or arm64 code, so they need a separate native lane. That lane isn’t built yet.</p>
<div class="sub"><h3>Broken copies of the fleet</h3><ul class="list" id="copies-fleet"></ul></div>
<div id="receipt-fleet"></div>
</section>

<section class="band" id="recent" hidden>
<h2>Recent persisted receipts</h2>
<p class="about">Permanent, challengeable receipts stored in Cloudflare D1.</p>
<ul class="recent-list" id="recent-list"></ul>
</section>

<section class="band" id="cli"><h2>Run it on your own code</h2>
<p class="about">The command line tool is one file with nothing to install. It uses the same engine as this page and can publish permanent receipts to D1.</p>
<pre class="snip"><b># publish a permanent receipt URL</b>
node prove.mjs pr --demo --publish

<b># your repo, base vs head, published</b>
node prove.mjs pr --repo . --base main --head HEAD --check "npm test" --publish

<b># 1,000 computers</b>
node prove.mjs fleet --lang blood --vms 1000 --spinners 10 --publish

<b># check someone else’s receipt, offline or live URL</b>
node prove.mjs verify https://prove.customer0.dev/r/&lt;id&gt;

<b># for agents, and for GitHub Actions</b>
node prove.mjs mcp
node prove.mjs ci-init</pre></section>
</main>
<footer><p>Part of the COSM family</p><nav class="ring" aria-label="COSM ecosystem"><a href="https://cosm.customer0.dev">cosm</a><a href="https://cosm-ui.customer0.dev">cosm-ui</a><a href="https://cosmic.customer0.dev">cosmic</a><a href="https://cosmic.customer0.dev/browser">cosmic browser</a><a href="https://cloudterm.customer0.dev">cloudterm</a><a href="https://spore.customer0.dev">spore</a><a href="https://coey.dev/cosm">the story</a></nav></footer>
</div>

<template id="receipt">
<section class="receipt">
<h3>Receipt</h3>
<p class="verdict" data-x="verdict" role="status"></p>
<p class="claim" data-x="claim"></p>
<div class="two"><div><div class="card"><canvas data-x="card"></canvas></div><p class="wire"><span data-x="bytes"></span><code data-x="wire"></code></p></div>
<dl class="facts" data-x="facts"></dl></div>
<div class="did"><h3>What was tested</h3><ul class="points" data-x="tested"></ul></div>
<div class="not"><h3>What was NOT tested</h3><ul class="points" data-x="limits"></ul></div>
<div class="acts"><button type="button" class="go" data-x="open" aria-expanded="false">Challenge this result</button><button type="button" class="link" data-x="publish">Publish permanent URL</button><button type="button" class="link" data-x="copy">Copy link</button><button type="button" class="link" data-x="save">Download receipt.json</button><button type="button" class="link" data-x="osc">Copy for cloudterm</button><button type="button" class="link" data-x="server">Run it on the server</button></div>
<p class="said" data-x="said" role="status"></p>
<form class="form" data-x="form" hidden></form>
<div class="sub" data-x="triedbox" hidden><h3>Challenges</h3><ul class="tried" data-x="tried"></ul></div>
</section>
</template>
<script type="module">/*JS*/</script>
</body>
</html>
`;
