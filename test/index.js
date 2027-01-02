'use strict'

const { readFileSync } = require('fs')
const test = require('ava')
const path = require('path')

const {
  cpuMilliseconds,
  loadFixture,
  LINEAR_SCAN_BUDGET_MS
} = require('./util')
const isAntibot = require('../src')
const { providers } = require('../src/providers.json')

test('cloudflare (cf-mitigated header)', t => {
  const headers = { 'cf-mitigated': 'challenge' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
  t.is(result.detection, 'headers')
  t.is(result.technique, 'javascript')
})

test('cloudflare (cf_clearance set-cookie)', t => {
  const headers = { 'set-cookie': 'cf_clearance=abc123; path=/' }
  for (const statusCode of [202, 400, 403, 405, 429, 503]) {
    const result = isAntibot({ headers, statusCode })
    t.is(result.detected, true)
    t.is(result.provider, 'cloudflare')
    t.is(result.detection, 'cookies')
    t.is(result.technique, 'cookie')
  }
})

test('cloudflare (no false positive for cf_clearance on a served page or without a status)', t => {
  const headers = { 'set-cookie': 'cf_clearance=abc123; path=/' }
  for (const statusCode of [undefined, 200]) {
    t.is(
      isAntibot({ headers, html: '<html>ok</html>', statusCode }).detected,
      false
    )
  }
})

test('cloudflare (html _cf_chl_opt wall on a 200 is still detected)', t => {
  const html = '<script>window._cf_chl_opt={cvId:"2"};</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
  t.is(result.detection, 'html')
})

test('cloudflare (html _cf_chl_opt interstitial)', t => {
  const html = '<script>window._cf_chl_opt={cvId:"2"};</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('cloudflare (no false positive for jsd beacon)', t => {
  const html =
    "<script>window.__CF$cv$params={r:'abc'};a.src='/cdn-cgi/challenge-platform/scripts/jsd/main.js';</script>"
  t.is(isAntibot({ html, statusCode: 200 }).detected, false)
  t.is(isAntibot({ html, statusCode: 403 }).detected, false)
})

test('cloudflare (no false positive for cdn-cgi email protection)', t => {
  const html = '<a href="/cdn-cgi/l/email-protection">email</a>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, false)
})

test('cloudflare (no false positive for bare cloudflare mention)', t => {
  const html = '<p>We use Cloudflare CDN.</p>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, false)
})

test('vercel', t => {
  const headers = { 'x-vercel-mitigated': 'challenge' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'vercel')
  t.is(
    isAntibot({ headers: { 'x-vercel-mitigated': ['challenge'] } }).provider,
    'vercel'
  )
})

test('vercel (firewall denial)', t => {
  const headers = { server: 'Vercel', 'x-vercel-mitigated': 'deny' }
  const result = isAntibot({ headers })
  t.is(result.provider, 'vercel')
  t.is(result.detection, 'headers')
  t.is(result.technique, 'waf')
  t.is(
    isAntibot({ headers: { 'x-vercel-mitigated': ['deny'] } }).provider,
    'vercel'
  )
})

test('vercel (a 403 of the app behind it is not a block)', t => {
  const headers = {
    server: 'Vercel',
    'x-vercel-id': 'cdg1::65n2x-1798441808295-101cf4522f5d'
  }
  const result = isAntibot({ headers, html: 'Forbidden', statusCode: 403 })
  t.is(result.detected, false)
})

test('akamai (akamai-cache-status error)', t => {
  const headers = { 'akamai-cache-status': 'Error from child' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
})

test('akamai (akamai-grn header alone is not antibot)', t => {
  // akamai-grn is a per-request CDN trace id present on every Akamai-fronted
  // response; on its own it is not a bot challenge (e.g. msn.com serves full
  // content with this header). A real signal must be present instead.
  const headers = { 'akamai-grn': 'test123' }
  const result = isAntibot({ headers })
  t.is(result.detected, false)
  t.is(result.provider, null)
  t.is(result.detection, null)
})

test('akamai (_abck set-cookie on a blocking status)', t => {
  const headers = { 'set-cookie': '_abck=abc123~0~; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
})

test('akamai (_abck set-cookie on a content page is not enough)', t => {
  const headers = { 'set-cookie': '_abck=abc123~0~; path=/' }
  const html =
    '<html><head><title>Shrine of Remembrance</title></head><body><form><input type="email" name="MERGE0"><input type="submit" value="Subscribe"></form></body></html>'
  const result = isAntibot({ headers, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('akamai (bmak.sensor_data in html)', t => {
  const html = '<script>bmak.sensor_data = "test";</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
})

const AKAMAI_PROOF_OF_WORK =
  '<div id="sec-if-container"><iframe title="Challenge Content" id="sec-cpt-if" provider="crypto" challenge="eyJ0b2tlbiI6IkFBUUFBQUFPIn0=" style="position:absolute; width:100%; height:100%; border:none" data-key="" data-duration=3 src="/challenge.html" ></iframe></div>'

test('akamai (the proof of work page answered with 200)', t => {
  const html = `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>Challenge Validation</title><script src="/eRzv/SVWN/xPzyi" async defer></script></head><body>${AKAMAI_PROOF_OF_WORK}<div><input type="hidden" name="verify-url" value="eRzv/SVWN"></div></body></html>`
  const result = isAntibot({
    url: 'https://www.primark.com/en-gb',
    statusCode: 200,
    html
  })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
  t.is(result.technique, 'javascript')
})

test('akamai (the proof of work page in another layout)', t => {
  const token = 'a'.repeat(1500)
  for (const body of [
    `<body class="challenge">${AKAMAI_PROOF_OF_WORK}</body>`,
    `<body>\n  ${AKAMAI_PROOF_OF_WORK}</body>`,
    `<head><!-- a <body> - of its own --></head><body>${AKAMAI_PROOF_OF_WORK}</body>`,
    `<head><script>const page = "<p><body>"</script></head><body>${AKAMAI_PROOF_OF_WORK}</body>`,
    `<head><style>/* <p><body> */</style></head><body>${AKAMAI_PROOF_OF_WORK}</body>`,
    `<head><title>The <p><body></title></head><body>${AKAMAI_PROOF_OF_WORK}</body>`,
    '<body><div id="sec-if-container">\n  <iframe id="sec-cpt-if"></iframe></div></body>',
    `<body><div id="sec-if-container"><iframe challenge="${token}" id="sec-cpt-if"></iframe></div></body>`
  ]) {
    const { provider, technique } = isAntibot({ statusCode: 200, html: body })
    t.is(provider, 'akamai', body)
    t.is(technique, 'javascript', body)
  }
})

test('akamai (half of the proof of work markup is not a challenge)', t => {
  for (const body of [
    '<body><div id="sec-if-container"><p>Hello</p></div></body>',
    '<body><div id="sec-if-container"><iframe id="video"></iframe></div></body>',
    '<body><div id="sec-if-container"><iframe data-id="sec-cpt-if"></iframe></div></body>',
    '<body><div id="sec-if-container"><iframe></iframe><p id="sec-cpt-if"></p></div></body>',
    '<body><div id="sec-if-container"><section id="sec-cpt-if"></section></div></body>',
    '<body><div id="main"><iframe id="sec-cpt-if"></iframe></div></body>',
    '<body><iframe id="sec-cpt-if"></iframe></body>'
  ]) {
    t.is(isAntibot({ statusCode: 200, html: body }).detected, false, body)
  }
})

test('akamai (a page with content next to a proof of work frame is not a challenge)', t => {
  const html = `<html><head><title>Women's fashion</title></head><body><main><h1>Women's fashion</h1></main>${AKAMAI_PROOF_OF_WORK}</body></html>`
  t.is(isAntibot({ statusCode: 200, html }).detected, false)
})

test('akamai (a page that holds the proof of work page as text is not a challenge)', t => {
  const quoted = `<body>${AKAMAI_PROOF_OF_WORK}</body>`
  for (const text of [
    `<!-- Example: ${quoted} -->`,
    `<script>example.textContent = '${quoted}'</script>`,
    `<style>/* ${quoted} */</style>`,
    `<title>${quoted}</title>`
  ]) {
    for (const html of [
      `<html><head>${text}</head><body><main>Docs</main></body></html>`,
      `<html><head></head><body><main>Docs</main>${text}</body></html>`
    ]) {
      t.is(isAntibot({ statusCode: 200, html }).detected, false, html)
    }
  }
})

test('akamai (a page with the proof of work page in a text field is not a challenge)', t => {
  const field = `<textarea><body>${AKAMAI_PROOF_OF_WORK}</body></textarea>`
  for (const aside of ['', '<!-- aside -->', '<script></script>']) {
    const html = `<html><head>${aside}</head><body>${aside}${field}</body></html>`
    t.is(isAntibot({ statusCode: 200, html }).detected, false, html)
  }
})

test('akamai (an article that quotes the proof of work page is not a challenge)', t => {
  const quoted = `<body>${AKAMAI_PROOF_OF_WORK}</body>`
    .replaceAll('<', '&lt;')
    .replaceAll('>', '&gt;')
  const html = `<html><head><title>Challenge Validation</title></head><body><article><pre>${quoted}</pre></article></body></html>`
  t.is(isAntibot({ statusCode: 200, html }).detected, false)
})

test('akamai (bmak.form_submit telemetry on a content page is not a challenge)', t => {
  const html =
    '<html><head><title>Shrine of Remembrance</title></head><body><form><input type="email"><input type="submit" value="Subscribe"></form><script>else if (window.bmak) { window.bmak.form_submit(); }</script></body></html>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('akamai (no antibot)', t => {
  const headers = { 'akamai-cache-status': 'HIT' }
  const result = isAntibot({ headers })
  t.is(result.detected, false)
  t.is(result.provider, null)
  t.is(result.detection, null)
})

test('akamai (edge Access Denied 403)', t => {
  const headers = {
    server: 'AkamaiGHost',
    'content-type': 'text/html',
    'akamai-grn': '0.c6d31102.1795280177.1839551e'
  }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
  t.is(result.detection, 'headers')
  t.is(result.technique, 'waf')
})

const KINSTA_EDGE_HEADERS = {
  server: 'cloudflare',
  'ki-edge': 'v=28.7.0;mv=99.9.9',
  'x-edge-location-klb': '1',
  'content-type': 'text/html',
  'set-cookie': '__cf_bm=abc; HttpOnly; Secure; Path=/; Domain=hcss.nl'
}

const KINSTA_BLOCK_HTML =
  '<html>\n<head>\n<title>Error 403 Forbidden</title>\n</head>\n<body>\n<h1>403 Forbidden</h1>\n</body>\n</html>\n'

test('kinsta (edge 403 refusal)', t => {
  const result = isAntibot({
    headers: KINSTA_EDGE_HEADERS,
    statusCode: 403,
    url: 'https://hcss.nl/wp-content/uploads/2011/04/WFF02_Issue_Brief_The_Beijing_Consensus02.pdf'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'kinsta')
  t.is(result.detection, 'headers')
  t.is(result.technique, 'waf')
})

test('kinsta (edge 403 is detected with its body too)', t => {
  const result = isAntibot({
    headers: KINSTA_EDGE_HEADERS,
    statusCode: 403,
    html: KINSTA_BLOCK_HTML
  })
  t.is(result.detected, true)
  t.is(result.provider, 'kinsta')
})

test('kinsta (the ki-edge header alone marks the edge refusal)', t => {
  const result = isAntibot({
    headers: { 'ki-edge': 'v=28.7.0;mv=99.9.9' },
    statusCode: 403
  })
  t.is(result.provider, 'kinsta')
})

test('kinsta (a captcha served on the edge 403 names the captcha provider)', t => {
  const result = isAntibot({
    headers: KINSTA_EDGE_HEADERS,
    statusCode: 403,
    html: '<script src="https://www.google.com/recaptcha/api.js"></script><div class="g-recaptcha"></div>'
  })
  t.is(result.provider, 'recaptcha')
  t.is(result.technique, 'captcha')
})

test('kinsta (a page served through the edge is not a challenge)', t => {
  t.is(
    isAntibot({ headers: KINSTA_EDGE_HEADERS, statusCode: 200 }).detected,
    false
  )
  t.is(
    isAntibot({ headers: KINSTA_EDGE_HEADERS, statusCode: 404 }).detected,
    false
  )
})

test('kinsta (a Cloudflare challenge on a Kinsta site stays Cloudflare)', t => {
  const result = isAntibot({
    headers: { ...KINSTA_EDGE_HEADERS, 'cf-mitigated': 'challenge' },
    statusCode: 403
  })
  t.is(result.provider, 'cloudflare')
  t.is(result.technique, 'javascript')
})

const SITEGROUND_CHALLENGE_HTML =
  '<html><head><meta http-equiv="refresh" content="0;/.well-known/sgcaptcha/?r=%2Fpost%2F"></meta></head></html>'

const SITEGROUND_CHALLENGE_URL =
  'https://dcfpi.org/.well-known/sgcaptcha/?r=%2Fpost%2F'

const SITEGROUND_REFRESH = content =>
  `<html><head><meta http-equiv="refresh" content="${content}"></head></html>`

const assertSiteground = (t, input, detection, technique, label) => {
  const result = isAntibot(input)
  t.is(result.detected, true, label)
  t.is(result.provider, 'siteground', label)
  t.is(result.detection, detection, label)
  t.is(result.technique, technique, label)
}

const loadSitegroundFixture = name =>
  loadFixture(path.join(__dirname, `../providers/siteground/${name}.json`))

test('siteground (the sg-captcha header marks the challenge)', t => {
  for (const statusCode of [202, 200]) {
    for (const value of ['challenge', ['challenge']]) {
      assertSiteground(
        t,
        { headers: { 'sg-captcha': value }, statusCode },
        'headers',
        'javascript',
        `${statusCode} ${JSON.stringify(value)}`
      )
    }
  }
})

test('siteground (a Refresh header to sgcaptcha marks the challenge)', t => {
  const values = [
    '0;/.well-known/sgcaptcha/?r=%2F',
    "0; URL = '/.well-known/sgcaptcha/'",
    ' .5, https://dcfpi.org/.well-known/sgcaptcha',
    '0 //dcfpi.org/.well-known/sgcaptcha#top',
    '0;\\.well-known\\sgcaptcha\\',
    '0;URL=/.WELL-KNOWN/SGCAPTCHA/',
    "0;url='/.well-known/sgcaptcha'",
    '0;url="/.well-known/sgcaptcha"',
    '0;/.well-known/sgcaptcha ',
    "0;url='/.well-known/sgcaptcha '",
    ['5', '0;/.well-known/sgcaptcha/']
  ]
  for (const refresh of values) {
    assertSiteground(
      t,
      { headers: { refresh }, statusCode: 200 },
      'headers',
      'javascript',
      JSON.stringify(refresh)
    )
  }
  assertSiteground(
    t,
    { headers: new Headers({ Refresh: '0;/.well-known/sgcaptcha/' }) },
    'headers',
    'javascript',
    'Headers instance'
  )
})

test('siteground (a Refresh header elsewhere is not a challenge)', t => {
  const values = [
    '0;/post/',
    '0/.well-known/sgcaptcha/',
    ';/.well-known/sgcaptcha/',
    'next 0;/.well-known/sgcaptcha/',
    '0;/.well-known/sgcaptcha-docs/',
    '0;/help/.well-known/sgcaptcha/',
    '0;https://dcfpi.org/help/.well-known/sgcaptcha/',
    '0;//dcfpi.org?next/.well-known/sgcaptcha/',
    '0;//dcfpi.org#next/.well-known/sgcaptcha/',
    "0;'//dcfpi.org'/.well-known/sgcaptcha/",
    '0;//dcfpi.org /.well-known/sgcaptcha/',
    '0;https:\\\\dcfpi.org\\help\\.well-known\\sgcaptcha\\',
    '0;"//dcfpi.org"/.well-known/sgcaptcha/',
    '0;//dcfpi.org>/.well-known/sgcaptcha/',
    '0;/.well-known/sgcaptcha x',
    '0;/.well-known/sgcaptcha>',
    ['5', '0;/post/']
  ]
  for (const refresh of values) {
    t.is(
      isAntibot({ headers: { refresh }, statusCode: 200 }).detected,
      false,
      JSON.stringify(refresh)
    )
  }
})

test('siteground (the redirect to sgcaptcha marks the challenge without the header)', t => {
  for (const statusCode of [202, 200]) {
    assertSiteground(
      t,
      { headers: {}, statusCode, html: SITEGROUND_CHALLENGE_HTML },
      'html',
      'javascript',
      `status ${statusCode}`
    )
  }
})

test('siteground (every meta refresh spelling a browser follows to sgcaptcha)', t => {
  const documents = [
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha/?r=%2F'),
    "<meta http-equiv='refresh' content='0;/.well-known/sgcaptcha/?r=%2F'>",
    '<meta http-equiv=refresh content=0;/.well-known/sgcaptcha/?r=%2F>',
    SITEGROUND_REFRESH("0; URL = '/.well-known/sgcaptcha/?r=%2F'"),
    SITEGROUND_REFRESH('0;url=/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0,/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0 /.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('.5;/.well-known/sgcaptcha/'),
    '<meta content="0;/.well-known/sgcaptcha/" http-equiv="refresh">',
    '<meta content="0;/.well-known/sgcaptcha/" http-equiv=refresh>',
    '<meta name="a>b" http-equiv="refresh" content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh"content="0;/.well-known/sgcaptcha/">',
    "<meta name='a' http-equiv=refresh content=0;/.well-known/sgcaptcha/>",
    '<meta content="0;/.well-known/sgcaptcha/"http-equiv=refresh>',
    SITEGROUND_REFRESH('0;https://dcfpi.org/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;//dcfpi.org/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;\\.well-known\\sgcaptcha\\'),
    SITEGROUND_REFRESH('0;https:\\\\dcfpi.org\\.well-known\\sgcaptcha\\'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha?r=%2F'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha#top'),
    '<META HTTP-EQUIV="REFRESH" CONTENT="0;/.WELL-KNOWN/SGCAPTCHA/">',
    '<meta http-equiv = "refresh" content = " 0 ; /.well-known/sgcaptcha/">',
    `\uFEFF${SITEGROUND_CHALLENGE_HTML}`,
    SITEGROUND_REFRESH("0;url='/.well-known/sgcaptcha'"),
    '<meta http-equiv=refresh content=0;/.well-known/sgcaptcha>',
    '<meta http-equiv=refresh content=0;/.well-known/sgcaptcha data-x>',
    SITEGROUND_REFRESH('0;https://dcfpi.org:8443/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha '),
    SITEGROUND_REFRESH("0;url='/.well-known/sgcaptcha ' "),
    '<meta http-equiv=refresh content=0;/.well-known/sgcaptcha'
  ]
  for (const html of documents) {
    assertSiteground(t, { statusCode: 202, html }, 'html', 'javascript', html)
  }
})

test('siteground (every script redirect to sgcaptcha)', t => {
  const documents = [
    '<script>location = "/.well-known/sgcaptcha/?r=%2F"</script>',
    "<script>window.location.href='/.well-known/sgcaptcha/'</script>",
    '<script>document.location . href = `/.well-known/sgcaptcha/`</script>',
    '<script>location.replace("https://dcfpi.org/.well-known/sgcaptcha/")</script>',
    "<script>top.location.assign( '//dcfpi.org/.well-known/sgcaptcha?r=%2F' )</script>",
    '<script>self . location = "/.well-known/sgcaptcha/"</script>',
    '<script>parent.location.href = "/.well-known/sgcaptcha/"</script>',
    '<script>globalThis.location = "/.well-known/sgcaptcha/"</script>',
    '<script>window.document.location = "/.well-known/sgcaptcha/"</script>',
    '<script>const sgsubmit_url="/.well-known/sgcaptcha/?r=%2F"</script>',
    '<script>window /* note */ .location = "/.well-known/sgcaptcha/"</script>',
    '<script>window. /* note */ location = "/.well-known/sgcaptcha/"</script>',
    '<script>location /* a */ = /* b */ "/.well-known/sgcaptcha/"</script>',
    '<script>window // note\n.location.replace("/.well-known/sgcaptcha/")</script>',
    '<script>sgsubmit_url/**/=/**/"/.well-known/sgcaptcha/"</script>',
    "<script>var sgsubmit_url = '//dcfpi.org/.well-known/sgcaptcha/'</script>",
    '<script>location = `/.well-known/sgcaptcha`</script>',
    '<script>location = "/.well-known/sgcaptcha "</script>',
    '<script>location = `/.well-known/sgcaptcha `</script>'
  ]
  for (const html of documents) {
    assertSiteground(t, { statusCode: 202, html }, 'html', 'javascript', html)
  }
})

test('siteground (a script that only mentions sgcaptcha is not a challenge)', t => {
  const documents = [
    '<script>if (location == "/.well-known/sgcaptcha/") {}</script>',
    '<script>mylocation = "/.well-known/sgcaptcha/"</script>',
    '<script>$location = "/.well-known/sgcaptcha/"</script>',
    '<script>location.search = "/.well-known/sgcaptcha/"</script>',
    '<script>location = "/.well-known/sgcaptcha-docs/"</script>',
    '<script>location = `/.well-known/sgcaptchaDocs`</script>',
    '<script>help = "/.well-known/sgcaptcha/"</script>',
    '<script>location.href.replace("/.well-known/sgcaptcha/", "")</script>',
    '<script>const record = {}; record.location = "/.well-known/sgcaptcha/"</script>',
    '<script>record /* x */ .location = "/.well-known/sgcaptcha/"</script>',
    '<script>window/*a*/;record/*b*/.location = "/.well-known/sgcaptcha/"</script>',
    '<script>record. /* x */ location = "/.well-known/sgcaptcha/"</script>',
    '<script>record. // x\n location = "/.well-known/sgcaptcha/"</script>',
    '<script>record // x\n.location = "/.well-known/sgcaptcha/"</script>',
    '<script>config /* x */ .sgsubmit_url = "/.well-known/sgcaptcha/"</script>',
    '<script>record . location = "/.well-known/sgcaptcha/"</script>',
    '<script>myWindow.location = "/.well-known/sgcaptcha/"</script>',
    '<script>window.record.location = "/.well-known/sgcaptcha/"</script>',
    '<p>The challenge sets sgsubmit_url before it loads.</p>',
    '<script>const sgsubmit_url = "/post/"</script>',
    '<script>config.sgsubmit_url = "/.well-known/sgcaptcha/"</script>',
    '<script>my_sgsubmit_url = "/.well-known/sgcaptcha/"</script>',
    '<script>location = "//dcfpi.org"/.well-known/sgcaptcha/</script>',
    '<script>location = `//dcfpi.org`/.well-known/sgcaptcha/</script>',
    '<script>location = "/.well-known/sgcaptcha`"</script>',
    '<script>location = "/.well-known/sgcaptcha x"</script>',
    '<script>location = `/.well-known/sgcaptcha x`</script>'
  ]
  for (const html of documents) {
    t.is(isAntibot({ statusCode: 200, html }).detected, false, html)
  }
})

test('siteground (a sgcaptcha path a browser does not refresh to is not a challenge)', t => {
  const documents = [
    '<div data-content="0;/.well-known/sgcaptcha/"></div>',
    '<meta name="description" content="0;/.well-known/sgcaptcha/">',
    '<meta data-http-equiv="refresh" content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh-later" content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh/x" content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh " content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv=refresh/ content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh\' content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh" data-content="0;/.well-known/sgcaptcha/">',
    '<metax http-equiv="refresh" content="0;/.well-known/sgcaptcha/">',
    '<meta http-equiv="refresh"><div content="0;/.well-known/sgcaptcha/"></div>',
    '<meta content="0;/.well-known/sgcaptcha/"><meta http-equiv="refresh">',
    '<meta name="x content=0;/.well-known/sgcaptcha/" http-equiv=refresh>',
    '<meta content="0;/.well-known/sgcaptcha/" name="x http-equiv=refresh">',
    '<meta http-equiv=refresh name=\'x content="0;/.well-known/sgcaptcha/"\'>',
    SITEGROUND_REFRESH('0;//dcfpi.org /.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;//dcfpi.org?next/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;//dcfpi.org#next/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH("0;'//dcfpi.org'/.well-known/sgcaptcha/"),
    '<meta http-equiv=refresh content=0;//dcfpi.org>/.well-known/sgcaptcha/',
    SITEGROUND_REFRESH('0/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH(';/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha-docs/'),
    SITEGROUND_REFRESH('0;/help/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;https://dcfpi.org/help/.well-known/sgcaptcha/'),
    SITEGROUND_REFRESH('0;https:\\\\dcfpi.org\\help\\.well-known\\sgcaptcha\\'),
    SITEGROUND_REFRESH('0;/.well-known/other/'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha`x'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha x'),
    SITEGROUND_REFRESH('0;/.well-known/sgcaptcha>x'),
    "<meta http-equiv=refresh content=0;/.well-known/sgcaptcha'x>",
    '<meta http-equiv=refresh content=0;/.well-known/sgcaptcha"x>'
  ]
  for (const html of documents) {
    t.is(isAntibot({ statusCode: 200, html }).detected, false, html)
  }
})

test('siteground (the javascript challenge screen served at sgcaptcha)', async t => {
  const fixture = await loadSitegroundFixture('challenge')
  t.is(fixture.statusCode, 200)
  assertSiteground(t, fixture, 'headers', 'javascript', 'with headers')
  assertSiteground(
    t,
    { statusCode: fixture.statusCode, html: fixture.html },
    'html',
    'javascript',
    'html only'
  )
  assertSiteground(
    t,
    { statusCode: fixture.statusCode, url: fixture.url },
    'url',
    'javascript',
    'url only'
  )
})

test('siteground (the image captcha served at the well-known captcha path)', async t => {
  const fixture = await loadSitegroundFixture('captcha')
  t.is(fixture.statusCode, 202)
  t.is(fixture.headers['sg-captcha'], 'challenge')
  assertSiteground(t, fixture, 'html', 'captcha', 'full response')
  assertSiteground(
    t,
    { headers: fixture.headers, statusCode: fixture.statusCode },
    'headers',
    'javascript',
    'headers only'
  )
  assertSiteground(
    t,
    { headers: fixture.headers, url: fixture.url },
    'url',
    'captcha',
    'headers and url'
  )
  assertSiteground(
    t,
    { statusCode: fixture.statusCode, html: fixture.html },
    'html',
    'captcha',
    'html only'
  )
  assertSiteground(
    t,
    { statusCode: fixture.statusCode, url: fixture.url },
    'url',
    'captcha',
    'url only'
  )
})

test('siteground (every image source spelling under the well-known captcha path)', t => {
  const documents = [
    '<img src="/.well-known/captcha/343/botdetect/?get=image">',
    "<img src='/.well-known/captcha/343/botdetect/?get=image'>",
    '<img alt=x src=/.well-known/captcha/343/botdetect/>',
    '<IMG SRC="/.WELL-KNOWN/CAPTCHA/343/">',
    '<img src="https://dcfpi.org/.well-known/captcha/343/">',
    '<img src="//dcfpi.org/.well-known/captcha/343/">',
    '<img src="\\.well-known\\captcha\\343">',
    '<img src="/.well-known/captcha">',
    '<img src="/.well-known/captcha?get=image">',
    '<img alt="x" src = "/.well-known/captcha/343/">',
    '<img alt="a > b" src="/.well-known/captcha/343/">',
    '<img alt="x"src="/.well-known/captcha/343/">',
    '<img srcset="/.well-known/captcha/343/ 1x">',
    '<img srcset="/a.png 1x, /.well-known/captcha/343/ 2x">',
    '<picture><source srcset="/.well-known/captcha/343/"></picture>',
    '<input type="image" src="/.well-known/captcha/343/">',
    '<input src="/.well-known/captcha/343/" type=image>',
    "<input alt='a' type=image src=/.well-known/captcha/343/>",
    '<input alt="a"type="image" src="/.well-known/captcha/343/">',
    '<input alt="a>b" type="image" src="/.well-known/captcha/343/">',
    "<input type='IMAGE' src=/.well-known/captcha/343/>",
    '<input type=image src=/.well-known/captcha/343/>',
    '<img src=" /.well-known/captcha/343/">',
    '<img srcset=" /.well-known/captcha/343/ 1x">',
    "<img src='/.well-known/captcha'>",
    '<img src=/.well-known/captcha>',
    '<img srcset="/.well-known/captcha 1x">',
    '<img src="/.well-known/captcha#x">',
    '<img src="//dcfpi.org:8443/.well-known/captcha/343/">',
    '<img src="/.well-known/captcha ">',
    '<img srcset=/.well-known/captcha>',
    '<img src=/.well-known/captcha alt=x>',
    '<img src=/.well-known/captcha',
    '<img srcset="/.well-known/captcha, /other.png 2x">',
    '<img srcset="/.well-known/captcha,">',
    '<img srcset=/.well-known/captcha,>',
    '<img srcset="/a.png 1x, /.well-known/captcha 2x">'
  ]
  for (const html of documents) {
    assertSiteground(t, { statusCode: 202, html }, 'html', 'captcha', html)
  }
})

test('siteground (the well-known captcha path outside an image source is not a challenge)', t => {
  const documents = [
    '<a href="/.well-known/captcha/">Help</a>',
    '<img data-src="/.well-known/captcha/343/">',
    '<img src="/static/.well-known/captcha/343.png">',
    '<img src="/.well-known/captcha-docs/343.png">',
    '<p>src=/.well-known/captcha/</p>',
    '<imgx src="/.well-known/captcha/343/">',
    '<img alt="x"><span src="/.well-known/captcha/343/"></span>',
    '<img alt="x src=/.well-known/captcha/343/" src="/logo.png">',
    '<img alt=\'x srcset="/.well-known/captcha/343/"\' src=/logo.png>',
    '<input alt="type=image" src="/.well-known/captcha/343/">',
    '<input alt=\'type="image"\' src="/.well-known/captcha/343/">',
    '<img alt="x src=/.well-known/captcha/343/>',
    '<input type="text" src="/.well-known/captcha/343/">',
    '<input type="image-x" src="/.well-known/captcha/343/">',
    '<input type="image/png" src="/.well-known/captcha/343/">',
    '<input type="image " src="/.well-known/captcha/343/">',
    '<input type=image/ src="/.well-known/captcha/343/">',
    '<input type="image\' src="/.well-known/captcha/343/">',
    '<input data-type="image" src="/.well-known/captcha/343/">',
    '<img src="x, /.well-known/captcha/343/">',
    '<img data-srcset="/.well-known/captcha/343/">',
    '<input src="/.well-known/captcha/343/"><input type="image">',
    '<img srcset="/a.png 1x"> , /.well-known/captcha/343/',
    '<img src="https://dcfpi.org/help/.well-known/captcha/343/">',
    '<img src="//dcfpi.org /.well-known/captcha/343/">',
    '<img src="//dcfpi.org?next/.well-known/captcha/343/">',
    '<img src="//dcfpi.org#next/.well-known/captcha/343/">',
    '<img src="//dcfpi.org"/.well-known/captcha/343/>',
    "<img src='//dcfpi.org'/.well-known/captcha/343/>",
    '<img src=//dcfpi.org>/.well-known/captcha/343/',
    '<img src="/.well-known/captcha`/343/">',
    '<img src="/.well-known/captcha x">',
    '<img src="/.well-known/captcha>x">',
    "<img src=/.well-known/captcha'x>",
    '<img srcset=/.well-known/captcha"x>',
    '<img srcset="/.well-known/captcha,x 2x">',
    '<img src="/.well-known/captcha, /other.png">'
  ]
  for (const html of documents) {
    t.is(isAntibot({ statusCode: 200, html }).detected, false, html)
  }
})

const SLEEP_MS = 100

const millisecondsSlept = () => {
  const start = cpuMilliseconds()
  Atomics.wait(new Int32Array(new SharedArrayBuffer(4)), 0, 0, SLEEP_MS)
  return cpuMilliseconds() - start
}

const testWithThreadCpuUsage = process.threadCpuUsage ? test.serial : test.skip

testWithThreadCpuUsage('the linearity clock ignores time off the CPU', t => {
  t.true(millisecondsSlept() < SLEEP_MS / 2)
})

test.serial(
  'the linearity clock is the wall clock without threadCpuUsage',
  t => {
    const { threadCpuUsage } = process
    process.threadCpuUsage = undefined
    try {
      t.true(millisecondsSlept() > SLEEP_MS / 2)
    } finally {
      process.threadCpuUsage = threadCpuUsage
    }
  }
)

test('siteground (the regexes stay linear on adversarial html)', t => {
  for (const html of [
    `<meta http-equiv=refresh ${'content=0 /.well-known/sgcaptchaX '.repeat(
      20000
    )}`,
    `<meta ${'a'.repeat(200000)}${' content=0;/.well-known/sgcaptchaX'.repeat(
      5000
    )}`,
    `<meta http-equiv=refresh content="${`0${' '.repeat(
      200
    )}/.well-known/sgcaptchaX`.repeat(2000)}`,
    `<script>${`location${' '.repeat(100)}=${' '.repeat(
      100
    )}"/.well-known/sgcaptchaX`.repeat(2000)}`,
    `<img ${'src=/.well-known/captchaX '.repeat(20000)}`,
    `<img ${'a'.repeat(200000)}${' src=/.well-known/captchaX'.repeat(5000)}`,
    `<img srcset="${', '.repeat(50000)}/.well-known/captchaX`,
    `<script>${'window.'.repeat(50000)}location = "/.well-known/sgcaptchaX"`,
    `<img ${'"a" src=/.well-known/captchaX '.repeat(20000)}`,
    `<meta http-equiv=refresh ${'"a" content=0;/.well-known/sgcaptchaX '.repeat(
      20000
    )}`,
    `<img ${'" src=/.well-known/captchaX '.repeat(20000)}`,
    `<img ${`"${'a'.repeat(1900)}" src=/.well-known/captchaX `.repeat(300)}`,
    `<script>${`window/*${'x'.repeat(
      900
    )}*/.location="/.well-known/sgcaptchaX";`.repeat(500)}`,
    `.${' '.repeat(200)}location = "/.well-known/sgcaptcha/";`.repeat(3000),
    'x.sgsubmit_url = "/.well-known/sgcaptcha/";'.repeat(20000),
    '<input /.well-known/captcha/ '.repeat(20000)
  ]) {
    const start = cpuMilliseconds()
    t.is(isAntibot({ html }).detected, false)
    const elapsed = cpuMilliseconds() - start
    t.true(elapsed < LINEAR_SCAN_BUDGET_MS, html.slice(0, 80))
  }
})

test('siteground (landing on the well-known captcha url marks the image captcha)', t => {
  const urls = [
    'https://dcfpi.org/.well-known/captcha/?r=%2Fpost%2F',
    'https://dcfpi.org/.well-known/captcha',
    'https://dcfpi.org/.well-known/captcha?r=%2F',
    'https://dcfpi.org/.well-known/captcha#top',
    'http://dcfpi.org/.well-known/CAPTCHA/'
  ]
  for (const url of urls) {
    assertSiteground(t, { statusCode: 202, url }, 'url', 'captcha', url)
  }
  for (const url of [
    'https://dcfpi.org/.well-known/captcha-docs',
    'https://dcfpi.org/help/.well-known/captcha/',
    'https://dcfpi.org/?next=/.well-known/captcha/'
  ]) {
    t.is(isAntibot({ statusCode: 200, url }).detected, false, url)
  }
})

test('siteground (landing on the sgcaptcha url marks the challenge)', t => {
  const urls = [
    SITEGROUND_CHALLENGE_URL,
    'https://dcfpi.org/.well-known/sgcaptcha/',
    'https://dcfpi.org/.well-known/sgcaptcha',
    'https://dcfpi.org/.well-known/sgcaptcha?r=%2Fpost%2F',
    'https://dcfpi.org/.well-known/sgcaptcha#top',
    'https://dcfpi.org/.well-known/sgcaptcha/submit',
    'http://dcfpi.org/.well-known/sgcaptcha/',
    'https://dcfpi.org/.well-known/SGCAPTCHA/?r=%2Fpost%2F',
    `\uFEFF${SITEGROUND_CHALLENGE_URL}`
  ]
  for (const statusCode of [202, 200]) {
    for (const url of urls) {
      assertSiteground(
        t,
        { statusCode, url },
        'url',
        'javascript',
        `${statusCode} ${url}`
      )
    }
  }
})

test('siteground (sgcaptcha outside the well-known pathname is not a challenge)', t => {
  const urls = [
    'https://dcfpi.org/search?next=/.well-known/sgcaptcha/',
    'https://dcfpi.org?next=/.well-known/sgcaptcha/',
    'https://dcfpi.org#/.well-known/sgcaptcha/',
    'https://dcfpi.org/help/.well-known/sgcaptcha/',
    `https://dcfpi.org/proxy?next=${SITEGROUND_CHALLENGE_URL}`,
    'https://dcfpi.org/.well-known/sgcaptcha-docs',
    'https://dcfpi.org/xwell-known/sgcaptcha/',
    'https:///.well-known/sgcaptcha/'
  ]
  for (const url of urls) {
    t.is(isAntibot({ statusCode: 200, url }).detected, false, url)
  }
})

test('siteground (a page from a SiteGround site is not a challenge)', t => {
  for (const statusCode of [200, 202]) {
    t.is(
      isAntibot({
        headers: { server: 'nginx', 'x-proxy-cache-info': 'DT:1' },
        statusCode,
        html: '<html><head><title>Post</title></head></html>'
      }).detected,
      false,
      `status ${statusCode}`
    )
  }
  for (const html of [
    '<html><body><a href="/.well-known/sgcaptcha/">Help</a></body></html>',
    '<html><body><p>0;/.well-known/sgcaptcha/</p></body></html>'
  ]) {
    t.is(
      isAntibot({ headers: {}, statusCode: 200, html }).detected,
      false,
      html
    )
  }
  for (const value of ['off', ['off']]) {
    t.is(
      isAntibot({ headers: { 'sg-captcha': value }, statusCode: 200 }).detected,
      false,
      JSON.stringify(value)
    )
  }
})

const ELSEVIER_COOKIE_ABSENT_URL =
  'https://secure.jbs.elsevierhealth.com/action/cookieAbsent'

const ELSEVIER_ARTICLE_URL =
  'https://www.jaad.org/article/S0190-9622(23)01107-6/abstract'

const ELSEVIER_ARTICLE_HTML = `<html><head><title>Atopic dermatitis outcomes - Journal of the American Academy of Dermatology</title><meta name="service_name" content="article"/><link rel="canonical" href="${ELSEVIER_ARTICLE_URL}"><script>var cookieCheck = "${ELSEVIER_COOKIE_ABSENT_URL}";</script></head><body><h1>Atopic dermatitis outcomes</h1></body></html>`

const ELSEVIER_MARKER_HTML =
  '<meta name="service_name" content="cookieAbsent"/>'

test('elsevier (cookieAbsent placeholder served after the redirect)', async t => {
  const fixture = await loadFixture(
    path.join(__dirname, '../providers/elsevier/failed.json')
  )
  const result = isAntibot(fixture)
  t.is(result.detected, true)
  t.is(result.provider, 'elsevier')
  t.is(result.detection, 'html')
  t.is(result.technique, 'cookie')
})

test('elsevier (landing on the cookieAbsent url is enough)', t => {
  const result = isAntibot({ statusCode: 200, url: ELSEVIER_COOKIE_ABSENT_URL })
  t.is(result.detected, true)
  t.is(result.provider, 'elsevier')
  t.is(result.detection, 'url')
  t.is(result.technique, 'cookie')
})

test('elsevier (an article that links to the cookie check is not a challenge)', t => {
  const result = isAntibot({
    statusCode: 200,
    html: ELSEVIER_ARTICLE_HTML,
    url: ELSEVIER_ARTICLE_URL
  })
  t.is(result.detected, false)
})

test('elsevier (cookieAbsent url keeps its query, hash, slash, scheme, case, and host)', t => {
  const urls = [
    'https://secure.jbs.elsevierhealth.com/action/cookieAbsent?redirect=1',
    'https://secure.jbs.elsevierhealth.com/action/cookieAbsent#top',
    'https://secure.jbs.elsevierhealth.com/action/cookieAbsent/',
    'http://secure.jbs.elsevierhealth.com/action/cookieAbsent',
    'https://secure.jbs.elsevierhealth.com/action/cookieabsent',
    'https://journals.elsevierhealth.com/action/cookieAbsent',
    `\uFEFF${ELSEVIER_COOKIE_ABSENT_URL}`
  ]
  for (const url of urls) {
    const result = isAntibot({ statusCode: 200, url })
    t.is(result.provider, 'elsevier', url)
    t.is(result.detection, 'url', url)
  }
})

test('elsevier (cookieAbsent outside the pathname is not a challenge)', t => {
  const urls = [
    'https://secure.jbs.elsevierhealth.com/action/showLogin?next=/action/cookieAbsent',
    'https://secure.jbs.elsevierhealth.com/action/cookieAbsentExtra',
    'https://secure.jbs.elsevierhealth.com/help/action/cookieAbsent',
    'https://secure.jbs.elsevierhealth.com?next=/action/cookieAbsent',
    'https://secure.jbs.elsevierhealth.com#/action/cookieAbsent',
    `https://secure.jbs.elsevierhealth.com/action/showLogin?next=${ELSEVIER_COOKIE_ABSENT_URL}`,
    'https://www.jaad.org/action/cookieAbsent'
  ]
  for (const url of urls) {
    t.is(isAntibot({ statusCode: 200, url }).detected, false, url)
  }
})

test('elsevier (a non-string url is ignored and the placeholder html still matches)', t => {
  t.is(isAntibot({ statusCode: 200, url: 1 }).detected, false)
  const result = isAntibot({
    statusCode: 200,
    html: ELSEVIER_MARKER_HTML,
    url: 1
  })
  t.is(result.provider, 'elsevier')
  t.is(result.detection, 'html')
})

test('elsevier (the cookieAbsent service marker alone is the placeholder)', t => {
  const result = isAntibot({
    statusCode: 200,
    html: ELSEVIER_MARKER_HTML,
    url: ELSEVIER_ARTICLE_URL
  })
  t.is(result.provider, 'elsevier')
  t.is(result.detection, 'html')
})

test('akamai (WAF failover page served from NetStorage)', t => {
  const headers = { server: 'AkamaiNetStorage', 'content-type': 'text/html' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
  t.is(result.detection, 'headers')
})

test('akamai (expired signed URL is the origin refusing, not a challenge)', t => {
  const headers = {
    server: 'AkamaiGHost',
    'content-type': 'text/html',
    'x-cache': 'TCP_DENIED from a2-16-8-141.deploy.akamaitechnologies.com',
    'x-tt-trace-tag': 'id=16;cdn-cache=hit;type=static',
    'x-failure-reason': 'failure-expired'
  }
  const html =
    '<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>' +
    '<P>https&#58;&#47;&#47;errors&#46;edgesuite&#46;net&#47;18&#46;8d081002</P></BODY></HTML>'
  const result = isAntibot({
    headers,
    html,
    statusCode: 403,
    url: 'https://p16-common-sign.tiktokcdn-us.com/tos-useast2a-p-0037-euttp/owHQr6yODQsxuvleAiFAeejIcEfyL5GIE3g0IL~tplv-tiktokx-origin.image?x-expires=1791666000&x-signature=00p3OdVR222ztUPtZagnptSNDRY%3D'
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('akamai (edge server header name and repeated value)', t => {
  const canonical = isAntibot({
    headers: { Server: 'AkamaiGHost' },
    statusCode: 403
  })
  t.is(canonical.provider, 'akamai')
  t.is(canonical.detection, 'headers')
  const repeated = isAntibot({
    headers: { server: ['AkamaiNetStorage'] },
    statusCode: 403
  })
  t.is(repeated.provider, 'akamai')
  t.is(repeated.detection, 'headers')
  const mixed = isAntibot({
    headers: { server: ['nginx', 'AkamaiGHost'] },
    statusCode: 403
  })
  t.is(mixed.provider, 'akamai')
  t.is(mixed.detection, 'headers')
  t.is(
    isAntibot({ headers: { server: ['nginx'] }, statusCode: 403 }).detected,
    false
  )
})

test('akamai (edge server header on a non-403 is not a block)', t => {
  const headers = { server: 'AkamaiGHost', 'content-type': 'text/html' }
  for (const statusCode of [200, 301, 404, 503]) {
    const result = isAntibot({ headers, statusCode })
    t.is(result.detected, false, `statusCode ${statusCode}`)
  }
})

test('akamai (a 403 the origin sent through Akamai is not a block)', t => {
  const headers = { server: 'nginx', 'akamai-grn': '0.c6d31102.1795280177' }
  t.is(isAntibot({ headers, statusCode: 403 }).detected, false)
})

test('akamai (origin on an Akamai network never answered)', t => {
  for (const asn of [20940, 16625, '20940', '16625']) {
    const result = isAntibot({ url: 'https://www.viviennewestwood.com/', asn })
    t.is(result.detected, true, `asn ${asn}`)
    t.is(result.provider, 'akamai')
    t.is(result.detection, 'asn')
    t.is(result.technique, 'waf')
  }
  t.is(isAntibot({ asn: 20940, statusCode: null }).detection, 'asn')
  t.is(isAntibot({ asn: 20940, status: null }).detection, 'asn')
})

test('akamai (an origin on an Akamai network that answered is judged by its answer)', t => {
  const headers = { server: 'Apache', 'akamai-cache-status': 'Miss from child' }
  for (const statusCode of [200, 404, 504]) {
    const result = isAntibot({ headers, statusCode, asn: 20940 })
    t.is(result.detected, false, `statusCode ${statusCode}`)
  }
  t.is(isAntibot({ headers, status: 200, asn: 20940 }).detected, false)
  t.is(
    isAntibot({ headers, statusCode: null, status: 200, asn: 20940 }).detected,
    false
  )
})

test('asn (an empty value is not autonomous system 0)', t => {
  const detect = isAntibot.createDetector({
    providers: [
      {
        name: 'zero',
        detections: [{ type: 'asn', technique: 'waf', rules: [{ asn: 0 }] }]
      }
    ]
  })
  t.is(detect({ asn: '' }).detected, false)
  t.is(detect({ asn: 'AS' }).detected, false)
  t.is(detect({ asn: 0 }).detection, 'asn')
  t.is(detect({ asn: '0' }).detection, 'asn')
  t.is(detect({ asn: 'AS0' }).detection, 'asn')
})

test('asn (an unanswered origin off Akamai is not a block)', t => {
  t.is(isAntibot({ asn: 13335 }).detected, false)
  t.is(isAntibot({ asn: undefined }).detected, false)
  t.is(isAntibot({ asn: '' }).detected, false)
  t.is(isAntibot({}).detected, false)
})

test('akamai (a more specific provider behind the Akamai edge keeps the verdict)', t => {
  const server = 'AkamaiGHost'
  const cases = [
    [{ 'set-cookie': '_abck=x; path=/' }, 'akamai', 'cookies', 'cookie'],
    [{ 'set-cookie': 'datadome=abc; path=/' }, 'datadome', 'cookies', 'cookie'],
    [{ 'set-cookie': '_px3=abc; path=/' }, 'perimeterx', 'cookies', 'cookie'],
    [{ 'x-cache': 'Error from cloudfront' }, 'cloudfront', 'headers', 'waf']
  ]
  for (const [headers, provider, detection, technique] of cases) {
    const result = isAntibot({
      headers: { server, ...headers },
      statusCode: 403
    })
    t.deepEqual(
      result,
      { detected: true, provider, detection, technique },
      provider
    )
  }
  const html = '<script src="https://js.hcaptcha.com/1/api.js"></script>'
  const result = isAntibot({ headers: { server }, html, statusCode: 403 })
  t.is(result.provider, 'hcaptcha')
})

test('asn (origin network written as AS<number>)', t => {
  t.is(isAntibot({ asn: 'AS20940' }).detection, 'asn')
  t.is(isAntibot({ asn: 'as16625' }).detection, 'asn')
  t.is(isAntibot({ asn: '\uFEFFAS20940' }).detection, 'asn')
  t.is(isAntibot({ asn: ' AS20940' }).detection, 'asn')
})

test('asn (a malformed rule is rejected instead of matching every unanswered request)', t => {
  const detector = rules => () =>
    isAntibot.createDetector({
      providers: [{ name: 'bad', detections: [{ type: 'asn', rules }] }]
    })
  for (const rules of [[{}], [{ asn: '64500' }], [{ asn: 1.5 }]]) {
    t.throws(detector(rules), { message: 'Invalid asn rule shape' })
  }
  t.throws(
    () =>
      isAntibot.createDetector({
        providers: [
          {
            name: 'bad',
            detections: [
              { type: 'asn', statusCodes: [403], rules: [{ asn: 1 }] }
            ]
          }
        ]
      }),
    { message: 'An asn detection cannot be gated by statusCodes' }
  )
  t.throws(
    () =>
      isAntibot.createDetector({
        providers: [
          {
            name: 'bad',
            detections: [{ type: 'asn', statusCodes: [], rules: [{ asn: 1 }] }]
          }
        ]
      }),
    { message: 'An asn detection cannot be gated by statusCodes' }
  )
})

test('fallback (a fallback detection waits for every other provider)', t => {
  const detect = isAntibot.createDetector({
    providers: [
      {
        name: 'weak',
        detections: [
          {
            type: 'headers',
            fallback: true,
            rules: [{ header: 'server', equals: 'edge' }]
          }
        ]
      },
      {
        name: 'strong',
        detections: [{ type: 'html', rules: [{ contains: 'challenge' }] }]
      }
    ]
  })
  const headers = { server: 'edge' }
  t.is(detect({ headers, html: 'challenge' }).provider, 'strong')
  t.is(detect({ headers }).provider, 'weak')
})

test('asn (custom detector rule)', t => {
  const detect = isAntibot.createDetector({
    providers: [
      {
        name: 'acme',
        detections: [{ type: 'asn', technique: 'waf', rules: [{ asn: 64500 }] }]
      }
    ]
  })
  t.deepEqual(detect({ asn: '64500' }), {
    detected: true,
    provider: 'acme',
    detection: 'asn',
    technique: 'waf'
  })
  t.is(detect({ asn: 64500, statusCode: 200 }).detected, false)
  t.is(detect({ asn: 64501 }).detected, false)
})

test('datadome (x-dd-b header)', t => {
  for (const value of ['1', '2']) {
    const headers = { 'x-dd-b': value }
    const result = isAntibot({ headers })
    t.is(result.detected, true, `should detect datadome for x-dd-b=${value}`)
    t.is(result.provider, 'datadome')
  }
})

test('datadome (x-datadome header)', t => {
  const headers = { 'x-datadome': 'test' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'datadome')
})

test('datadome (x-datadome protected is not enough)', t => {
  const headers = { 'x-datadome': 'protected' }
  const result = isAntibot({ headers })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('datadome (x-datadome-cid header)', t => {
  const headers = { 'x-datadome-cid': 'abc123' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'datadome')
})

test('datadome (set-cookie on a blocking status)', t => {
  const headers = { 'set-cookie': 'datadome=abc123; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'datadome')
})

test('datadome (set-cookie on a content page is not enough)', t => {
  const headers = { 'set-cookie': 'datadome=abc123; path=/' }
  const html =
    '<html><head><title>Hindustan Power closes financing</title></head><body><article><p>Hindustan Power has closed financing for a 435MWp solar project in India.</p></article></body></html>'
  const result = isAntibot({ headers, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('datadome (captcha-delivery interstitial)', t => {
  const html =
    "<html><head><title>example.com</title></head><body><p>Please enable JS and disable any ad blocker</p><script>var dd={'host':'geo.captcha-delivery.com'}</script><script src=\"https://ct.captcha-delivery.com/c.js\"></script></body></html>"
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'datadome')
})

test('perimeterx (header)', t => {
  const headers = { 'x-px-authorization': 'test' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'perimeterx')
})

test('perimeterx (html hold-button challenge)', t => {
  const html =
    '<title>Robot or human?</title><div id="px-captcha"></div><script>window._pxAppId="PXu6b0qd2S";var captchajs="/px/"+window._pxAppId+"/captcha/captcha.js"</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'perimeterx')
  t.is(result.detection, 'html')
})

test('perimeterx (html _pxAction)', t => {
  const html = '<script>var _pxAction = "c";</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'perimeterx')
})

test('perimeterx (no false positive for sensor snippet on a content page)', t => {
  const html =
    '<title>Coolcold Laptop Cooling Pad - Walmart.com</title><article>6 Quiet Fans</article><script>window._pxAppId=\'PXu6b0qd2S\'</script><script src="/px/PXu6b0qd2S/init.js"></script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('perimeterx (no false positive for pxInit on a content page)', t => {
  const html = '<title>Product</title><script>pxInit();</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('perimeterx (no false positive for Robot or human in page copy)', t => {
  const html =
    '<title>Coolcold Laptop Cooling Pad - Walmart.com</title><p>Robot or human? Great cooling pad.</p><script>window._pxAppId="PXu6b0qd2S"</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('perimeterx (walmart /blocked url)', t => {
  const result = isAntibot({
    url: 'https://www.walmart.com/blocked?url=L2lwL3Rlc3Q&uuid=1',
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'perimeterx')
  t.is(result.detection, 'url')
})

test('perimeterx (_px3 set-cookie on a blocking status)', t => {
  const headers = { 'set-cookie': '_px3=abc123; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'perimeterx')
})

test('perimeterx (_pxhd set-cookie on a content page is not enough)', t => {
  const headers = { 'set-cookie': '_pxhd=abc123; path=/' }
  const html =
    '<html><head><title>A Purple Evening event returns for Ravens female fans - WBAL</title></head><body><article><p>A Purple Evening event returns for Ravens female fans.</p></article></body></html>'
  const result = isAntibot({ headers, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('shapesecurity (header)', t => {
  const headers = { 'x-abc12345-a': 'test' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'shapesecurity')
  t.is(result.technique, 'javascript')
})

test('shapesecurity (html)', t => {
  const html = '<script>shapesecurity.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'shapesecurity')
})

test('shapesecurity (no false positive for bare mention)', t => {
  const html = '<p>shapesecurity (now F5) writeup</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('kasada (header)', t => {
  const headers = { 'x-kasada': 'test' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'kasada')
})

test('kasada (x-kpsdk-ct header on a refusal)', t => {
  const headers = { server: 'CloudFront', 'x-kpsdk-ct': 'token' }
  for (const statusCode of [403, 429]) {
    const result = isAntibot({ headers, statusCode })
    t.is(result.detected, true)
    t.is(result.provider, 'kasada')
    t.is(result.technique, 'javascript')
  }
})

test('kasada (x-kpsdk-ct header on a served page is not a block)', t => {
  const headers = { 'x-kpsdk-ct': 'token' }
  t.is(isAntibot({ headers, statusCode: 200 }).detected, false)
})

test('kasada (a refusal that only exposes the header name is not kasada)', t => {
  const headers = { 'access-control-expose-headers': 'x-kpsdk-ct,x-kpsdk-r' }
  t.is(isAntibot({ headers, statusCode: 429 }).detected, false)
})

test('kasada (html)', t => {
  const html = '<script>__kasada.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'kasada')
})

test('imperva (header)', t => {
  const headers = { 'x-cdn': 'Incapsula' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
})

test('imperva (fronting headers on a served page are not a block)', t => {
  const headers = { 'x-cdn': 'Incapsula', 'x-iinfo': '39-6829515-6829577 NNYN' }
  const html = '<html><body>real content</body></html>'
  for (const statusCode of [200, 301, 404]) {
    const result = isAntibot({ headers, html, statusCode })
    t.is(result.detected, false, `statusCode ${statusCode}`)
  }
})

test('imperva (challenge interstitial is a block on a 200)', t => {
  const html =
    '<html><head><script src="/_Incapsula_Resource?SWJIYLWA=5074a744e2e3d891814e9a2dace20bd4,719d34d31c8e3a6e6fffd425f7e032f3"></script></head><body></body></html>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
  t.is(result.technique, 'javascript')
})

test('imperva (telemetry script on a served page is not a block)', t => {
  const html =
    '<html><body>real content<script src="/_Incapsula_Resource?SWJIYLWA=719d34d31c8e3a6e6fffd425f7e032f3&ns=1&cb=673101135"></script></body></html>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('imperva (html with incapsula)', t => {
  const html = '<script>incapsula.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
})

test('imperva (html with imperva)', t => {
  const html = '<script>imperva.protect();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
})

test('imperva (no false positive for bare mention)', t => {
  const html =
    '<footer>Security powered by Imperva</footer><p>We migrated from Incapsula.</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('imperva (incap_ses_ set-cookie)', t => {
  const headers = { 'set-cookie': 'incap_ses_123=abc; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
})

test('imperva (incap_ses_ on a served page is not a block)', t => {
  const headers = { 'set-cookie': 'incap_ses_123=abc; path=/' }
  const result = isAntibot({
    headers,
    html: '<html>ok</html>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('imperva (visid_incap_ set-cookie)', t => {
  const headers = { 'set-cookie': 'visid_incap_456=xyz; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
})

test('imperva (visid_incap_ on a served page is not a block)', t => {
  const headers = { 'set-cookie': 'visid_incap_456=xyz; path=/' }
  const result = isAntibot({
    headers,
    html: '<html>ok</html>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('imperva (reese84 set-cookie)', t => {
  const headers = { 'set-cookie': 'reese84=abc123; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'imperva')
})

test('imperva (reese84 on a served page is not a block)', t => {
  const headers = { 'set-cookie': 'reese84=abc123; path=/' }
  const result = isAntibot({
    headers,
    html: '<html>ok</html>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('reblaze (rbzid set-cookie)', t => {
  const headers = { 'set-cookie': 'rbzid=abc123; path=/' }
  for (const statusCode of [202, 400, 403, 405, 429, 503]) {
    const result = isAntibot({ headers, statusCode })
    t.is(result.detected, true)
    t.is(result.provider, 'reblaze')
  }
})

test('reblaze (rbzsessionid set-cookie)', t => {
  const headers = { 'set-cookie': 'rbzsessionid=xyz; path=/' }
  for (const statusCode of [202, 400, 403, 405, 429, 503]) {
    const result = isAntibot({ headers, statusCode })
    t.is(result.detected, true)
    t.is(result.provider, 'reblaze')
  }
})

test('reblaze (no false positive for rbzid or rbzsessionid on a served page or without a status)', t => {
  for (const cookie of ['rbzid=abc123; path=/', 'rbzsessionid=xyz; path=/']) {
    const headers = { 'set-cookie': cookie }
    for (const statusCode of [undefined, 200]) {
      t.is(
        isAntibot({ headers, html: '<html>ok</html>', statusCode }).detected,
        false
      )
    }
  }
})

test('reblaze (html wall on a 200 is still detected)', t => {
  const result = isAntibot({
    html: '<p>Protected by Reblaze</p>',
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'reblaze')
  t.is(result.detection, 'html')
})

test('reblaze (html)', t => {
  const html = '<p>Protected by Reblaze</p>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'reblaze')
  t.is(result.detection, 'html')
})

test('reblaze (no false positive for bare mention)', t => {
  const html = '<p>Reblaze vs Cloudflare comparison</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('cheq (html CheqSdk on a blocking status)', t => {
  const html = '<script>CheqSdk.init();</script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'cheq')
})

test('cheq (html cheqzone.com on a blocking status)', t => {
  const html = '<script src="https://ob.cheqzone.com/script.js"></script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'cheq')
})

test('cheq (SDK preconnect on a 200 content page is not a block)', t => {
  const html =
    '<title>FlashArray | Everpure</title><article>Unified block storage</article><link rel="preconnect" href="//obs.cheqzone.com"/>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('cheq (url cheqzone.com)', t => {
  const url = 'https://ob.cheqzone.com/script.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'cheq')
  t.is(result.detection, 'url')
})

test('cheq (url cheq.ai)', t => {
  const url = 'https://cheq.ai/api/verify'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'cheq')
})

test('sucuri (html)', t => {
  const html = '<p>Sucuri Website Firewall - Access Denied</p>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'sucuri')
})

test('sucuri (no false positive for badge / bare mention)', t => {
  const html = '<a href="https://sitecheck.sucuri.net/">Scanned by Sucuri</a>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('threatmetrix (html)', t => {
  const html = '<script>ThreatMetrix.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'threatmetrix')
})

test('threatmetrix (url fp/check.js)', t => {
  const url = 'https://example.com/fp/check.js?org_id=abc'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'threatmetrix')
})

test('threatmetrix (html, not a false positive on config keys)', t => {
  // Netflix embeds feature-flag config keys mentioning threatmetrix in the page
  // JSON. These are not an antibot challenge: the device-profiling tag is only
  // active when the ThreatMetrix JS API is invoked (e.g. ThreatMetrix.init()).
  const html =
    '{"enable.threatmetrix.debug":true,"enable.threatmetrix.onload.timeout":6000}'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('meetrics (html)', t => {
  const html = '<script>meetricsGlobal.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'meetrics')
})

test('meetrics (url)', t => {
  const url = 'https://s418.mxcdn.net/bb-mx/serve/meetrics.com/script'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'meetrics')
})

test('meetrics (no false positive for bare mention)', t => {
  const html =
    '<script>var x={"vendor":"meetrics"}</script><h1>Real article</h1>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('ocule (html)', t => {
  const html = '<script src="https://proxy.ocule.co.uk/script.js"></script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'ocule')
})

test('ocule (url)', t => {
  const url = 'https://proxy.ocule.co.uk/script.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'ocule')
})

test('recaptcha (url with recaptcha/api)', t => {
  const url = 'https://www.google.com/recaptcha/api.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'recaptcha')
})

const GOOGLE_SORRY_PAGE =
  '<html><head><meta http-equiv="content-type" content="text/html; charset=utf-8"/><title>Sorry...</title><style> body { font-family: verdana, arial, sans-serif; background-color: #fff; color: #000; }</style></head><body><div><table><tr><td><b><font face=sans-serif size=10><font color=#4285f4>G</font><font color=#ea4335>o</font><font color=#fbbc05>o</font><font color=#4285f4>g</font><font color=#34a853>l</font><font color=#ea4335>e</font></font></b></td><td style="text-align: left; vertical-align: bottom; padding-bottom: 15px; width: 50%"><div style="border-bottom: 1px solid #dfdfdf;">Sorry...</div></td></tr></table></div><div style="margin-left: 4em;"><h1>We\'re sorry...</h1><p>... but your computer or network may be sending automated queries. To protect our users, we can\'t process your request right now.</p></div><div style="margin-left: 4em;">See <a href="https://support.google.com/websearch/answer/86640">Google Help</a> for more information.<br/><br/></div><div style="text-align: center; border-top: 1px solid #dfdfdf;"><a href="https://www.google.com">Google Home</a></div></body></html>'

test('google (automated queries page)', t => {
  for (const statusCode of [403, 429, 503]) {
    const result = isAntibot({ html: GOOGLE_SORRY_PAGE, statusCode })
    t.is(result.detected, true)
    t.is(result.provider, 'google')
    t.is(result.detection, 'html')
    t.is(result.technique, 'waf')
  }
})

test('google (automated queries text on a content page is not a block)', t => {
  t.is(isAntibot({ html: GOOGLE_SORRY_PAGE, statusCode: 200 }).detected, false)
})

test('google (a 403 with only the title or only the sentence is not a block)', t => {
  const pages = [
    GOOGLE_SORRY_PAGE.replace('sending automated queries', 'offline'),
    GOOGLE_SORRY_PAGE.replace('Sorry...', 'What does this error mean?')
  ]
  for (const html of pages) {
    t.is(isAntibot({ html, statusCode: 403 }).detected, false)
  }
})

test('google (automated queries page in another letter case)', t => {
  const html = GOOGLE_SORRY_PAGE.toUpperCase()
  t.is(isAntibot({ html, statusCode: 403 }).provider, 'google')
})

test('google (the title far from the sentence is not a block)', t => {
  const pageWithGap = gap =>
    GOOGLE_SORRY_PAGE.replace(
      /(<title>Sorry\.\.\.<\/title>)[\s\S]*?(your computer)/,
      `$1${' '.repeat(gap)}$2`
    )
  const detect = gap =>
    isAntibot({ html: pageWithGap(gap), statusCode: 403 }).detected
  t.true(detect(4000))
  t.false(detect(4001))
})

test('google (a second title between the title and the sentence is not a block)', t => {
  const html = GOOGLE_SORRY_PAGE.replace(
    '</title>',
    '</title><title>Sorry</title>'
  )
  t.is(isAntibot({ html, statusCode: 403 }).detected, false)
})

test('recaptcha (url with google.com/recaptcha)', t => {
  const url = 'https://google.com/recaptcha/enterprise.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'recaptcha')
})

test('recaptcha (url with gstatic.com/recaptcha)', t => {
  const url = 'https://www.gstatic.com/recaptcha/releases/abc/recaptcha.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'recaptcha')
})

test('recaptcha (url with recaptcha.net)', t => {
  const url = 'https://recaptcha.net/recaptcha/api.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'recaptcha')
})

test('recaptcha (html grecaptcha)', t => {
  const html = '<script>grecaptcha.execute();</script>'
  const result = isAntibot({ html, statusCode: 429 })
  t.is(result.detected, true)
  t.is(result.provider, 'recaptcha')
  t.is(result.technique, 'captcha')
})

test('recaptcha (v3 on a served page is not a block)', t => {
  const html =
    '<script>grecaptcha.ready(function () { grecaptcha.execute("6Ldl") })</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('recaptcha (no false positive for grecaptcha badge css)', t => {
  const html =
    '<style>.grecaptcha-badge{visibility:hidden}</style><title>My Video - YouTube</title>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('recaptcha (html g-recaptcha on a blocking status)', t => {
  const html = '<div class="g-recaptcha" data-sitekey="test"></div>'
  for (const statusCode of [403, 429, 503]) {
    const result = isAntibot({ html, statusCode })
    t.is(result.detected, true, `should detect for status ${statusCode}`)
    t.is(result.provider, 'recaptcha')
  }
})

test('recaptcha (no false positive: g-recaptcha widget on a 200 content page)', t => {
  // Sites embed a reCAPTCHA login/contact widget on fully-rendered content pages; the bare
  // widget alone (status 200) is not a block — only a blocking status or active grecaptcha is.
  const html =
    '<html><body><article>real content</article><div class="c-form-group g-recaptcha" data-sitekey="k"></div></body></html>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('recaptcha (comment-form grecaptcha.render on a 200 page is not a block)', t => {
  const html =
    '<article>real article</article><input name="g-recaptcha-response"><script>grecaptcha.render("x")</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('recaptcha (docs URL is not a captcha endpoint)', t => {
  const result = isAntibot({
    url: 'https://docs.cloud.google.com/recaptcha/docs/create-key-website',
    html: '<html><title>Create a key</title></html>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('recaptcha (nested google.com/recaptcha in another host path is not a block)', t => {
  const result = isAntibot({
    url: 'https://example.test/redirect/https://www.google.com/recaptcha/enterprise.js',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('recaptcha (Google unusual-traffic interstitial on a 200)', t => {
  const html =
    '<form id="captcha-form"><div class="g-recaptcha" data-sitekey="k"></div></form>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'recaptcha')
})

test('recaptcha (data-id=captcha-form + widget on a 200 page is not a block)', t => {
  const html =
    '<article>real content</article><div data-id="captcha-form" class="g-recaptcha" data-sitekey="k"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('recaptcha (CSS .captcha-form + widget on a 200 page is not a block)', t => {
  const html =
    '<title>Transporte em Guarulhos</title><style>.captcha-form img{float:right}</style><article>Jávai Logística</article><div class="g-recaptcha" data-sitekey="k"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('hcaptcha (url)', t => {
  const url = 'https://hcaptcha.com/captcha/v1'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'hcaptcha')
})

test('hcaptcha (html hcaptcha.com on a blocking status)', t => {
  const html = '<script src="https://hcaptcha.com/1/api.js"></script>'
  for (const statusCode of [403, 429, 503]) {
    const result = isAntibot({ html, statusCode })
    t.is(result.detected, true, `should detect for status ${statusCode}`)
    t.is(result.provider, 'hcaptcha')
  }
})

test('hcaptcha (widget on a 200 content page is not a block)', t => {
  const html =
    '<article>real article</article><script src="https://hcaptcha.com/1/api.js"></script><div class="h-captcha"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('hcaptcha (no false positive for search-captcha CSS)', t => {
  const html =
    '<style>.c-search-captcha{display:flex}</style><article>Les Personas Synthétiques</article>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('hcaptcha (no false positive for bare hcaptcha mention)', t => {
  const html = '<p>We use hcaptcha for bot protection.</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('hcaptcha (html h-captcha on a blocking status)', t => {
  const html = '<div class="h-captcha"></div>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'hcaptcha')
})

test('hcaptcha (Verify you are human interstitial on a 200)', t => {
  const html =
    '<title>Verify you are human</title><div class="h-captcha" data-sitekey="k"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'hcaptcha')
})

test('hcaptcha (Please verify your email + widget on a 200 page is not a block)', t => {
  const html =
    '<title>33 DIY Bag Charm Ideas</title><article>real post</article><div class="h-captcha" data-sitekey="k"></div><script>const copy="Please verify your email address"</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('hcaptcha (no false positive for Shopify h-captcha-response field)', t => {
  const html =
    "<script>const d=['recaptcha-v3-token','g-recaptcha-response','h-captcha-response']</script><article>Tennis paddles</article>"
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('funcaptcha (url with arkoselabs)', t => {
  const url = 'https://client-api.arkoselabs.com/fc/gc/'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'funcaptcha')
})

test('funcaptcha (url with funcaptcha)', t => {
  const url = 'https://api.funcaptcha.com/fc/gt2/public_key/test'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'funcaptcha')
})

test('funcaptcha (html with funcaptcha on a blocking status)', t => {
  const html = '<script>funcaptcha.init();</script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'funcaptcha')
})

test('funcaptcha (no false positive for bare funcaptcha mention)', t => {
  const html = '<p>funcaptcha is now called Arkose.</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('funcaptcha (html with arkoselabs.com on a blocking status)', t => {
  const html =
    '<script src="https://client-api.arkoselabs.com/fc/assets/loader.js"></script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'funcaptcha')
})

test('funcaptcha (Arkose keys on a 200 content page are not a block)', t => {
  const html =
    '<article>CNN story</article><script>window.ARKOSE_LOOKUP_SRC="https://wbd-api.arkoselabs.com/v2/key/api.js"</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('funcaptcha (Please verify disclaimer + arkose allowlist on 200 is not a block)', t => {
  const html =
    '<title>daily calm video for support group - Search Videos</title>' +
    '<p>AI-generated content. Please verify before relying on it.</p>' +
    '<script>const allow=["microsoft-api.arkoselabs.com","challenges.cloudflare.com"]</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('funcaptcha (Verify you are human interstitial on a 200)', t => {
  const html =
    '<title>Verify you are human</title><script src="https://client-api.arkoselabs.com/v2/api.js"></script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'funcaptcha')
})

test('funcaptcha (no false positive for bare arkose mention)', t => {
  const html =
    '<script>window.__arkose_config = {};</script><meta property="og:title" content="Real content">'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('geetest (url)', t => {
  const url = 'https://api.geetest.com/ajax.php'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'geetest')
})

test('geetest (html)', t => {
  const html = '<script>geetest.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'geetest')
})

test('geetest (no false positive for generic gt.js)', t => {
  const html = '<script src="/static/gt.js"></script>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('geetest (no false positive for bare mention)', t => {
  const html = '<p>We evaluated geetest for our login.</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('cloudflare-turnstile (url)', t => {
  const url = 'https://challenges.cloudflare.com/turnstile/v0/api.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare-turnstile')
})

test('cloudflare-turnstile (html cf-turnstile on a blocking status)', t => {
  const html = '<div class="cf-turnstile"></div>'
  for (const statusCode of [403, 429, 503]) {
    const result = isAntibot({ html, statusCode })
    t.is(result.detected, true, `should detect for status ${statusCode}`)
    t.is(result.provider, 'cloudflare-turnstile')
  }
})

test('cloudflare-turnstile (widget on a 200 content page is not a block)', t => {
  const html =
    '<article>real article</article><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script><div class="cf-turnstile"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('cloudflare-turnstile (html turnstile API on a blocking status)', t => {
  const html =
    '<script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare-turnstile')
})

test('cloudflare-turnstile (Just a moment interstitial on a 200)', t => {
  const html =
    '<title>Just a moment...</title><div class="cf-turnstile" data-sitekey="k"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare-turnstile')
})

test('cloudflare-turnstile (interstitial titles on a 200)', t => {
  const titles = [
    'Just a moment...',
    ' \n Just a moment…',
    'Attention Required! | Cloudflare',
    'Verify you are human',
    'Verify you are a human'
  ]
  for (const title of titles) {
    const html = `<title data-page="wall">${title}</title><div class="cf-turnstile"></div>`
    const result = isAntibot({ html, statusCode: 200 })
    t.is(result.detected, true, title)
    t.is(result.provider, 'cloudflare-turnstile', title)
  }
})

test('cloudflare-turnstile (a served page with the widget quoting a challenge phrase is not a block)', t => {
  const bodies = {
    'wowfreebies.co.uk':
      '<script id="cf-turnstile-js"></script><script>var i18n={"verify":"Verify you are human","submit":"Send report"}</script>',
    'planetechusa.com':
      '<div class="cf-turnstile"></div><script>el.innerHTML = \'<p>Failed to verify you are human.</p>\'</script>',
    'greatvaluevacations.com':
      '<div class="cf-turnstile"></div><p>Visitors are just a moment\'s walk away from Duval Street</p>',
    'lottiefiles.com':
      '<div class="cf-turnstile"></div><script>["banner_title","Attention Required"]</script>',
    'scotlandclaims.co.uk':
      '<div class="cf-turnstile"></div><script>btn.value = \'Just a moment…\'</script>'
  }
  for (const [name, body] of Object.entries(bodies)) {
    const html = `<html><head><title>A real page</title></head><body>${body}</body></html>`
    t.is(isAntibot({ html, statusCode: 200 }).detected, false, name)
  }
})

const TURNSTILE_WIDGET = '<div class="cf-turnstile"></div>'

const isTurnstileOn200 = html =>
  isAntibot({ html, statusCode: 200 }).provider === 'cloudflare-turnstile'

test('cloudflare-turnstile (only the first title is read)', t => {
  const pages = {
    'svg tooltip after the page title':
      '<title>A real page</title><svg><title>Verify you are human</title></svg>',
    'title string in a script':
      '<title>Shop</title><script>"<title>Just a moment</title>"</script>',
    'second title': '<title>A real page</title><title>Just a moment...</title>',
    'custom element': '<title-card>Attention Required</title-card>',
    'phrase later in the title': '<title>Wait, just a moment</title>'
  }
  for (const [name, page] of Object.entries(pages)) {
    t.false(isTurnstileOn200(`${TURNSTILE_WIDGET}${page}`), name)
  }
})

test('cloudflare-turnstile (title tag attributes do not hide the phrase)', t => {
  const openings = [
    '<TITLE>',
    '<title-card></title-card><title>',
    '<title/>',
    '<title\nlang="en">',
    '<title data-a="x>y">',
    "<title data-a = 'x>y'>",
    '<title data-a=1>',
    "<title data-a=it's>",
    '<title data-a= >'
  ]
  for (const opening of openings) {
    const head = `<!DOCTYPE html><html><head><meta charset=utf-8>${opening}`
    const html = `${head}Just a moment</title>${TURNSTILE_WIDGET}`
    t.true(isTurnstileOn200(html), opening)
  }
})

test('cloudflare-turnstile (unclosed markup is read without backtracking)', t => {
  const starts = ['<title ', '<title "', '<title ="', '<a ', '= ']
  for (const start of starts) {
    const html = `cf-turnstile<title ${start.repeat(50000)}`
    const startedAt = process.hrtime.bigint()
    t.false(isTurnstileOn200(html), start)
    const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6
    t.true(elapsedMs < 1000, `${start} took ${elapsedMs}ms`)
  }
})

test('cloudflare-turnstile (a 12 MiB body does not make the regex throw)', t => {
  const size = 12 * 1024 * 1024
  const bodies = {
    tags: '<a>'.repeat(size / 3),
    'title attributes': `<title ${'a=b '.repeat(size / 4)}`
  }
  for (const [name, body] of Object.entries(bodies)) {
    t.false(isTurnstileOn200(`cf-turnstile${body}`), name)
  }
})

test('cloudflare-turnstile (no false positive for bare turnstile word)', t => {
  const html = '<p>The subway turnstile was broken.</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('friendly-captcha (url)', t => {
  const url = 'https://cdn.friendlycaptcha.com/modules/v2/widget.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'friendly-captcha')
})

test('friendly-captcha (html frc-captcha on a blocking status)', t => {
  const html = '<div class="frc-captcha" data-sitekey="test"></div>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'friendly-captcha')
})

test('friendly-captcha (widget on a 200 content page is not a block)', t => {
  const html =
    '<article>real article</article><div class="frc-captcha" data-sitekey="test"></div>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('friendly-captcha (html friendlyChallenge on a blocking status)', t => {
  const html = '<script>friendlyChallenge.render();</script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'friendly-captcha')
})

test('captcha-eu (url)', t => {
  const url = 'https://www.captcha.eu/widget/api.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'captcha-eu')
})

test('captcha-eu (html CaptchaEU)', t => {
  const html = '<script>CaptchaEU.render();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'captcha-eu')
})

test('captcha-eu (html captchaeu)', t => {
  const html = '<div class="captchaeu-widget"></div>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'captcha-eu')
})

test('qcloud-captcha (url)', t => {
  const url = 'https://turing.captcha.qcloud.com/tdc.js'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'qcloud-captcha')
})

test('qcloud-captcha (html TencentCaptcha on a blocking status)', t => {
  const html = '<script>new TencentCaptcha("appid");</script>'
  for (const statusCode of [403, 429, 503]) {
    const result = isAntibot({ html, statusCode })
    t.is(result.detected, true, `should detect for status ${statusCode}`)
    t.is(result.provider, 'qcloud-captcha')
  }
})

test('qcloud-captcha (widget on a 200 content page is not a block)', t => {
  const html =
    '<article>real article</article><span id="TencentCaptcha">获取验证码</span><script src="https://turing.captcha.qcloud.com/TCaptcha.js"></script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('qcloud-captcha (html turing.captcha on a blocking status)', t => {
  const html = '<script src="//turing.captcha.gtimg.com/tdc.js"></script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'qcloud-captcha')
})

test('qcloud-captcha (interstitial on a 200)', t => {
  const html =
    '<title>请点击按钮开始验证</title><div id="TencentCaptcha"></div><script src="https://turing.captcha.qcloud.com/TCaptcha.js"></script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'qcloud-captcha')
})

test('aliexpress-captcha (url)', t => {
  const url = 'https://www.aliexpress.com/punish?x5secdata=abc123'
  const result = isAntibot({ url })
  t.is(result.detected, true)
  t.is(result.provider, 'aliexpress-captcha')
})

test('aliexpress-captcha (html)', t => {
  const html = '<script>var x5secdata = "abc123";</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'aliexpress-captcha')
})

test('houzz (blocked by status code)', t => {
  // Houzz rate-limits datacenter IPs with a bare 429 "too many requests" page
  // that carries no antibot fingerprint. Scope the status rule to the domain so
  // an origin fetch surfacing a 429 escalates to the residential proxy.
  const url =
    'https://www.houzz.com/photos/primary-bathroom-retreat-transitional-bathroom-london-phvw-vp~210219633'
  const html = '<html><body>\n429 Error too many requests \n</body></html>'
  const result = isAntibot({ url, html, statusCode: 429 })
  t.is(result.detected, true)
  t.is(result.provider, 'houzz')
  t.is(result.detection, 'statusCode')
  t.is(result.technique, 'waf')
})

test('houzz (429 on non-houzz url should not match)', t => {
  const result = isAntibot({
    url: 'https://example.com/some/path',
    statusCode: 429
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('houzz (200 on houzz url should not match)', t => {
  const url = 'https://www.houzz.com/photos/x~210219633'
  const result = isAntibot({
    url,
    html: '<html><body>ok</body></html>',
    statusCode: 200
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('reddit (blocked html)', t => {
  const html = '<div>blocked by network security.</div>'
  const url =
    'https://www.reddit.com/r/lotus/comments/1pzbv0z/my_lotus_elise_72d_with_17_rays_volk_gtp/'
  const result = isAntibot({ html, url })
  t.is(result.detected, true)
  t.is(result.provider, 'reddit')
  t.is(result.detection, 'html')
})

test('reddit (blocked html on non-reddit url should not match)', t => {
  const html = '<div>blocked by network security.</div>'
  const url = 'https://example.com/some/path'
  const result = isAntibot({ html, url })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('reddit (blocked by status code)', t => {
  const headers = {
    'content-type': 'text/html',
    server: 'snooserv',
    'cache-control': 'private, no-store'
  }
  const url =
    'https://www.reddit.com/r/digitalnomad/comments/1riz2r5/i_love_mexico_city_but_i_feel_so_unhealthy_here/'
  const result = isAntibot({ headers, url, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'reddit')
  t.is(result.detection, 'statusCode')
})

test('reddit (allowed endpoint)', t => {
  const headers = {
    'content-type': 'application/json; charset=UTF-8',
    server: 'snooserv'
  }
  const url =
    'https://www.reddit.com/r/lotus/comments/1pzbv0z/my_lotus_elise_72d_with_17_rays_volk_gtp/'
  const result = isAntibot({ headers, url })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('reddit (please wait for verification interstitial)', t => {
  const html =
    '<html><head><title>Reddit - Please wait for verification</title></head><body></body></html>'
  const url = 'https://www.reddit.com/user/kikobeats/'
  const result = isAntibot({ html, url, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'reddit')
  t.is(result.detection, 'html')
})

test('weibo (sina visitor system gate)', t => {
  const html =
    '<html><head><title>Sina Visitor System</title></head><body></body></html>'
  const url = 'https://m.weibo.cn/u/2803301701'
  const result = isAntibot({ html, url, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'weibo')
  t.is(result.detection, 'html')
})

test('weibo (gate marker on non-weibo url should not match)', t => {
  const html = '<html><head><title>Sina Visitor System</title></head></html>'
  const result = isAntibot({ html, url: 'https://example.com/some/path' })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('dribbble (403 forbidden to bots)', t => {
  const result = isAntibot({
    statusCode: 403,
    url: 'https://dribbble.com/omidnikrah'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'dribbble')
  t.is(result.detection, 'statusCode')
})

test('dribbble (403 with CloudFront error header stays dribbble)', t => {
  const result = isAntibot({
    statusCode: 403,
    url: 'https://dribbble.com/omidnikrah',
    headers: { 'x-cache': 'Error from cloudfront' }
  })
  t.is(result.detected, true)
  t.is(result.provider, 'dribbble')
})

const ZHIHU_CHALLENGE =
  '<!DOCTYPE html><html lang="en"><head><meta id="zh-zse-ck" charset="UTF-8" content="2jB7S/s6eWM4wB7n"></head><body><div>知乎，让每一次点击都充满意义 —— 欢迎来到知乎，发现问题背后的世界。</div><script crossorigin="" src="https://static.zhihu.com/zse-ck/v4/08436d23a9e2a26ed98946f23cb5c33ee83a53d0f6f60ea1e7b6ea917299bb94.js"></script></body></html>'

const CDNFLY_LOADER =
  '<script src="/_guard/html.js?js=delay_jump_html"></script>'

const CDNFLY_HEADERS = {
  server: 'cdnplus',
  'set-cookie': ['guard=af75eb64mQTi179846359284; path=/;']
}

test('cdnfly (the response that only loads the guard script)', t => {
  for (const html of [
    CDNFLY_LOADER,
    `${CDNFLY_LOADER}\n`,
    '<script src="/_guard/html.js?js=click_html"></script>',
    '<script src="/_guard/auto.js"></script>',
    "<SCRIPT type='text/javascript' SRC='/_guard/auto.js'></SCRIPT>",
    '<script src=/_guard/auto.js></script>',
    '<script src=/_guard/auto.js ></script>',
    '<script src=/_guard/auto.js async></script>',
    `<html a=x"><head b=y'>${CDNFLY_LOADER}`,
    `<html x"y 'z / ><head a="1"b="2"/>${CDNFLY_LOADER}`,
    '<script a=x" b\'c src="/_guard/auto.js"></script>',
    `<html a="1"b="2"><head x"y 'z >${CDNFLY_LOADER}`,
    `<html a='1'b="2"><head c='3'd>${CDNFLY_LOADER}`,
    `<html lang = "en" ><head a = "b" >${CDNFLY_LOADER}`,
    '<html a=x"src="><script src=/_guard/auto.js ></script>',
    '<script src=/_guard/html.js></script>',
    '<script src=https://www.sdkedge.com/_guard/auto.js></script>',
    '<script src=http://www.sdkedge.com/_guard/auto.js></script>',
    '<script src=//www.sdkedge.com/_guard/auto.js></script>',
    '<script src=/_guard/auto.js?a></script>',
    '<script src=/_guard/auto.js#a></script>',
    '<script src="/_guard/auto.js?a b"></script>',
    '<script src-x src="/_guard/auto.js"></script>',
    '<script type="text/javascript"src="/_guard/auto.js"></script>',
    '<script type=\'text/javascript\'src="/_guard/auto.js"></script>',
    '<script data-a=\'x\'data-b="y"defer src="/_guard/auto.js"></script>',
    '<script data-a="x"data-b="y" src="/_guard/auto.js"></script>',
    `<html/><head/>${CDNFLY_LOADER}`,
    `<html data-a="a>b" data-c='e>f'><head data-b='c>d'>${CDNFLY_LOADER}`,
    '<script src = " /_guard/auto.js "></script>',
    '<script src="/_guard/auto.js#top"></script>',
    '<script/src="/_guard/auto.js"></script>',
    '<script async data-a="x>" data-b=\'y\' data-c=z/ src="/_guard/auto.js"></script>',
    '<script src="https://www.sdkedge.com/_guard/auto.js"></script>',
    '<script src="http://www.sdkedge.com:8080/_guard/auto.js"></script>',
    '<script src="//www.sdkedge.com/_guard/auto.js"></script>',
    `<script data-a="${'x'.repeat(300)}" data-b='${'y'.repeat(
      300
    )}' src="/_guard/auto.js"></script>`,
    `\uFEFF \n${CDNFLY_LOADER}`,
    `<!-- a - b -->\n${CDNFLY_LOADER}`,
    `<!-->${CDNFLY_LOADER}`,
    `<!--->${CDNFLY_LOADER}`,
    `<!-- a --!>${CDNFLY_LOADER}`,
    '<script data-d = "x" src=\'/_guard/auto.js\'></script>',
    `<!--a--><!DOCTYPE html><!--b--> <!--c--><html><!--d--><head><!--e-->${CDNFLY_LOADER}`,
    `<!DOCTYPE html PUBLIC "-//W3C//DTD XHTML 1.0 Transitional//EN" "http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd">\n<html lang="en">\n<head profile="x">\n${CDNFLY_LOADER}`
  ]) {
    for (const headers of [CDNFLY_HEADERS, {}]) {
      const result = isAntibot({ html, headers, statusCode: 200 })
      t.is(result.provider, 'cdnfly', html)
      t.is(result.detection, 'html', html)
      t.is(result.technique, 'javascript', html)
    }
  }
})

test('cdnfly (the rendered security check)', t => {
  const html = `<html><head>${CDNFLY_LOADER}\n\n<meta charset="UTF-8"><title>Security Check</title></head><body><span>Checking browser environment...</span><script type="text/javascript" src="/_guard/delay_jump.js"></script></body></html>`
  for (const document of [html, `<!DOCTYPE html>\n${html}`]) {
    t.is(isAntibot({ html: document, statusCode: 200 }).provider, 'cdnfly')
  }
})

test('cdnfly (the render that makes the script src absolute)', t => {
  const html =
    '<!DOCTYPE html><html><head><script src="https://www.sdkedge.com/_guard/html.js?js=delay_jump_html"></script><title>login</title><link rel="canonical" href="https://www.sdkedge.com/login"></head><body></body></html>'
  t.is(isAntibot({ html, statusCode: 200 }).provider, 'cdnfly')
})

test('cdnfly (a page that links, quotes or later loads the path is not one)', t => {
  for (const html of [
    '<html><head><title>Docs</title></head><body><a href="/_guard/html.js?js=delay_jump_html">loader</a></body></html>',
    `<html><head><meta charset="utf-8">${CDNFLY_LOADER}</head><body></body></html>`,
    `<html><body><pre>${CDNFLY_LOADER}</pre></body></html>`,
    '<script src="/_guard/session.js"></script>',
    '<script src="/_guard/html.json"></script>',
    '<script src="/assets/_guard/html.js"></script>',
    '<script data-src="/_guard/html.js"></script>',
    '<script data-a=" src=/_guard/auto.js "></script>',
    '<script src="/app.js" src="/_guard/auto.js"></script>',
    '<script src="https://a.com/assets/_guard/auto.js"></script>',
    '<script src="https://a.com/?next=/_guard/auto.js"></script>',
    '<script src=/_guard/auto.js/x></script>',
    '<script a=x/src=/_guard/auto.js></script>',
    '<script src=/_guard/auto-js></script>',
    '<html a=x"><meta>"><script src=/_guard/auto.js></script>',
    "<head a=x'><meta>'><script src=/_guard/auto.js></script>",
    '<script a"src=/_guard/auto.js></script>',
    '<html a=x"b="><p>"><script src=/_guard/auto.js></script>',
    '<head a=x"b="><p>"><script src=/_guard/auto.js></script>',
    '<script a=x"src=/_guard/auto.js></script>',
    '<html a=x "src="><script src=/_guard/auto.js >"></html>',
    '<script src="/_guard/auto-js"></script>',
    '<script src=https://a.com/assets/_guard/auto.js></script>',
    '<script src=https://a.com?next=/_guard/auto.js></script>',
    '<script src src="/_guard/auto.js"></script>',
    '<script src/src="/_guard/auto.js"></script>',
    '<script src="/_guard/auto.js extra"></script>',
    '<script src="/_guard/auto.js\'"></script>',
    "<script src='/_guard/auto.js\"'></script>",
    '<script src=/_guard/auto.js"></script>',
    `<html-x>${CDNFLY_LOADER}`,
    `<head-x>${CDNFLY_LOADER}`,
    '<html data-a="><script src=/_guard/auto.js >"></html>',
    "<head data-a='><script src=/_guard/auto.js >'></head>",
    `<!--${CDNFLY_LOADER}-->`,
    `<!-- a --><p></p>${CDNFLY_LOADER}`,
    `<!-- a --!><p></p><!-- b -->${CDNFLY_LOADER}`
  ]) {
    const result = isAntibot({ html, headers: CDNFLY_HEADERS, statusCode: 200 })
    t.is(result.detected, false, html)
  }
})

test('cdnfly (a huge unfinished document does not overflow the rule)', t => {
  const detect = isAntibot.createDetector({
    providers: providers.filter(({ name }) => name === 'cdnfly')
  })
  const size = 12 * 1024 * 1024
  for (const html of [
    `<!--${'-'.repeat(size)}`,
    `<!--${'x'.repeat(size)}`,
    `${'<!--a-->'.repeat(size / 4)}x`,
    `<script ${'a="'.repeat(size / 8)}`,
    `<script a=${'b/'.repeat(size / 2)}`,
    `<script${' '.repeat(size)}`,
    `<script src="//${'a'.repeat(size)}`,
    `<script ${'a'.repeat(size)}`,
    `<script ${'a '.repeat(size / 2)}`,
    `<html ${'a '.repeat(size / 2)}=${CDNFLY_LOADER}`,
    `<head ${'a '.repeat(size / 2)}=${CDNFLY_LOADER}`,
    `<script a="${'x'.repeat(size)}`,
    `<script src=${' '.repeat(size)}`,
    `<html ${'a"'.repeat(40)} =${CDNFLY_LOADER}`,
    `<head ${'a"'.repeat(40)} =${CDNFLY_LOADER}`
  ]) {
    t.is(detect({ html }).detected, false, html.slice(0, 20))
  }
})

test('cdnfly (a page titled Security Check without the guard script is not one)', t => {
  const result = isAntibot({
    html: '<!DOCTYPE html><html><head><title>Security Check</title></head><body><h2>Security Check</h2><p>Checking browser environment...</p></body></html>',
    headers: CDNFLY_HEADERS,
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('zhihu (javascript challenge)', t => {
  const result = isAntibot({ html: ZHIHU_CHALLENGE, statusCode: 403 })
  t.is(result.provider, 'zhihu')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('zhihu (security check title on a 403)', t => {
  for (const url of [
    'https://www.zhihu.com/question/19550225',
    'https://zhuanlan.zhihu.com/p/19550225'
  ]) {
    for (const title of [
      '<title>安全验证 - 知乎</title>',
      '<title data-rh="true">安全验证 - 知乎</title>',
      '<TITLE>安全验证 - 知乎</TITLE>',
      '<title/data-rh="true">安全验证 - 知乎</title/>',
      '<title>\n  安全验证  -\n  知乎\n</title >'
    ]) {
      const html = `<html lang="zh"><head>${title}</head><body></body></html>`
      const result = isAntibot({ url, html, statusCode: 403 })
      t.is(result.provider, 'zhihu', title)
      t.is(result.detection, 'html', title)
      t.is(result.technique, 'captcha', title)
    }
  }
})

test('zhihu (the redirect to the security check, whatever it answers)', t => {
  for (const url of [
    'https://www.zhihu.com/account/unhuman?type=U4E3Z1&need_login=true',
    'https://www.zhihu.com/account/unhuman',
    'http://www.zhihu.com/account/unhuman/',
    'https://www.zhihu.com/account/unhuman#retry',
    'HTTPS://WWW.ZHIHU.COM/account/unhuman'
  ]) {
    for (const statusCode of [200, 403]) {
      const result = isAntibot({ url, html: '', statusCode })
      t.is(result.provider, 'zhihu', url)
      t.is(result.detection, 'url', url)
      t.is(result.technique, 'captcha', url)
    }
  }
})

test('zhihu (a URL that only mentions the security check is not it)', t => {
  for (const url of [
    'https://www.zhihu.com/signin?next=/account/unhuman',
    'https://www.zhihu.com/signin?next=https://www.zhihu.com/account/unhuman',
    'https://www.zhihu.com/account/unhuman-help',
    'https://www.zhihu.com/people/account/unhuman',
    'https://example.com/account/unhuman'
  ]) {
    t.is(isAntibot({ url, statusCode: 200 }).detected, false, url)
  }
})

test('zhihu (a page that is titled like the security check is not one)', t => {
  const result = isAntibot({
    url: 'https://zhuanlan.zhihu.com/p/19550225',
    html: '<html><head><title data-rh="true">安全验证 - 知乎</title></head></html>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('zhihu (a page about a security check is not one)', t => {
  const url = 'https://www.zhihu.com/question/19550225'
  for (const html of [
    '<html><head><title data-rh="true">如何通过安全验证 - 知乎</title></head><body>安全验证 - 知乎</body></html>',
    '<html><head><title data-rh="true">安全验证 - 知乎专栏</title></head><body></body></html>',
    '<html><head><title-card>安全验证 - 知乎</title></head><body></body></html>',
    '<html><head><title>安全验证 - 知乎</title-card></head><body></body></html>'
  ]) {
    t.is(isAntibot({ url, html, statusCode: 403 }).detected, false, html)
  }
})

test('zhihu (another site quoting the security check title is not one)', t => {
  const html =
    '<html><body><script>const title = "<title>安全验证 - 知乎</title>"</script></body></html>'
  for (const url of ['https://example.com/', undefined]) {
    t.is(isAntibot({ url, html, statusCode: 403 }).detected, false, url)
  }
})

test('zhihu (the security check title is read without backtracking)', t => {
  const html = `${'<title '.repeat(20000)}安全验证 - 知乎</title>`
  const start = cpuMilliseconds()
  isAntibot({ url: 'https://www.zhihu.com/', html, statusCode: 403 })
  t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS)
})

test('zhihu (a page that loads the challenge script is not a challenge)', t => {
  t.is(isAntibot({ html: ZHIHU_CHALLENGE, statusCode: 200 }).detected, false)
})

test('zhihu (a 403 without the challenge script is not a challenge)', t => {
  const html =
    '<html><head><title>知乎</title><script src="https://static.zhihu.com/heifetz/main.js"></script></head><body>403</body></html>'
  t.is(isAntibot({ html, statusCode: 403 }).detected, false)
})

test('douban (image cdn 418 without referer)', t => {
  const result = isAntibot({
    statusCode: 418,
    url: 'https://img1.doubanio.com/icon/ul1000001-30.jpg'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'douban')
  t.is(result.detection, 'statusCode')
})

const YEWTU_CAPTCHA =
  '<!doctype html><html lang="en"><head><title>Image verification</title></head><body><main><img id="cap" src="/antibot/api/captcha/image" alt="captcha image" /><form method="POST" action="/antibot/api/captcha/verify"><input type="text" name="answer" required /><button type="submit">Verify</button></form></main></body></html>'

const loadYewtuChallenge = () =>
  loadFixture(path.join(__dirname, '../providers/yewtu/failed.json'))

const loadAutomatticChallenge = () =>
  loadFixture(path.join(__dirname, '../providers/automattic/failed.json'))

test('automattic (browser check)', async t => {
  const result = isAntibot(await loadAutomatticChallenge())
  t.is(result.provider, 'automattic')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('automattic (browser check with absolute URLs)', async t => {
  const challenge = await loadAutomatticChallenge()
  for (const origin of ['https://staff.tumblr.com', 'http://example.com']) {
    const html = challenge.html.replaceAll(
      'src="/__challenge/',
      `src="${origin}/__challenge/`
    )
    t.not(html, challenge.html)
    const result = isAntibot({ ...challenge, url: `${origin}/`, html })
    t.is(result.provider, 'automattic', origin)
    t.is(result.technique, 'javascript', origin)
  }
})

test('automattic (a site that is not on Tumblr)', async t => {
  const challenge = await loadAutomatticChallenge()
  const result = isAntibot({ ...challenge, url: 'https://fourweekmba.com/' })
  t.is(result.provider, 'automattic')
  t.is(result.technique, 'javascript')
})

test('automattic (the same page on a 200 is not a block)', async t => {
  const result = isAntibot({
    ...(await loadAutomatticChallenge()),
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('automattic (a 403 that does not load the challenge is not a block)', t => {
  for (const markup of [
    '<p>This blog is private.</p>',
    '<p>/__challenge/challenge.js</p>',
    '<p>https://staff.tumblr.com/__challenge/challenge.js</p>',
    '<script src="/__challenge/challenge-js"></script>',
    '<script src="https:///__challenge/challenge.js"></script>',
    '<script src="https://staff.tumblr.com/mirror/__challenge/challenge.js"></script>',
    '<img src="https://staff.tumblr.com" title="/__challenge/challenge.js">'
  ]) {
    const result = isAntibot({
      html: `<html><body>${markup}</body></html>`,
      statusCode: 403,
      url: 'https://staff.tumblr.com/'
    })
    t.is(result.detected, false, markup)
  }
})

test('yewtu (browser check)', async t => {
  const result = isAntibot(await loadYewtuChallenge())
  t.is(result.provider, 'yewtu')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('yewtu (image captcha for a browser without JavaScript)', t => {
  const result = isAntibot({
    html: YEWTU_CAPTCHA,
    statusCode: 200,
    url: 'https://yewtu.be/antibot/captcha'
  })
  t.is(result.provider, 'yewtu')
  t.is(result.detection, 'html')
  t.is(result.technique, 'captcha')
})

for (const [name, path, technique, loadHtml] of [
  [
    'browser check',
    'src="/antibot/',
    'javascript',
    async () => (await loadYewtuChallenge()).html
  ],
  ['image captcha', 'action="/antibot/', 'captcha', async () => YEWTU_CAPTCHA]
]) {
  test(`yewtu (${name} with absolute URLs)`, async t => {
    const relative = await loadHtml()
    for (const origin of ['https://yewtu.be', 'http://yewtu.be']) {
      const html = relative.replaceAll(path, path.replace('/', `${origin}/`))
      t.not(html, relative)
      const result = isAntibot({
        html,
        statusCode: 200,
        url: 'https://yewtu.be/embed/4R-LpefntIQ'
      })
      t.is(result.provider, 'yewtu', origin)
      t.is(result.technique, technique, origin)
    }
  })
}

test('yewtu (the same pages on another site are not a block)', async t => {
  const { html: challenge } = await loadYewtuChallenge()
  for (const html of [challenge, YEWTU_CAPTCHA]) {
    const result = isAntibot({
      html,
      statusCode: 200,
      url: 'https://example.com/embed/4R-LpefntIQ'
    })
    t.is(result.detected, false)
  }
})

test('yewtu (a page that only mentions the challenge paths is not a block)', t => {
  for (const mention of [
    '/antibot/assets/js-challenge.js',
    '/antibot/api/captcha/verify',
    'https://yewtu.be/antibot/assets/js-challenge.js',
    'https://yewtu.be/antibot/api/captcha/verify'
  ]) {
    const result = isAntibot({
      html: `<html><head><title>Invidious</title></head><body><p>${mention}</p></body></html>`,
      statusCode: 200,
      url: 'https://yewtu.be/watch?v=4R-LpefntIQ'
    })
    t.is(result.detected, false, mention)
  }
})

test('yewtu (an attribute that points somewhere else is not a block)', t => {
  for (const attribute of [
    'src="https://yewtu.be/mirror/antibot/assets/js-challenge.js"',
    'src="https://yewtu.be" title="/antibot/assets/js-challenge.js"',
    'src="https:///antibot/assets/js-challenge.js"',
    'src="/antibot/assets/js-challenge-js"',
    'action="https://yewtu.be/mirror/antibot/api/captcha/verify"',
    'action="https://yewtu.be" title="/antibot/api/captcha/verify"',
    'action="https:///antibot/api/captcha/verify"',
    'action="/antibot/api/captcha/verify-email"'
  ]) {
    const result = isAntibot({
      html: `<html><body><form ${attribute}></form></body></html>`,
      statusCode: 200,
      url: 'https://yewtu.be/watch?v=4R-LpefntIQ'
    })
    t.is(result.detected, false, attribute)
  }
})

const cloudflareWarning = ({ title, action }) =>
  `<!DOCTYPE html><html lang="en-US"><head><title>${title} | Cloudflare</title><script src="https://challenges.cloudflare.com/turnstile/v0/api.js"></script></head><body><h1>Warning</h1><form action="${action}" method="GET"><div class="cf-turnstile" data-sitekey="0x4AAAAAAA"></div><button>Ignore &amp; Proceed</button></form></body></html>`

const CLOUDFLARE_WARNING_HEADERS = {
  server: 'cloudflare',
  'cf-ray': '9b5f0d2c1a2b3c4d-MAD',
  'cache-control':
    'private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0'
}

for (const title of ['Suspected Phishing', 'Suspected Malware']) {
  for (const action of [
    '/cdn-cgi/phish-bypass',
    'https://example.com/cdn-cgi/phish-bypass'
  ]) {
    test(`cloudflare (the ${title} warning with ${action} is not a block)`, t => {
      const result = isAntibot({
        url: 'https://example.com/',
        statusCode: 403,
        headers: CLOUDFLARE_WARNING_HEADERS,
        html: cloudflareWarning({ title, action })
      })
      t.is(result.detected, false)
    })
  }
}

for (const action of [
  '/login',
  '/phish-bypass',
  '/cdn-cgi/phish-bypass?atok=token'
]) {
  test(`cloudflare-turnstile (a wall with ${action} is a block)`, t => {
    const result = isAntibot({
      url: 'https://example.com/',
      statusCode: 403,
      headers: CLOUDFLARE_WARNING_HEADERS,
      html: cloudflareWarning({ title: 'Verify', action })
    })
    t.is(result.provider, 'cloudflare-turnstile')
    t.is(result.technique, 'captcha')
  })
}

const newgroundsGuard = (origin = '') =>
  `<!doctype html><html lang="en"><head><title>NG Guard</title><link rel="icon" href="${origin}/_guard/assets/favicon-jbv52fbx.ico" sizes="any"><script type="module" crossorigin src="${origin}/_guard/assets/index-c911z9bh.js"></script></head><body><section class="stage" aria-label="Newgrounds browser check"></section></body></html>`

test('newgrounds (NG Guard)', t => {
  for (const [url, html] of [
    [
      'https://www.newgrounds.com/art/view/ditchu/ticket-to-ride',
      newgroundsGuard()
    ],
    ['https://tomfulp.newgrounds.com/', newgroundsGuard()],
    [
      'https://www.newgrounds.com/',
      newgroundsGuard('https://www.newgrounds.com')
    ],
    ['http://www.newgrounds.com/', newgroundsGuard('http://www.newgrounds.com')]
  ]) {
    const result = isAntibot({ url, html, statusCode: 403 })
    t.is(result.detected, true, url)
    t.is(result.provider, 'newgrounds', url)
    t.is(result.detection, 'html', url)
    t.is(result.technique, 'javascript', url)
  }
})

test('newgrounds (NG Guard written another way)', t => {
  const url = 'https://www.newgrounds.com/'
  for (const html of [
    "<SCRIPT TYPE='module' SRC='/_guard/assets/a.js'></SCRIPT>",
    '<script src=/_guard/assets/a.js></script>',
    '<script src = " /_guard/assets/a.js"></script>',
    '<script/src="/_guard/assets/a.js"></script>',
    '<script/defer src="/_guard/assets/a.js"></script>',
    '<script type="module"src="/_guard/assets/a.js"></script>',
    '<script data-a="x"defer src="/_guard/assets/a.js"></script>',
    '<script data-a="x>" data-b=\'y>\' data-c=z src="/_guard/assets/a.js"></script>',
    '<script src="//www.newgrounds.com/_guard/assets/a.js"></script>',
    '<script src="\\_guard\\assets\\a.js"></script>',
    '<script src="https:\\\\www.newgrounds.com\\_guard\\assets\\a.js"></script>'
  ]) {
    const result = isAntibot({ url, html, statusCode: 403 })
    t.is(result.provider, 'newgrounds', html)
  }
})

test('newgrounds (a src that does not load a guard asset)', t => {
  const url = 'https://www.newgrounds.com/'
  for (const html of [
    '<p>src="/_guard/assets/a.js"</p>',
    '<img src="/_guard/assets/a.png">',
    '<scripts src="/_guard/assets/a.js"></scripts>',
    '<script></script><p src="/_guard/assets/a.js"></p>',
    '<script data-src="/_guard/assets/a.js"></script>',
    '<script data-a=" src=/_guard/assets/a.js "></script>',
    '<script src="/app.js" src="/_guard/assets/a.js"></script>',
    '<script src/src="/_guard/assets/a.js"></script>',
    '<script src src="/_guard/assets/a.js"></script>',
    '<script a src="/app.js" src="/_guard/assets/a.js"></script>',
    '<script a/src="/app.js" src="/_guard/assets/a.js"></script>',
    '<script async><p src="/_guard/assets/a.js"></p></script>',
    '<script src="/_next/assets/a.js"></script>',
    '<script a"src=/_guard/assets/a.js></script>',
    '<script a=x"src=/_guard/assets/a.js></script>',
    '<script src="/mirror/_guard/assets/a.js"></script>',
    '<script src="/_guard/assets.js"></script>',
    '<script src="/_guard/assetsx/a.js"></script>',
    '<script src="//a b/_guard/assets/a.js"></script>',
    '<script src="//a"/_guard/assets/a.js></script>',
    '<script src="//a\'/_guard/assets/a.js"></script>',
    '<script src=//a>/_guard/assets/a.js</script>',
    '<script src="//a.com?next=/_guard/assets/a.js"></script>',
    '<script src="//a.com#/_guard/assets/a.js"></script>',
    '<script src="//a.com\\mirror/_guard/assets/a.js"></script>'
  ]) {
    t.is(isAntibot({ url, html, statusCode: 403 }).detected, false, html)
  }
})

test('newgrounds (a page that is not the guard is not a block)', t => {
  const url = 'https://www.newgrounds.com/art/view/ditchu/ticket-to-ride'
  for (const input of [
    { url, statusCode: 200, html: newgroundsGuard() },
    { url: 'https://example.com/', statusCode: 403, html: newgroundsGuard() },
    {
      url,
      statusCode: 403,
      html: '<title>Newgrounds - Error</title><p>You must be logged in.</p>'
    },
    {
      url,
      statusCode: 403,
      html: newgroundsGuard('https://www.newgrounds.com/mirror')
    }
  ]) {
    t.is(isAntibot(input).detected, false, `${input.statusCode} ${input.html}`)
  }
})

test('linkedin (status 999)', t => {
  const result = isAntibot({
    statusCode: 999,
    url: 'https://www.linkedin.com/in/wesbos'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'linkedin')
  t.is(result.detection, 'statusCode')
})

test('linkedin (status 429)', t => {
  const html =
    '<html><head><meta http-equiv="refresh" content="1;url=https://www.linkedin.com"><script type="text/javascript">document.cookie=\'ccookie=\'</script></head></html>'
  for (const url of [
    'https://www.linkedin.com/jobs/search?keywords=devops',
    'https://se.linkedin.com/jobs/view/4466358040'
  ]) {
    for (const input of [
      { url, statusCode: 429, html },
      { url, statusCode: 429 }
    ]) {
      const result = isAntibot(input)
      t.is(result.detected, true, url)
      t.is(result.provider, 'linkedin', url)
      t.is(result.detection, 'statusCode', url)
      t.is(result.technique, 'waf', url)
    }
  }
})

test('linkedin (status 429 ignored for non-linkedin url)', t => {
  for (const url of [
    'https://example.com',
    'https://example.com/?url=https://www.linkedin.com/jobs/search',
    'https://notlinkedin.com/jobs/search'
  ]) {
    t.is(isAntibot({ statusCode: 429, url }).detected, false, url)
  }
})

test('linkedin (a page that is gone is not a block)', t => {
  const url = 'https://www.linkedin.com/jobs/view/4467916559/'
  for (const statusCode of [200, 404, 410, 500]) {
    t.is(isAntibot({ statusCode, url }).detected, false, `${statusCode}`)
  }
})

test('linkedin (status 999 ignored for non-linkedin url)', t => {
  const result = isAntibot({ statusCode: 999, url: 'https://example.com' })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('linkedin (its headers on a 200 are not a block)', t => {
  const headers = {
    'x-li-fabric': 'prod-lor1',
    'set-cookie': 'other=value; Max-Age=5'
  }
  const result = isAntibot({ headers, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

const BAIDU_CHALLENGE =
  "<!DOCTYPE html><html lang=\"en\"><head><title>百度安全验证</title></head><body></body><!--loadScript--><script>var biocFacadePath='/pages/BiocFacade.js';var bootstrapPath='/pages/bfe_captcha.js';</script></html>"

test('baidu (security captcha)', t => {
  const result = isAntibot({
    url: 'https://baike.baidu.com/item/Java/85979',
    statusCode: 403,
    html: BAIDU_CHALLENGE
  })
  t.is(result.provider, 'baidu')
  t.is(result.detection, 'html')
  t.is(result.technique, 'captcha')
})

test('baidu (no false positive: the same markup on a 200)', t => {
  const result = isAntibot({
    url: 'https://baike.baidu.com/item/Java/85979',
    statusCode: 200,
    html: BAIDU_CHALLENGE
  })
  t.is(result.detected, false)
})

test('baidu (no false positive: a 403 that is not the challenge)', t => {
  const result = isAntibot({
    url: 'https://baike.baidu.com/item/Java/85979',
    statusCode: 403,
    html: '<html><head><title>403 Forbidden</title></head><body>Forbidden</body></html>'
  })
  t.is(result.detected, false)
})

test('baidu (the browser check of its encyclopedia, on any status)', t => {
  for (const assignment of [
    '\n        window.__PARIS_CHALLENGE_START__ = ',
    'window.__PARIS_CHALLENGE_START__='
  ]) {
    for (const statusCode of [200, 403]) {
      const label = `${statusCode} ${assignment}`
      const result = isAntibot({
        url: 'https://baike.baidu.com/item/JavaScript/321142',
        statusCode,
        html: `<!DOCTYPE html><html lang="zh-CN"><head><title>百度百科</title><script>${assignment}Date.now()</script></head><body></body></html>`
      })
      t.is(result.provider, 'baidu', label)
      t.is(result.detection, 'html', label)
      t.is(result.technique, 'javascript', label)
    }
  }
})

test('baidu (an article that quotes the browser check is not it)', t => {
  for (const quote of [
    '__PARIS_CHALLENGE_START__',
    'window.__PARIS_CHALLENGE_START__ = Date.now()',
    '&lt;script&gt;window.__PARIS_CHALLENGE_START__ = Date.now()',
    '<script>console.log(window.__PARIS_CHALLENGE_START__)</script>',
    '<script>window.__PARIS_CHALLENGE_START__</script>'
  ]) {
    const result = isAntibot({
      url: 'https://baike.baidu.com/item/JavaScript/321142',
      statusCode: 200,
      html: `<html><head><title>JavaScript_百度百科</title></head><body><code>${quote}</code></body></html>`
    })
    t.is(result.detected, false, quote)
  }
})

test('baidu (the redirect from search to the captcha, whatever it answers)', t => {
  for (const url of [
    'https://bioc-static.cdn.bcebos.com/pages/ds_svcp.html?logid=11006284981220902891&backurl=https%3A%2F%2Fwww.baidu.com%2Fs%3Fwd%3Djava',
    'https://bioc-static.cdn.bcebos.com/pages/ds_svcp.html',
    'http://bioc-static.cdn.bcebos.com/pages/ds_svcp.html#retry',
    'https://wappass.baidu.com/static/captcha/tuxing_v2.html?&logid=10896882015041422870&backurl=https%3A%2F%2Fm.baidu.com%2Fs%3Fword%3Djava',
    'http://wappass.baidu.com/static/captcha/tuxing.html'
  ]) {
    for (const statusCode of [200, 403]) {
      const result = isAntibot({ url, html: '', statusCode })
      t.is(result.provider, 'baidu', url)
      t.is(result.detection, 'url', url)
      t.is(result.technique, 'captcha', url)
    }
  }
})

test('baidu (a URL that only resembles the captcha is not it)', t => {
  for (const url of [
    'https://www.baidu.com/s?wd=https://wappass.baidu.com/static/captcha/tuxing_v2.html',
    'https://www.baidu.com/s?wd=https://bioc-static.cdn.bcebos.com/pages/ds_svcp.html',
    'https://wappass.baidu.com/passport/?login',
    'https://example.com/static/captcha/tuxing_v2.html',
    'https://wappassXbaidu.com/static/captcha/tuxing_v2.html',
    'https://wappass.baiduXcom/static/captcha/tuxing_v2.html',
    'https://bucket.cdn.bcebos.com/pages/ds_svcp.html',
    'https://bioc-staticXcdn.bcebos.com/pages/ds_svcp.html',
    'https://bioc-static.cdnXbcebos.com/pages/ds_svcp.html',
    'https://bioc-static.cdn.bcebosXcom/pages/ds_svcp.html',
    'https://bioc-static.cdn.bcebos.com/pages/ds_svcpXhtml',
    'https://bioc-static.cdn.bcebos.com/pages/ds_svcp.html.map',
    'https://bioc-static.cdn.bcebos.com/pages/BiocFacade.js'
  ]) {
    t.is(isAntibot({ url, statusCode: 200 }).detected, false, url)
  }
})

test('instagram (login page redirect)', t => {
  const html =
    '<!DOCTYPE html><html lang="en"><head><title>Login \u2022 Instagram</title></head><body></body></html>'
  const result = isAntibot({
    html,
    url: 'https://www.instagram.com/kikobeats/'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
  t.is(result.detection, 'html')
})

test('instagram (generic login title)', t => {
  // Origin fetch 302s to /accounts/login (or the logged-out homepage) and
  // serves <title>Instagram</title> — not "Login • Instagram" — so discovery
  // never started. Real profile titles keep the @user suffix.
  const html =
    '<!DOCTYPE html><html lang="en"><head><title>Instagram</title></head><body></body></html>'
  const result = isAntibot({
    html,
    url: 'https://www.instagram.com/evolving.ai',
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
  t.is(result.detection, 'html')
})

test('instagram (accounts/login url)', t => {
  const result = isAntibot({
    url: 'https://www.instagram.com/accounts/login/',
    html: '<!DOCTYPE html><html><head><title>Whatever</title></head></html>',
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
  t.is(result.detection, 'url')
})

test('instagram (login path in query is not a login wall)', t => {
  const result = isAntibot({
    url: 'https://www.instagram.com/explore/?next=/accounts/login',
    html: '<!DOCTYPE html><html><head><title>Explore</title></head></html>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('instagram (generic title on non-instagram url should not match)', t => {
  const result = isAntibot({
    html: '<!DOCTYPE html><html><head><title>Instagram</title></head></html>',
    url: 'https://example.com/accounts/login',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('instagram (blocked by status code)', t => {
  // Production k8s IPs get a bare 429 with an empty body — no login title, so
  // the HTML rule never fires and discovery never starts. Scope 429 to the
  // domain so origin rate-limits escalate to scrape.do (DC already wins).
  const url = 'https://www.instagram.com/evolving.ai'
  const result = isAntibot({ url, html: '', statusCode: 429 })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
  t.is(result.detection, 'statusCode')
  t.is(result.technique, 'waf')
})

test('instagram (429 on non-instagram url should not match)', t => {
  const result = isAntibot({
    url: 'https://example.com/some/path',
    statusCode: 429
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('instagram (200 on instagram url should not match)', t => {
  const url = 'https://www.instagram.com/evolving.ai'
  const html =
    '<!DOCTYPE html><html><head><title>Evolving AI (@evolving.ai) • Instagram photos and videos</title></head><body></body></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('instagram (logged-out pack with a real title is metadata)', t => {
  // scrape.do's logged-out haste cohort keeps the profile or post title and
  // og:image. Later tiers return the same document, so the pack name is not a
  // wall — flagging it only spends another hop on HTML we already have.
  const url = 'https://www.instagram.com/evolving.ai'
  const html =
    '<!DOCTYPE html><html><head><title>Evolving AI (@evolving.ai) • Instagram photos and videos</title></head><body><script>{"pkg_cohort":"HYP:instagram_web_logged_out_pkg"}</script></body></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('instagram (generic title with post open graph is metadata)', t => {
  // Datacenter HTML keeps <title>Instagram</title> while og:title and og:image
  // already describe the post. Rejecting it fetches the same document again.
  const url = 'https://www.instagram.com/p/DUiixLTkvv3'
  const html =
    '<!DOCTYPE html><html><head><title>Instagram</title>' +
    '<meta property="og:title" content="Local Standard Tokyo (@localstandard_tokyo) • Instagram reel">' +
    '<meta content="https://scontent.cdninstagram.com/photo.jpg" property="og:image">' +
    '</head></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('instagram (error page shell is still a wall)', t => {
  // A logged-out browser asking for a live post gets the same 404 route a
  // removed post gets, so the route cannot tell them apart.
  const url = 'https://www.instagram.com/p/Cop84x6u7CP/'
  const html =
    '<!DOCTYPE html><html><head><title>Instagram</title></head><body><script>' +
    '{"props":{"page_logging":{"name":"httpErrorPage","params":{}},"page_type":"MEDIA"},' +
    '"tracePolicy":"polaris.httpErrorPage"}' +
    '</script></body></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
})

test('instagram (post open graph whose caption has < or > is metadata)', t => {
  const url = 'https://www.instagram.com/p/Dg7MHNGGFCW/'
  const html =
    '<!DOCTYPE html><html><head><title>Instagram</title>' +
    '<meta property="og:title" content="또아리 on Instagram: &quot;제82회 정기공연 <나사와 시계추> 본예매 티켓 오픈 -> 링크&quot;">' +
    '<meta property="og:image" content="https://scontent.cdninstagram.com/photo.jpg">' +
    '</head></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

const FACEBOOK_LOGIN_PAGE =
  '<!DOCTYPE html><html lang="en" id="facebook"><head><title>Log into Facebook</title></head><body><form id="login_form" action="/login/device-based/regular/login/" method="post"></form></body></html>'

test('facebook (a page redirected to its login wall)', t => {
  const next = encodeURIComponent('https://www.facebook.com/natgeo')
  const urls = [
    `https://www.facebook.com/login/?next=${next}`,
    `https://www.facebook.com/login?next=${next}`,
    `https://www.facebook.com/login.php?next=${next}`,
    `https://www.facebook.com/login.php?rdid=cDeW1hC0D2U9HDdt&next=${next}`,
    `https://m.facebook.com/unified/login_via/app/?next=${next}&wtsid=rdr_0KMeqWpF6rzFVX0jy`,
    `https://mbasic.facebook.com/login/?next=${next}`,
    `https://web.facebook.com/Login.php?next=${next}`,
    `http://www.facebook.com/login/?next=${next}`,
    `https://m.facebook.com/unified/login_via/app?next=${next}`
  ]
  for (const url of urls) {
    for (const statusCode of [200, 400]) {
      const result = isAntibot({ url, html: FACEBOOK_LOGIN_PAGE, statusCode })
      t.is(result.provider, 'facebook', `${statusCode} ${url}`)
      t.is(result.detection, 'url', `${statusCode} ${url}`)
      t.is(result.technique, 'javascript', `${statusCode} ${url}`)
    }
  }
})

test('facebook (a page that links to its login is the page)', t => {
  const html =
    '<!DOCTYPE html><html><head><title>National Geographic</title>' +
    '<meta property="og:title" content="National Geographic">' +
    '</head><body><a href="https://www.facebook.com/login/?next=https%3A%2F%2Fwww.facebook.com%2Fnatgeo">Log in</a></body></html>'
  const result = isAntibot({
    url: 'https://www.facebook.com/natgeo/',
    html,
    statusCode: 200
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

const facebookLoginRedirect = loginUrl =>
  '<html><head><title>Redirecting...</title><script type="text/javascript" nonce="zIheIyUB">window.location.replace("https:\\/\\/www.facebook.com\\/login\\/?next=https\\u00253A\\u00252F\\u00252Fwww.facebook.com");</script>' +
  `<meta http-equiv="refresh" content="0;url=${loginUrl}" /></head><body></body></html>`

test('facebook (a page that only redirects to the login wall)', t => {
  const item = 'https://www.facebook.com/marketplace/item/1863422195023782/'
  const next = encodeURIComponent(item)
  const loginUrls = [
    `https://www.facebook.com/login/?next=${next}`,
    `https://www.facebook.com/login?next=${next}`,
    `https://web.facebook.com/login/?next=${next}`,
    `https://facebook.com/login/?next=${next}`,
    `https://en-gb.facebook.com/login/?next=${next}`,
    `http://www.facebook.com/login/?next=${next}`,
    `//www.facebook.com/login/?next=${next}`,
    `/login/?next=${next}`,
    `https://www.facebook.com/login.php?next=${next}`,
    `https://m.facebook.com/unified/login_via/app/?next=${next}`,
    `https://m.facebook.com/unified/login_via/app?next=${next}`,
    `https://www.facebook.com/login.php?rdid=cDeW1hC0D2U9HDdt&amp;next=${next}`,
    `https://www.facebook.com/login.php?rdid=cDeW1hC0D2U9HDdt&next=${next}`,
    `https://www.facebook.com/Login.PHP?next=${next}`
  ]
  for (const loginUrl of loginUrls) {
    const result = isAntibot({
      url: item,
      html: facebookLoginRedirect(loginUrl),
      statusCode: 200
    })
    t.is(result.provider, 'facebook', loginUrl)
    t.is(result.detection, 'html', loginUrl)
    t.is(result.technique, 'javascript', loginUrl)
  }
})

test('facebook (the login redirect in any spelling a browser follows)', t => {
  const login = '/login/?next=%2Fnatgeo'
  const tags = [
    `<META HTTP-EQUIV="Refresh" CONTENT="0; URL=${login}">`,
    `<meta http-equiv='refresh' content='0;url=${login}'>`,
    `<meta http-equiv=refresh content=0;url=${login}>`,
    `<meta content="0;url=${login}" http-equiv="refresh" />`,
    `<meta id="r" http-equiv = "refresh" content = " 0 ; url = ${login}">`,
    `<meta http-equiv="refresh" content="0,url=${login}">`,
    `<meta http-equiv="refresh" content="0 url=${login}">`,
    `<meta http-equiv="refresh" content="0;${login}">`,
    `<meta http-equiv="refresh" content="0.0;url=${login}">`,
    `<meta http-equiv="refresh" content="00;url=${login}">`,
    `<meta http-equiv="refresh" content=".0;url=${login}">`,
    `<meta http-equiv="refresh" content="0; url='${login}'">`,
    `<meta\nhttp-equiv="refresh"\ncontent="0;url=${login}">`,
    `<meta/http-equiv="refresh"/content="0;url=${login}">`,
    `<meta data-x="${'>'.repeat(
      3
    )}" http-equiv="refresh" content="0;url=${login}">`
  ]
  for (const tag of tags) {
    const result = isAntibot({
      url: 'https://www.facebook.com/natgeo',
      html: `<html><head>${tag}</head><body></body></html>`,
      statusCode: 200
    })
    t.is(result.provider, 'facebook', tag)
  }
})

test('facebook (a page that redirects elsewhere or quotes the redirect is the page)', t => {
  const url = 'https://www.facebook.com/natgeo/posts/1'
  const login = 'https://www.facebook.com/login/?next=%2Fnatgeo'
  const refresh = content =>
    `<html><head><meta http-equiv="refresh" content="${content}"></head><body></body></html>`
  const pages = [
    facebookLoginRedirect('https://www.facebook.com/natgeo/'),
    facebookLoginRedirect('https://www.facebook.com/natgeo/?next=%2Flogin%2F'),
    facebookLoginRedirect('https://www.facebook.com/login/?ref=homepage'),
    facebookLoginRedirect('https://www.facebook.com/login/?source_next=1'),
    facebookLoginRedirect(
      'https://www.facebook.com/login/?ref=homepage#&next=%2Fnatgeo'
    ),
    facebookLoginRedirect('https://www.facebook.com/loginx/?next=%2F'),
    facebookLoginRedirect('https://notfacebook.com/login/?next=%2F'),
    facebookLoginRedirect('https://facebook.com.example.com/login/?next=%2F'),
    facebookLoginRedirect('//example.com/login/?next=%2F'),
    refresh(`300;url=${login}`),
    refresh(`05;url=${login}`),
    refresh(`0;url=/natgeo/?u=${login}`),
    `<html><head><meta name="x" content="0;url=${login}"><meta http-equiv="refresh" content="60"></head></html>`,
    `<html><head><meta data-http-equiv="refresh" content="0;url=${login}"></head></html>`,
    `<html><head><meta http-equiv="refresh" data-content="0;url=${login}"></head></html>`,
    `<html><head><metadata http-equiv="refresh" content="0;url=${login}"></head></html>`,
    '<html><head><title>Facebook</title><noscript><meta http-equiv="refresh" content="0; URL=/natgeo/posts/1?_fb_noscript=1" /></noscript></head><body></body></html>',
    `<html><head><title>Facebook</title></head><body><p>&lt;meta http-equiv="refresh" content="0;url=${login}"&gt;</p></body></html>`,
    `<html><head><title>Facebook</title></head><body><script>{"text":"<meta http-equiv=\\"refresh\\" content=\\"0;url=${login}\\">"}</script></body></html>`
  ]
  for (const html of pages) {
    const result = isAntibot({ url, html, statusCode: 200 })
    t.is(result.detected, false, html)
    t.is(result.provider, null, html)
  }
})

const INERT_ELEMENTS = [
  'script',
  'style',
  'template',
  'textarea',
  'title',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
  'plaintext'
]

const LOGIN_REFRESH =
  '<meta http-equiv="refresh" content="0;url=/login/?next=%2Fnatgeo">'

const detectFacebookPost = html =>
  isAntibot({
    url: 'https://www.facebook.com/natgeo/posts/1',
    html,
    statusCode: 200
  })

test('facebook (a login redirect the browser never parses is the page)', t => {
  const pages = [
    `<!-- ${LOGIN_REFRESH} --><p>Post content</p>`,
    `<!--\n${LOGIN_REFRESH}\n-->`,
    `<!-- ${LOGIN_REFRESH}`,
    `<script>const a = '${LOGIN_REFRESH}'`,
    `<!-- ${LOGIN_REFRESH} --><!-- ${LOGIN_REFRESH} -->`,
    `<SCRIPT type="text/javascript">const a = '${LOGIN_REFRESH}'</SCRIPT>`,
    `<script>const a = '</scripts>${LOGIN_REFRESH}'</script>`,
    `<script>const a = '<!--'; const b = '${LOGIN_REFRESH}'</script >`,
    `<script data-a="<">const a = '${LOGIN_REFRESH}'</script>`,
    `<script ${'a="1" '.repeat(20)}data-b="${'x'.repeat(
      3000
    )}">${LOGIN_REFRESH}</script>`,
    `<template><template></template>${LOGIN_REFRESH}</template>`,
    `<plaintext></plaintext>${LOGIN_REFRESH}`,
    `<!bogus ${LOGIN_REFRESH}`,
    `<!-- a > b ${LOGIN_REFRESH} -->`,
    '<a title="never closed><meta http-equiv=refresh content=0;url=/login/?next=>',
    `<?bogus ${LOGIN_REFRESH}`,
    `<a title="${LOGIN_REFRESH.replaceAll('"', "'")}">a</a>`,
    `<meta data-x="${LOGIN_REFRESH.replaceAll('"', "'")}">`,
    `<a title="never closed>${LOGIN_REFRESH}`,
    '<meta http-equiv="refresh" content="60" content="0;url=/login/?next=%2F">',
    ...INERT_ELEMENTS.map(name => `<${name}>${LOGIN_REFRESH}</${name}>`)
  ]
  for (const html of pages) {
    t.is(detectFacebookPost(html).detected, false, html)
  }
})

test('facebook (a login redirect next to comments and scripts is a wall)', t => {
  const pages = [
    `<!-- a -->${LOGIN_REFRESH}<!-- b -->`,
    `<!-->${LOGIN_REFRESH}<p>-->`,
    `<!--->${LOGIN_REFRESH}<p>-->`,
    `<!-- x --!>${LOGIN_REFRESH}<p>-->`,
    `<!DOCTYPE html>${LOGIN_REFRESH}`,
    `<SCRIPT>a()</SCRIPT>${LOGIN_REFRESH}`,
    `</template><template></template >${LOGIN_REFRESH}`,
    `<script>a()</script>${LOGIN_REFRESH}<script>b()</script>`,
    `<script>const a = '<!--'</script>${LOGIN_REFRESH}<p>-->`,
    `<!-- <script> -->${LOGIN_REFRESH}<p></script>`,
    `<scripts>${LOGIN_REFRESH}</scripts>`,
    `<noscript>${LOGIN_REFRESH}</noscript>`,
    `<a title="<!--">a</a>${LOGIN_REFRESH}<p>-->`,
    `<a title='<!--'>a</a>${LOGIN_REFRESH}<p>-->`,
    `<a href=x data-a="1" title="<script>">a</a>${LOGIN_REFRESH}<p></script>`
  ]
  for (const html of pages) {
    t.is(detectFacebookPost(html).provider, 'facebook', html)
  }
})

test('a metaRefresh rule reads inside noscript', t => {
  const detect = isAntibot.createDetector({
    providers: [
      {
        name: 'acme',
        detections: [
          { type: 'html', rules: [{ regex: 'wall', metaRefresh: true }] }
        ]
      }
    ]
  })
  const html =
    '<noscript><meta http-equiv="refresh" content="0;url=/wall"></noscript>'

  t.is(detect({ html }).provider, 'acme')
})

test('a metaRefresh rule cannot set unlessOpenGraph', t => {
  const providers = [
    {
      name: 'refresh',
      detections: [
        {
          type: 'html',
          rules: [{ regex: 'wall', metaRefresh: true, unlessOpenGraph: true }]
        }
      ]
    }
  ]
  t.throws(() => isAntibot.createDetector({ providers }), {
    instanceOf: TypeError,
    message: 'A metaRefresh rule cannot set unlessOpenGraph'
  })
})

test('facebook (the login redirect of another site is not its wall)', t => {
  const result = isAntibot({
    url: 'https://example.com/share',
    html: facebookLoginRedirect('https://www.facebook.com/login/?next=%2F'),
    statusCode: 200
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('facebook (a login url no page was redirected to is not a wall)', t => {
  const urls = [
    'https://www.facebook.com/login/',
    'https://www.facebook.com/login.php',
    'https://www.facebook.com/login/?ref=homepage',
    'https://www.facebook.com/login/?nextpage=1',
    'https://www.facebook.com/login/identify/?ctx=recover&next=%2F',
    'https://www.facebook.com/loginx/?next=%2Fnatgeo',
    'https://www.facebook.com/natgeo/?next=%2Flogin%2F',
    'https://www.facebook.com/natgeo/login/?next=%2Fnatgeo',
    'https://www.facebook.com/natgeo/?u=https://www.facebook.com/login/?next=1',
    'https://www.facebook.com/login/?ref=homepage#&next=%2Fnatgeo',
    'https://www.facebook.com/login/?source_next=1',
    'https://www.facebook.com/business/loginpage/?next=https%3A%2F%2Fbusiness.facebook.com%2F'
  ]
  for (const url of urls) {
    const result = isAntibot({
      url,
      html: FACEBOOK_LOGIN_PAGE,
      statusCode: 200
    })
    t.is(result.detected, false, url)
  }
})

test('facebook (the login path on another domain is not its wall)', t => {
  for (const url of [
    'https://example.com/login/?next=%2Fnatgeo',
    'https://facebook.com.example.com/login/?next=%2Fnatgeo'
  ]) {
    const result = isAntibot({
      url,
      html: FACEBOOK_LOGIN_PAGE,
      statusCode: 200
    })
    t.is(result.detected, false, url)
  }
})

const INSTAGRAM_TITLE_TAG = '<meta property="og:title" content="A post">'
const INSTAGRAM_IMAGE_TAG =
  '<meta property="og:image" content="https://scontent.cdninstagram.com/photo.jpg">'
const INSTAGRAM_OPEN_GRAPH = INSTAGRAM_TITLE_TAG + INSTAGRAM_IMAGE_TAG

for (const [shape, tags] of [
  [
    'single quoted > in content',
    "<meta property='og:title' content='a -> b'>" + INSTAGRAM_IMAGE_TAG
  ],
  [
    'quoted > after spaces around =',
    '<meta property="og:title" content =\n "a -> b">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'apostrophes in unquoted values',
    "<meta name=author content=O'Brien>" +
      INSTAGRAM_OPEN_GRAPH +
      "<meta name=editor content=D'Angelo>"
  ],
  [
    'stray quotes after quoted values',
    '<meta name="a" content="b"">' +
      INSTAGRAM_OPEN_GRAPH +
      '<meta name="c" content="d"">'
  ],
  [
    'quote after = inside unquoted values',
    '<meta name=a content=x?q="y>' +
      INSTAGRAM_OPEN_GRAPH +
      '<meta name=b content=x?q="y>'
  ],
  [
    'unquoted attribute on an open graph tag',
    '<meta property="og:title" content="A post" data-x=1>' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'a broken quote inside a comment',
    INSTAGRAM_TITLE_TAG +
      '<!-- <meta name=x content=" -->' +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'a broken quote inside a script',
    "<script>s='<meta content=\"'+x</script>" +
      INSTAGRAM_IMAGE_TAG +
      INSTAGRAM_TITLE_TAG
  ],
  [
    'a caption that spells a shell og:title tag',
    '<meta property="og:title" content="A <meta property=\'og:title\' content=\'Instagram\'> post">' +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'a relative og:image after the post image',
    INSTAGRAM_OPEN_GRAPH + '<meta property="og:image" content="/logo.png">'
  ],
  ['uppercase meta tags', INSTAGRAM_OPEN_GRAPH.replaceAll('<meta', '<META')],
  [
    'a stray < between attributes',
    '<meta property="og:title" <x content="A post">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'an unquoted attribute next to a quoted >',
    '<meta property="og:title" content="a -> b" data-x=1>' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'a quoted > in uppercase meta tags',
    '<META property="og:title" content="a -> b">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'an empty og:title after the post title',
    INSTAGRAM_OPEN_GRAPH + '<meta property="og:title" content="">'
  ],
  [
    'another name before the og property',
    '<meta name="twitter:title" property="og:title" content="A post">' +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'data-content before content',
    INSTAGRAM_TITLE_TAG +
      '<meta property="og:image" data-content="x" content="https://x.test/p.jpg">'
  ],
  [
    'uppercase attribute names and keys',
    '<meta PROPERTY="OG:TITLE" CONTENT="A post">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'a repeated content attribute',
    '<meta property="og:title" content="A post" content="">' +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'an unfinished value holding an angle before the post tags',
    '<meta name="d" content="a > property=\'og:title\'">' + INSTAGRAM_OPEN_GRAPH
  ],
  [
    'open graph keys held by name',
    INSTAGRAM_OPEN_GRAPH.replaceAll('property=', 'name=')
  ],
  [
    'unquoted og values',
    INSTAGRAM_TITLE_TAG +
      '<meta property=og:image content=https://x.test/p.jpg>'
  ],
  [
    'a no-break space inside an unquoted value',
    '<meta property=og:title content=Instagram\u00A0post>' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'empty value before the tag end',
    '<meta property="og:title" content="A post" data-x= >' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'a quoted > on a tag of exactly 1000 segments',
    `<meta property="og:title" content="a > b"${'=x'.repeat(498)}>` +
      INSTAGRAM_IMAGE_TAG
  ]
]) {
  test(`instagram (post open graph with ${shape} is metadata)`, t => {
    const url = 'https://www.instagram.com/p/Dg7MHNGGFCW/'
    const html = `<html><head><title>Instagram</title>${tags}</head></html>`
    t.is(isAntibot({ url, html, statusCode: 200 }).detected, false)
  })
}

for (const [shape, markup] of [
  [
    'an unterminated meta tag with many attributes',
    `<meta ${'a="b" c=dd e '.repeat(40)}<x>`
  ],
  [
    'many meta tag starts before an unfinished quoted >',
    `${'<meta '.repeat(1e5)}=">"`
  ],
  [
    'many meta tag starts inside unquoted values',
    `${'<meta/x='.repeat(1e5)}=">"`
  ],
  ['many meta tag starts and no closing >', '<meta '.repeat(1e6)],
  ['a meta tag with millions of attributes', `<meta ${'a=b '.repeat(1e7)}>`]
]) {
  test(`instagram (${shape} is read without backtracking or overflow)`, t => {
    const url = 'https://www.instagram.com/p/Dg7MHNGGFCW/'
    const html = `<title>Instagram</title>${markup}`
    t.is(isAntibot({ url, html, statusCode: 200 }).detected, true)
  })
}

for (const [shape, tags] of [
  [
    'a relative og:image',
    INSTAGRAM_TITLE_TAG + '<meta property="og:image" content="/logo.png">'
  ],
  [
    'an og:title on a tag that is not meta',
    '<metadata property="og:title" content="A post">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'an og:image that is only a scheme',
    INSTAGRAM_TITLE_TAG + '<meta property="og:image" content="https://">'
  ],
  [
    'an og key held by a data attribute',
    '<meta data-property="og:title" content="A post">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'only another named meta tag beside the image',
    '<meta name="author" content="A post">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'a quoted > on a tag of 1001 segments',
    `<meta property="og:title" content="a > b"${'=x'.repeat(498)}=>` +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'an og:image inside the value of another meta tag',
    INSTAGRAM_TITLE_TAG +
      '<meta content="<meta property=og:image content=https://x.test/p.jpg>">'
  ],
  [
    'a quoted > before an unterminated quote',
    INSTAGRAM_IMAGE_TAG + '<meta property="og:title" content="a > b" x=">'
  ],
  [
    'an og key spelled inside another value',
    '<meta name="description" content="set property=\'og:title\' here">' +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'an og key spelled inside an unfinished value',
    '<meta name="description" content="a > property=\'og:title\' b">' +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'an og key spelled inside an unquoted value',
    '<meta data-a=x/property="og:title" content="A post">' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'an og key inside a value cut before its closing quote',
    "<meta data-a=\"set property='og:title' content='A post' > x\">" +
      INSTAGRAM_IMAGE_TAG
  ],
  [
    'an og:image URL with a port and no host',
    INSTAGRAM_TITLE_TAG + '<meta property="og:image" content="https://:443">'
  ],
  [
    'an og:image URL with an empty authority',
    INSTAGRAM_TITLE_TAG +
      '<meta property="og:image" content="https:///logo.png">'
  ],
  [
    'an unquoted shell og:title',
    '<meta property=og:title content=Instagram>' + INSTAGRAM_IMAGE_TAG
  ],
  [
    'an empty og:title',
    '<meta property="og:title" content="">' + INSTAGRAM_IMAGE_TAG
  ]
]) {
  test(`instagram (generic title with ${shape} is still a wall)`, t => {
    const url = 'https://www.instagram.com/p/Dg7MHNGGFCW/'
    const html = `<html><head><title>Instagram</title>${tags}</head></html>`
    t.is(isAntibot({ url, html, statusCode: 200 }).detected, true)
  })
}

test('instagram (generic title with a shell og:title is still a wall)', t => {
  const url = 'https://www.instagram.com/p/DUiixLTkvv3'
  const html =
    '<!DOCTYPE html><html><head><title>Instagram</title>' +
    '<meta property="og:title" content="Instagram">' +
    '<meta property="og:image" content="https://static.cdninstagram.com/logo.webp">' +
    '</head></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
  t.is(result.detection, 'html')
})

test('instagram (generic title with og:title and no image is still a wall)', t => {
  const url = 'https://www.instagram.com/p/DUiixLTkvv3'
  const html =
    '<!DOCTYPE html><html><head><title>Instagram</title>' +
    '<meta property="og:title" content="Local Standard Tokyo (@localstandard_tokyo) • Instagram reel">' +
    '</head></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
})

test('instagram (logged-out pack with generic title is still a shell)', t => {
  const url = 'https://www.instagram.com/evolving.ai'
  const html =
    '<!DOCTYPE html><html><head><title>Instagram</title></head><body><script>{"pkg_cohort":"HYP:instagram_web_logged_out_pkg"}</script></body></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'instagram')
  t.is(result.detection, 'html')
})

test('instagram (PolarisLoggedOut without logged-out pack is not a wall)', t => {
  const url = 'https://www.instagram.com/evolving.ai'
  const html =
    '<!DOCTYPE html><html><head><title>Evolving AI (@evolving.ai) • Instagram photos and videos</title></head><body><script>PolarisLoggedOutUpsellExposureV2</script></body></html>'
  const result = isAntibot({ url, html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('youtube (search results are served under the bare YouTube title)', t => {
  const html =
    '<title> - YouTube</title><script>var ytInitialData = {"contents":{"twoColumnSearchResultsRenderer":{"primaryContents":{"sectionListRenderer":{"contents":[{"videoRenderer":{"videoId":"0MJYtJsRpgA"}}]}}}}}</script>'
  const url = 'https://www.youtube.com/results?search_query=super+simple+songs'
  t.is(isAntibot({ html, url, statusCode: 200 }).detected, false)
})

test('youtube (a playlist nobody can view is not a wall)', t => {
  const html =
    '<title> - YouTube</title><script>var ytInitialData = {"alerts":[{"alertRenderer":{"type":"ERROR","text":{"runs":[{"text":"This playlist type is unviewable."}]}}}]}</script>'
  const url = 'https://www.youtube.com/playlist?list=RDZ0MJYtJsRpg'
  t.is(isAntibot({ html, url, statusCode: 200 }).detected, false)
})

const youtubeHashtagPage = videos =>
  `<title> - YouTube</title><script>var ytInitialData = {"contents":{"twoColumnBrowseResultsRenderer":{"tabs":[{"tabRenderer":{"content":{"richGridRenderer":{"contents":[${videos}],"targetId":"browse-feedFEhashtag"}}}}]}},"header":{"pageHeaderRenderer":{"pageTitle":"#cooking"}}}</script>`

test('youtube (a hashtag page is served under the bare YouTube title)', t => {
  for (const [url, videos] of [
    [
      'https://www.youtube.com/hashtag/cooking',
      '{"richItemRenderer":{"content":{"videoRenderer":{"videoId":"0MJYtJsRpgA"}}}}'
    ],
    ['https://www.youtube.com/hashtag/zzqxjvkwpy83719xq', '']
  ]) {
    const html = youtubeHashtagPage(videos)
    t.is(isAntibot({ url, html, statusCode: 200 }).detected, false, url)
  }
})

test('youtube (a bot check that links a hashtag is a wall)', t => {
  const html =
    '<title> - YouTube</title><script>var ytInitialPlayerResponse = {"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you’re not a bot"}};var ytInitialData = {"navigationEndpoint":{"commandMetadata":{"webCommandMetadata":{"url":"/hashtag/cooking"}},"browseEndpoint":{"browseId":"FEhashtag"}}}</script>'
  const result = isAntibot({
    html,
    statusCode: 200,
    url: 'https://www.youtube.com/watch?v=jNQXAC9IVRw'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'youtube')
})

test('youtube (empty title in html)', t => {
  const html =
    '<!DOCTYPE html><html><head><title> - YouTube</title></head><body><ytd-app disable-upgrade="true"></ytd-app></body></html>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'youtube')
})

test('youtube (bot check page without open graph)', t => {
  const html =
    '<!DOCTYPE html><html><head><title> - YouTube</title><link rel="canonical" href="undefined"></head>' +
    '<body><script>var ytInitialPlayerResponse = {"playabilityStatus":{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you\u2019re not a bot"}}</script></body></html>'
  const result = isAntibot({
    html,
    url: 'https://www.youtube.com/watch?v=D55yAMgOds0'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'youtube')
})

test('youtube (channel page with an empty title and its open graph is metadata)', t => {
  const html =
    '<!DOCTYPE html><html><head><title> - YouTube</title>' +
    '<meta property="og:title" content="iQIYI Animation-Get the iQIYI APP">' +
    '<meta property="og:image" content="https://yt3.googleusercontent.com/avatar.jpg">' +
    '</head><body></body></html>'
  const result = isAntibot({
    html,
    url: 'https://www.youtube.com/channel/UCQe8YEJaNoqWQCiw0p6XjXg'
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('youtube (channel named Instagram with its open graph is metadata)', t => {
  const html =
    '<!DOCTYPE html><html><head><title> - YouTube</title>' +
    '<meta property="og:title" content="Instagram">' +
    '<meta property="og:image" content="https://yt3.googleusercontent.com/avatar.jpg">' +
    '</head><body></body></html>'
  const result = isAntibot({
    html,
    url: 'https://www.youtube.com/@instagram'
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('custom provider named like an object member reads its open graph', t => {
  const detect = isAntibot.createDetector({
    providers: [
      {
        name: 'constructor',
        detections: [
          {
            type: 'html',
            rules: [{ contains: 'wall', unlessOpenGraph: true }]
          }
        ]
      }
    ]
  })
  const html =
    'wall<meta property="og:title" content="A post">' +
    '<meta property="og:image" content="https://x.test/p.jpg">'
  t.is(detect({ html }).detected, false)
})

test('youtube (no antibot with normal title)', t => {
  const html =
    '<!DOCTYPE html><html><head><title>My Video - YouTube</title></head><body></body></html>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

const youtubeWatchPage = playabilityStatus =>
  '<!DOCTYPE html><html><head><title> - YouTube</title></head><body>' +
  '<script>var ytInitialPlayerResponse = {"responseContext":{},' +
  `"playabilityStatus":${playabilityStatus}};</script></body></html>`

test('youtube (bot check is a wall)', t => {
  const html = youtubeWatchPage(
    '{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you’re not a bot"}'
  )
  const result = isAntibot({
    html,
    url: 'https://www.youtube.com/watch?v=jNQXAC9IVRw',
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'youtube')
})

test('youtube (deleted video is not a wall)', t => {
  for (const reason of [
    'This video is unavailable',
    'Video unavailable',
    "This video has been removed for violating YouTube's Terms of Service",
    'Este vídeo no está disponible'
  ]) {
    const html = youtubeWatchPage(`{"status":"ERROR","reason":"${reason}"}`)
    const result = isAntibot({
      html,
      url: 'https://www.youtube.com/watch?v=oWYKIeC1mEY',
      statusCode: 200
    })
    t.is(result.detected, false, reason)
  }
})

test('youtube (private video is not a wall)', t => {
  const html = youtubeWatchPage(
    '{"status":"LOGIN_REQUIRED","reason":"Private video","messages":["This is a private video. Please sign in to verify that you may see it."]}'
  )
  const result = isAntibot({
    html,
    url: 'https://www.youtube.com/watch?v=_DdJyV5vfWU',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('youtube (private video is not a wall in any language)', t => {
  for (const [reason, trackingParams] of [
    [
      'Vídeo privado',
      'CAIQ8FsiEwj58bql3d6YAxX5ZUECHXuxKNkyDXByaXZhdGVfdmlkZW_KAQS8E2bx'
    ],
    ['非公開動画', Buffer.from('private_video').toString('base64url')],
    ['Privates Video', Buffer.from('2\rprivate_video').toString('base64url')]
  ]) {
    const html = youtubeWatchPage(
      `{"status":"LOGIN_REQUIRED","reason":"${reason}","errorScreen":{"clickTrackingParams":"${trackingParams}"}}`
    )
    const result = isAntibot({
      html,
      url: 'https://www.youtube.com/watch?v=_DdJyV5vfWU',
      statusCode: 200
    })
    t.is(result.detected, false, reason)
  }
})

test('youtube (a localized sign-in wall without a private video is a wall)', t => {
  for (const reason of [
    'Inicia sesión para confirmar que no eres un bot',
    'Sign in to confirm your age'
  ]) {
    const html = youtubeWatchPage(
      `{"status":"LOGIN_REQUIRED","reason":"${reason}","errorScreen":{"clickTrackingParams":"CAIQ8FsiEwj58bql3d6YAxX5ZUECHXuxKNk"}}`
    )
    const result = isAntibot({
      html,
      url: 'https://www.youtube.com/watch?v=6kLq3WMV1nU',
      statusCode: 200
    })
    t.is(result.detected, true, reason)
  }
})

const youtubeSignInScreen = ({ reason, stateEntityStoreKey = '', skip = '' }) =>
  youtubeWatchPage(
    `{"status":"LOGIN_REQUIRED","reason":"${reason}","errorScreen":{"playerInterstitialRenderer":{` +
      `"content":{"interstitialViewModel":{"title":{"content":"${reason}"},` +
      '"loggingDirectives":{"trackingParams":"CAEQ4NYU","visibility":{"types":"12"}}}},' +
      `"stateEntityStoreKey":"${stateEntityStoreKey}"}}${skip},"contextParams":"Q0FFU0FnZ0I="}`
  )

const SHORT_STATE_KEY = 'EhlFb2tiYVlEcEd0b0xPR0lOX1JFUVVJUkVEILsDKAE%3D'

const BOT_CHECK_SKIP =
  ',"skip":{"playabilityErrorSkipConfig":{"skipOnPlayabilityError":false}}'

const isYoutubeWall = html =>
  isAntibot({
    html,
    url: 'https://www.youtube.com/watch?v=EokbaYDpGto',
    statusCode: 200
  }).detected

test('youtube (a video that needs a sign-in is not a wall in any language)', t => {
  for (const reason of [
    'Please sign in',
    'Inicia sesión',
    'Bitte melde dich an.',
    'ログインしてください。'
  ]) {
    for (const stateEntityStoreKey of ['', SHORT_STATE_KEY]) {
      t.false(
        isYoutubeWall(youtubeSignInScreen({ reason, stateEntityStoreKey })),
        reason
      )
    }
  }
})

test('youtube (the bot check with the same screen is a wall in any language)', t => {
  for (const reason of [
    'Sign in to confirm you’re not a bot',
    'Inicia sesión para confirmar que no eres un bot',
    'Melde dich an, damit wir sehen, dass du kein Bot bist',
    'ログインして bot ではないことを確認してください'
  ]) {
    for (const stateEntityStoreKey of ['', SHORT_STATE_KEY]) {
      const html = youtubeSignInScreen({
        reason,
        stateEntityStoreKey,
        skip: BOT_CHECK_SKIP
      })
      t.true(isYoutubeWall(html), reason)
    }
  }
})

test('youtube (only an error alert or a rendered results list clears the wall)', t => {
  for (const data of [
    '{"preloadMessageNames":["alertRenderer","microformatDataRenderer"]}',
    '{"preloadMessageNames":["twoColumnSearchResultsRenderer","sectionListRenderer"]}',
    '{"alerts":[{"alertRenderer":{"type":"INFO"}}]}'
  ]) {
    const html =
      youtubeWatchPage(
        '{"status":"LOGIN_REQUIRED","reason":"Sign in to confirm you’re not a bot"}'
      ) + `<script>var ytInitialData = ${data};</script>`
    const result = isAntibot({
      html,
      url: 'https://www.youtube.com/watch?v=jNQXAC9IVRw',
      statusCode: 200
    })
    t.is(result.detected, true, data)
  }
})

test('anubis (html anubis_challenge script tag)', t => {
  const html =
    '<script id="anubis_challenge" type="application/json">{"rules":{"algorithm":"metarefresh"}}</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'anubis')
  t.is(result.detection, 'html')
})

test('anubis (html static path)', t => {
  const html =
    '<img src="https://example.com/.within.website/x/cmd/anubis/static/img/pensive.webp">'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'anubis')
  t.is(result.detection, 'html')
})

test('anubis (no false positive for anubis_challenge in plain text)', t => {
  const html = '<p>The template uses anubis_challenge as a key</p>'
  const result = isAntibot({ html, headers: {} })
  t.is(result.detected, false)
})

test('anubis (no false positive for anubis_challenge as non-script element)', t => {
  const html = '<div id="anubis_challenge">some content</div>'
  const result = isAntibot({ html, headers: {} })
  t.is(result.detected, false)
})

test('anubis (no false positive for within.website in html text)', t => {
  const html = '<p>Read more at within.website blog</p>'
  const result = isAntibot({ html, headers: {} })
  t.is(result.detected, false)
})

test('anubis (regex is case-sensitive)', t => {
  const html =
    '<SCRIPT id="anubis_challenge" type="application/json">{"rules":{"algorithm":"metarefresh"}}</SCRIPT>'
  const result = isAntibot({ html, headers: {} })
  t.is(result.detected, false)
})

test('amazon (x-cache Error from cloudfront + amazon URL + status 500)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.com/dp/B000000000',
    headers: { 'x-cache': 'Error from cloudfront' },
    statusCode: 500
  })
  t.is(result.detected, true)
  t.is(result.provider, 'amazon')
  t.is(result.detection, 'headers')
})

test('amazon (no match without status 500)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.com/dp/B000000000',
    headers: { 'x-cache': 'Error from cloudfront' },
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('amazon (no match when statusCode omitted)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.com/dp/B000000000',
    headers: { 'x-cache': 'Error from cloudfront' }
  })
  t.is(result.detected, false)
})

test('amazon (captcha page with csm-captcha-instrumentation)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.es/-/en/Earpads-Earbuds/dp/B0FSKMP53K',
    html: '<script src="https://images-eu.ssl-images-amazon.com/images/G/01/csminstrumentation/csm-captcha-instrumentation.min.js"></script>',
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'amazon')
  t.is(result.detection, 'html')
})

test('amazon (csm-captcha-instrumentation on non-amazon URL should not match)', t => {
  const result = isAntibot({
    url: 'https://example.com/page',
    html: '<script src="https://images-eu.ssl-images-amazon.com/images/G/01/csminstrumentation/csm-captcha-instrumentation.min.js"></script>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

const AMAZON_CONTINUE_SHOPPING_FORM =
  '<form method="get" action="https://www.amazon.com/errors_page/validateCaptcha" name=""><button type="submit" class="a-button-text" alt="Continue shopping">Continue shopping</button></form>'

for (const url of [
  'https://www.amazon.com/dp/0735211299',
  'https://www.amazon.com/checkpoint/continue?token=v1.token'
]) {
  test(`amazon (continue shopping page at ${new URL(url).pathname})`, t => {
    const result = isAntibot({
      url,
      html: AMAZON_CONTINUE_SHOPPING_FORM,
      statusCode: 200
    })
    t.is(result.detected, true)
    t.is(result.provider, 'amazon')
    t.is(result.detection, 'html')
    t.is(result.technique, 'waf')
  })
}

test('amazon (continue shopping page on another store with a relative action)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.co.uk/dp/0735211299',
    html: '<form method="get" action="/errors_page/validateCaptcha"></form>'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'amazon')
  t.is(result.technique, 'waf')
})

for (const path of ['/errors_page/other', '/other/validateCaptcha']) {
  test(`amazon (form action ${path} should not match)`, t => {
    const result = isAntibot({
      url: 'https://www.amazon.com/dp/0735211299',
      html: `<form method="get" action="${path}"></form>`,
      statusCode: 200
    })
    t.is(result.detected, false)
  })
}

const AMAZON_CHECKPOINT_FORM =
  '<form method="POST" action="https://www.amazon.com/checkpoint/validate" id="checkpointForm"><button type="submit" name="continueClick" value="true">Continue shopping</button></form>'

test('amazon (checkpoint form)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.com/checkpoint/continue?token=token',
    html: AMAZON_CHECKPOINT_FORM,
    statusCode: 200
  })
  t.is(result.detected, true)
  t.is(result.provider, 'amazon')
  t.is(result.detection, 'html')
  t.is(result.technique, 'waf')
})

test('amazon (checkpoint form on another store with a relative action)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.co.uk/dp/0735211299',
    html: '<form method="POST" action="/checkpoint/validate"></form>'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'amazon')
  t.is(result.technique, 'waf')
})

for (const path of ['/checkpoint/other', '/other/validate']) {
  test(`amazon (form action ${path} should not match)`, t => {
    const result = isAntibot({
      url: 'https://www.amazon.com/dp/0735211299',
      html: `<form method="POST" action="${path}"></form>`,
      statusCode: 200
    })
    t.is(result.detected, false)
  })
}

test('amazon (checkpoint form on non-amazon URL should not match)', t => {
  const result = isAntibot({
    url: 'https://example.com/checkpoint/continue',
    html: AMAZON_CHECKPOINT_FORM,
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('amazon (continue shopping text without the captcha form should not match)', t => {
  const result = isAntibot({
    url: 'https://www.amazon.com/dp/0735211299',
    html: '<title>Atomic Habits</title><a href="/">Continue shopping</a>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('amazon (continue shopping page on non-amazon URL should not match)', t => {
  const result = isAntibot({
    url: 'https://example.com/page',
    html: AMAZON_CONTINUE_SHOPPING_FORM,
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('amazon (cloudfront error off amazon is not amazon)', t => {
  const result = isAntibot({
    url: 'https://example.com/',
    headers: { 'x-cache': 'Error from cloudfront' },
    statusCode: 403
  })
  t.not(result.provider, 'amazon')
  t.is(result.provider, 'cloudfront')
})

test('cloudfront (x-cache Error from cloudfront)', t => {
  const result = isAntibot({
    url: 'https://www.un.org/en/about-us',
    headers: { 'x-cache': 'Error from cloudfront' },
    statusCode: 403
  })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudfront')
  t.is(result.technique, 'waf')
})

test('cloudfront (html error page on 403)', t => {
  const result = isAntibot({
    url: 'https://www.un.org/en/about-us',
    html: '<title>ERROR: The request could not be satisfied</title>',
    statusCode: 403
  })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudfront')
  t.is(result.technique, 'waf')
})

test('cloudfront (a private Kahoot quiz is the answer of its site, not a block)', t => {
  const input = {
    url: 'https://create.kahoot.it/details/quiz/00000000-0000-4000-8000-000000000000',
    headers: { server: 'openresty', 'x-cache': 'Error from cloudfront' }
  }
  const page =
    '<!DOCTYPE html><html lang="en"><head></head><body><h1>We couldn’t find what you were looking for!</h1><script>window.ENV = {"environment":"production","kahootHostname":"kahoot.it"};</script></body></html>'
  for (const statusCode of [403, 503]) {
    t.is(isAntibot({ ...input, statusCode, html: page }).detected, false)

    const blocked = isAntibot({
      ...input,
      statusCode,
      html: '<html><head><title>403 Forbidden</title></head><body></body></html>'
    })
    t.is(blocked.provider, 'cloudfront')
  }
})

const RELAYED_BY_CLOUDFRONT = { 'x-cache': 'Error from cloudfront' }
const STOCK_503 =
  '<html>\r\n<head><title>503 Service Temporarily Unavailable</title></head>\r\n<body>\r\n<center><h1>503 Service Temporarily Unavailable</h1></center>\r\n<hr><center>nginx</center>\r\n</body>\r\n</html>'
const MAINTENANCE_NOTICE =
  'Site is currently undergoing scheduled maintenance. Please check back soon'

const DOWN_ORIGINS = {
  'stock page': [{ 'content-type': 'text/html' }, STOCK_503],
  'plain text notice': [{ 'content-type': 'text/plain' }, MAINTENANCE_NOTICE],
  'plain text notice with a charset': [
    { 'Content-Type': 'Text/Plain; charset=utf-8' },
    MAINTENANCE_NOTICE
  ],
  'plain text notice a browser wrapped': [
    { 'content-type': 'text/plain' },
    `<html><head></head><body><pre>${MAINTENANCE_NOTICE}</pre></body></html>`
  ],
  'empty answer': [{ 'content-length': '0' }, ''],
  'empty answer a browser replaced with its own page': [
    { 'content-length': '0' },
    '<html><body><div id="main-frame-error"></div></body></html>'
  ]
}

test('cloudfront (a 503 of a site that is down is not a block)', t => {
  for (const [name, [headers, html]] of Object.entries(DOWN_ORIGINS)) {
    const result = isAntibot({
      headers: { ...RELAYED_BY_CLOUDFRONT, ...headers },
      html,
      statusCode: 503
    })
    t.is(result.detected, false, name)
  }
})

test('cloudfront (a 403 in the same shapes is a block)', t => {
  for (const [name, [headers, html]] of Object.entries(DOWN_ORIGINS)) {
    const result = isAntibot({
      headers: { ...RELAYED_BY_CLOUDFRONT, ...headers },
      html,
      statusCode: 403
    })
    t.is(result.provider, 'cloudfront', name)
  }
})

test('cloudfront (a 503 that is not a down origin is a block)', t => {
  for (const [headers, html] of [
    [{}, undefined],
    [
      { 'content-type': 'text/html', 'content-length': '9324' },
      '<title>B&amp;Q</title><h1>Sorry, our techies are currently working on diy.com</h1>'
    ],
    [
      { 'content-type': 'text/html' },
      '<title>ERROR: The request could not be satisfied</title>'
    ],
    [
      { 'content-type': 'text/html' },
      '<h1>503 Service Temporarily Unavailable</h1>'
    ],
    [
      { 'content-type': 'multipart/mixed; type="text/plain"' },
      'A body that is not plain text'
    ]
  ]) {
    const result = isAntibot({
      headers: { ...RELAYED_BY_CLOUDFRONT, ...headers },
      html,
      statusCode: 503
    })
    t.is(result.provider, 'cloudfront', html)
  }
})

test('cloudfront (a 502 or 504 it relays is still a block)', t => {
  for (const statusCode of [502, 504]) {
    const result = isAntibot({
      headers: { ...RELAYED_BY_CLOUDFRONT, 'content-length': '0' },
      statusCode
    })
    t.is(result.provider, 'cloudfront', String(statusCode))
  }
})

test('cloudfront (no false positive: Error from cloudfront on 200)', t => {
  const result = isAntibot({
    url: 'https://www.un.org/en/about-us',
    headers: { 'x-cache': 'Error from cloudfront' },
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('cloudfront (no false positive: Miss from cloudfront on 200)', t => {
  const result = isAntibot({
    url: 'https://www.un.org/en/about-us',
    headers: { 'x-cache': 'Miss from cloudfront' },
    html: '<title>About Us | United Nations</title>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('cloudfront (no false positive: error copy on a 200 page)', t => {
  const result = isAntibot({
    url: 'https://example.com/cloudfront-errors',
    html: '<p>The request could not be satisfied. CloudFront returns this when the request is blocked.</p>',
    statusCode: 200
  })
  t.is(result.detected, false)
})

test('fullstory-challenge (html _fs-ch- asset path)', t => {
  const html =
    '<title>Client Challenge</title><link href="/_fs-ch-1T1wmsGaOgGaSxcX/assets/styles.css" rel="stylesheet" />'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'fullstory-challenge')
  t.is(result.detection, 'html')
})

test('fullstory-challenge (cookie)', t => {
  const headers = {
    'set-cookie': '_fs_ch_st_FSBmUei20MqUiJb9=Aa-8rem4vo; Path=/'
  }
  for (const statusCode of [202, 400, 403, 405, 429, 503]) {
    const result = isAntibot({ headers, statusCode })
    t.is(result.detected, true)
    t.is(result.provider, 'fullstory-challenge')
    t.is(result.detection, 'cookies')
  }
})

test('fullstory-challenge (no false positive for the cookie on a served page or without a status)', t => {
  const headers = {
    'set-cookie': '_fs_ch_st_FSBmUei20MqUiJb9=Aa-8rem4vo; Path=/'
  }
  for (const statusCode of [undefined, 200]) {
    t.is(
      isAntibot({ headers, html: '<html>ok</html>', statusCode }).detected,
      false
    )
  }
})

test('fullstory-challenge (html wall on a 200 is still detected)', t => {
  const html =
    '<title>Client Challenge</title><link href="/_fs-ch-1T1wmsGaOgGaSxcX/assets/styles.css" rel="stylesheet" />'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'fullstory-challenge')
  t.is(result.detection, 'html')
})

test('fullstory-challenge (no false positive for Client Challenge without _fs-ch-)', t => {
  const html = '<h1>Client Challenge Management Portal</h1>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('fullstory-challenge (no false positive for Fastly NGWAF script on a content page)', t => {
  const html =
    '<title>The Disadvantages of Pivot Tables</title><article>Hearst article</article><script src="/_fs-ch-1T1wmsGaOgGaSxcX/assets/script.js" id="fastly-ngwaf-script"></script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
  t.is(
    isAntibot({
      html: '<title>Client Challenger</title><link href="/_fs-ch-x/assets/styles.css" />',
      statusCode: 200
    }).detected,
    false
  )
})

test('aws-waf (header)', t => {
  const headers = { 'x-amzn-waf-action': 'CHALLENGE' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'aws-waf')
  t.is(result.technique, 'javascript')
})

test('aws-waf (x-amzn-requestid on a 200 is not a block)', t => {
  const headers = { 'x-amzn-requestid': 'ee270925-a72c-4312-a2c7-c680bc157787' }
  const result = isAntibot({
    headers,
    statusCode: 200,
    html: '<article>Genesis -part 9</article>'
  })
  t.is(result.detected, false)
})

test('aws-waf (html aws-waf)', t => {
  const html = '<script>aws-waf.init();</script>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'aws-waf')
})

test('aws-waf (html awswaf challenge.js on a blocking status)', t => {
  const html = '<script src="/awswaf/challenge.js"></script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'aws-waf')
})

test('aws-waf (SDK challenge.js on a 200 is not a block)', t => {
  const html =
    '<script src="https://a40627b4876a.edge.sdk.awswaf.com/a40627b4876a/challenge.js" defer></script><article>checkout</article>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('aws-waf (SDK integration URL on a 200 is not a block)', t => {
  const html =
    '<script>window.WEB_ACL_INTEGRATION_URL="https://a40627b4876a.edge.sdk.awswaf.com/a40627b4876a/b00be2a099fd"</script><article>checkout</article>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, false)
})

test('aws-waf (gokuProps interstitial on a 200)', t => {
  const html = '<script>window.gokuProps={"key":"k"}</script>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'aws-waf')
})

test('aws-waf (no false positive for bare mention)', t => {
  const html = '<p>How to configure aws-waf rules in awswaf docs</p>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
})

test('aws-waf (aws-waf-token set-cookie on a blocking status)', t => {
  const headers = { 'set-cookie': 'aws-waf-token=abc123; path=/' }
  const result = isAntibot({ headers, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'aws-waf')
})

test('aws-waf (aws-waf-token leftover on a 200 is not a block)', t => {
  const headers = { 'set-cookie': 'aws-waf-token=abc123; path=/' }
  const result = isAntibot({
    headers,
    statusCode: 200,
    html: '<article>ok</article>'
  })
  t.is(result.detected, false)
})

test('createTestPattern with invalid regex catches error', t => {
  const { createTestPattern } = require('../src')
  const has = createTestPattern('test')
  t.is(has('[invalid(regex'), false)
})

test('testPattern with invalid regex', t => {
  const result = isAntibot({ url: 'test', html: 'test' })
  // Should not throw and should return no detection
  t.is(result.detected, false)
  t.is(result.provider, null)
})

const NCBI_BODY = `
const challengeId = "abc";
const challengeDomain = "pubmed.ncbi.nlm.nih.gov";
fetch("/_pow/solve", { method: "POST" });
`

const NCBI_SCRIPT = `<script>${NCBI_BODY}</script>`

const NCBI_CHALLENGE = `<title>pubmed.ncbi.nlm.nih.gov</title>${NCBI_SCRIPT}`

const NCBI_QUOTING_ELEMENTS = [
  'style',
  'noscript',
  'textarea',
  'title',
  'xmp',
  'iframe',
  'noembed',
  'noframes',
  'template'
]

test('ncbi (the proof of work page, whatever its status or host)', t => {
  for (const url of [
    'https://pubmed.ncbi.nlm.nih.gov/1/',
    'https://pmc.ncbi.nlm.nih.gov/articles/PMC1/',
    'https://example.com/'
  ]) {
    for (const statusCode of [200, 203, 403, undefined]) {
      const result = isAntibot({ url, statusCode, html: NCBI_CHALLENGE })
      t.is(result.provider, 'ncbi')
      t.is(result.detection, 'html')
      t.is(result.technique, 'javascript')
    }
  }
})

test('ncbi (markup around the script keeps it the proof of work page)', t => {
  for (const html of [
    NCBI_CHALLENGE.replaceAll('\n', ''),
    `\uFEFF<!doctype html><!-- <textarea> -->${NCBI_SCRIPT}`,
    `<template><p></p></template>${NCBI_SCRIPT}`,
    `<template><template></template></template>${NCBI_SCRIPT}`,
    `<textarea data-a="</textarea>"></textarea>${NCBI_SCRIPT}`,
    `<script>window.a = 1</script>${NCBI_SCRIPT}`,
    `${'<br>'.repeat(5000)}${NCBI_SCRIPT}`,
    `<noscript></noscript>${NCBI_SCRIPT}`
  ]) {
    t.is(isAntibot({ html }).provider, 'ncbi', html.slice(0, 80))
  }
})

test('ncbi (a page that only quotes the script is not the proof of work)', t => {
  for (const html of [
    ...NCBI_QUOTING_ELEMENTS.map(name => `<${name}>${NCBI_SCRIPT}</${name}>`),
    `<textarea data-a="</textarea>">${NCBI_SCRIPT}</textarea>`,
    `<template><template></template>${NCBI_SCRIPT}</template>`,
    `<plaintext>${NCBI_SCRIPT}`,
    `<noscript></noscriptx>${NCBI_SCRIPT}</noscript>`,
    `<style>${NCBI_BODY}</style>`,
    `<!-- ${NCBI_SCRIPT} -->`,
    `<div title='${NCBI_SCRIPT.replaceAll("'", '')}'></div>`,
    `<pre>${NCBI_CHALLENGE.replaceAll('<', '&lt;')}</pre>`,
    `${NCBI_BODY}<script `
  ]) {
    t.is(isAntibot({ html }).detected, false, html)
  }
})

test('ncbi (a page that is not the proof of work is not detected)', t => {
  const url = 'https://pubmed.ncbi.nlm.nih.gov/1/'
  for (const html of [
    '<title>pubmed.ncbi.nlm.nih.gov</title>',
    NCBI_CHALLENGE.replace('/_pow/solve', '/solve'),
    NCBI_CHALLENGE.replace('/_pow/solve', '/api/_pow/solve'),
    NCBI_CHALLENGE.replace('/_pow/solve', '/_pow/solved'),
    NCBI_CHALLENGE.replace('challengeId', 'articleId'),
    NCBI_CHALLENGE.replace('challengeDomain', 'articleDomain'),
    NCBI_CHALLENGE.replace('"abc"', 'createId()'),
    NCBI_CHALLENGE.replace('"pubmed.ncbi.nlm.nih.gov";', 'location.host;'),
    NCBI_CHALLENGE.replace('<script>', '<script>"use strict";'),
    NCBI_CHALLENGE.replace('<script>', '<script type="text/plain">'),
    NCBI_CHALLENGE.replace('<script>', '<pre>'),
    `${NCBI_CHALLENGE.replace('/_pow/solve', '/solve')}<p>"/_pow/solve"</p>`
  ]) {
    t.is(isAntibot({ url, statusCode: 203, html }).detected, false, html)
  }
})

test('an inlineScriptContains rule reads no other way', t => {
  const detector = rule => () =>
    isAntibot.createDetector({
      providers: [
        {
          name: 'acme',
          detections: [
            {
              type: 'html',
              rules: [{ regex: 'a', inlineScriptContains: 'a', ...rule }]
            }
          ]
        }
      ]
    })

  t.throws(detector({ unlessOpenGraph: true }), {
    message: 'An inlineScriptContains rule cannot set unlessOpenGraph'
  })
  t.throws(detector({ metaRefresh: true }), {
    message: 'A metaRefresh rule cannot set inlineScriptContains'
  })
})

const NCBI_DOWNLOAD_BODY = `
    const POW_CHALLENGE = "VwR3BGt3:OQ34m-LOYg67"
    const POW_DIFFICULTY = "4"
    const POW_COOKIE_NAME = "cloudpmc-viewer-pow"
    const POW_COOKIE_PATH = "/"
    const POW_COOKIE_EXPIRATION = "0.208333"

    window.ncbi.pmc.pow.init(POW_CHALLENGE, POW_DIFFICULTY, POW_COOKIE_NAME, POW_COOKIE_EXPIRATION, POW_COOKIE_PATH);
`

const NCBI_DOWNLOAD_SCRIPT = `<script type="module">${NCBI_DOWNLOAD_BODY}</script>`

const NCBI_DOWNLOAD = `<title>Preparing to download ...</title><h1>Preparing to download ...</h1><script type="module" crossorigin="" src="https://cdn.ncbi.nlm.nih.gov/pmc/assets/pow-o51sQKbL.js"></script>${NCBI_DOWNLOAD_SCRIPT}`

test('ncbi (the proof of work page of a PMC download)', t => {
  const url = 'https://pmc.ncbi.nlm.nih.gov/articles/instance/1/bin/a.docx'
  for (const html of [
    NCBI_DOWNLOAD,
    NCBI_DOWNLOAD.replaceAll('<script type="module">', '<script>'),
    NCBI_DOWNLOAD.replaceAll('"\n', '";\n')
  ]) {
    const result = isAntibot({ url, statusCode: 200, html })
    t.is(result.provider, 'ncbi')
    t.is(result.detection, 'html')
    t.is(result.technique, 'javascript')
  }
})

test('ncbi (a page that is not the proof of work of a download is not detected)', t => {
  const url = 'https://pmc.ncbi.nlm.nih.gov/articles/PMC1/'
  for (const html of [
    '<title>Preparing to download ...</title><h1>Preparing to download ...</h1>',
    NCBI_DOWNLOAD.replace('pow.init(', 'pow.stop('),
    NCBI_DOWNLOAD.replace('pow.init(POW_CHALLENGE', 'pow.init(challenge'),
    NCBI_DOWNLOAD.replace('"VwR3BGt3:OQ34m-LOYg67"', 'createChallenge()'),
    NCBI_DOWNLOAD.replace('"4"', 'readDifficulty()'),
    NCBI_DOWNLOAD.replace('const POW_CHALLENGE', '"use strict"; $&'),
    NCBI_DOWNLOAD.replace('const POW_CHALLENGE', 'const CHALLENGE'),
    NCBI_DOWNLOAD.replace('const POW_DIFFICULTY', 'const DIFFICULTY'),
    `<textarea>${NCBI_DOWNLOAD_SCRIPT}</textarea>`,
    `<pre>${NCBI_DOWNLOAD.replaceAll('<', '&lt;')}</pre>`
  ]) {
    t.is(isAntibot({ url, statusCode: 200, html }).detected, false, html)
  }
})

const RUNNABLE_SCRIPT_TYPES = [
  '',
  'module',
  'MoDuLe',
  ' \t\n\f\rtext/javascript \t\n\f\r',
  'application/ecmascript',
  'application/javascript',
  'application/x-ecmascript',
  'application/x-javascript',
  'text/ecmascript',
  'text/javascript',
  'text/javascript1.0',
  'text/javascript1.1',
  'text/javascript1.2',
  'text/javascript1.3',
  'text/javascript1.4',
  'text/javascript1.5',
  'text/jscript',
  'text/livescript',
  'text/x-ecmascript',
  'text/x-javascript'
]

const DATA_BLOCK_TYPES = [
  ' ',
  ' module',
  'module ',
  '\nmodule',
  'text/plain',
  'importmap',
  'application/json',
  'application/ld+json',
  'modules',
  'x-module',
  '\u00a0module',
  'module\u00a0',
  'text/javascript; charset=utf-8',
  'text/javascript10',
  'text/javascript1.6',
  'application/jscript',
  'application/javascript1.5'
]

const ncbiDownloadWith = attributes =>
  isAntibot({
    html: NCBI_DOWNLOAD.replaceAll(
      '<script type="module">',
      `<script${attributes}>`
    )
  }).detected

test('an inlineScriptContains rule reads a script of a type the browser runs', t => {
  for (const type of RUNNABLE_SCRIPT_TYPES) {
    t.true(ncbiDownloadWith(` type="${type}"`), JSON.stringify(type))
  }
})

test('an inlineScriptContains rule skips a data block and any other attribute', t => {
  for (const type of DATA_BLOCK_TYPES) {
    t.false(ncbiDownloadWith(` type="${type}"`), JSON.stringify(type))
  }
  for (const attributes of [
    ' nomodule',
    ' nonce="a"',
    ' type="module" src="/a.js"',
    ' type="module" nonce="a"'
  ]) {
    t.false(ncbiDownloadWith(attributes), attributes)
  }
})

test('ncbi (a hostile page is read in linear time)', t => {
  for (const html of [
    '<script>\nconst challengeId = "a";\n'.repeat(100000) + '"/_pow/solve"',
    '<script>' + ' '.repeat(3000000) + '"/_pow/solve"</script>',
    '"/_pow/solve"' + '<script></script>'.repeat(100000),
    '"/_pow/solve"' + '<!--'.repeat(500000),
    '"/_pow/solve"' + '<a b="'.repeat(500000),
    `"/_pow/solve"<script type="text/javascript${' '.repeat(
      3000000
    )}x"></script>`
  ]) {
    const start = cpuMilliseconds()
    t.false(isAntibot({ html }).detected)
    t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS, html.slice(0, 80))
  }
})

test('hostinger (hcdn js challenge html)', t => {
  const url =
    'https://vtforeignpolicy.com/2026/09/the-berlin-precedent-how-the-merz-government-coordinates-the-purge-of-the-opposition-ahead-of-the-house-of-representatives-elections/'
  const html =
    '<title>Checking your browser before accessing. Just a moment...</title><script src="/hcdn-cgi/jschallenge"></script>'
  const result = isAntibot({ html, url, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'hostinger')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('hostinger (js challenge html on 200)', t => {
  // Hostinger can serve the interstitial as 200. Gating the HTML rule on 403
  // would miss the wall the API currently returns as a successful scrape.
  const url =
    'https://vtforeignpolicy.com/2026/09/the-berlin-precedent-how-the-merz-government-coordinates-the-purge-of-the-opposition-ahead-of-the-house-of-representatives-elections/'
  const html =
    '<title>Checking your browser before accessing. Just a moment...</title><script src="/hcdn-cgi/jschallenge"></script>'
  const result = isAntibot({ html, url, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'hostinger')
  t.is(result.detection, 'html')
})

test('hostinger (hcdn 403 without challenge html)', t => {
  const url =
    'https://vtforeignpolicy.com/2026/09/the-berlin-precedent-how-the-merz-government-coordinates-the-purge-of-the-opposition-ahead-of-the-house-of-representatives-elections/'
  const result = isAntibot({
    url,
    statusCode: 403,
    headers: { server: 'hcdn', 'x-hcdn-request-id': 'abc' },
    html: '<html><head><title>the-berlin-precedent</title></head><body></body></html>'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'hostinger')
  t.is(result.detection, 'headers')
  t.is(result.technique, 'waf')
})

const HOSTINGER_CHALLENGE =
  '<title>Checking your browser before accessing. Just a moment...</title><script src="/hcdn-cgi/jschallenge"></script>'

test('hostinger (js challenge html on any site)', t => {
  for (const html of [
    HOSTINGER_CHALLENGE,
    HOSTINGER_CHALLENGE.replace(/<title>.*<\/title>/, ''),
    '<script src="https://example.com/hcdn-cgi/jschallenge"></script>',
    '<script src="http://example.com:8080/hcdn-cgi/jschallenge"></script>',
    '<script src="//example.com/hcdn-cgi/jschallenge"></script>',
    '<script src="/hcdn-cgi/jschallenge?v=1"></script>',
    '<script src="/hcdn-cgi/jschallenge#a"></script>',
    '<script src="\\hcdn-cgi\\jschallenge"></script>',
    "<SCRIPT SRC = ' /hcdn-cgi/jschallenge '></SCRIPT>",
    '<script src=/hcdn-cgi/jschallenge></script>',
    '<script defer data-id="a<b>c"src="/hcdn-cgi/jschallenge"></script>',
    `<script data-build=${'a'.repeat(
      5000
    )} src="/hcdn-cgi/jschallenge"></script>`,
    '<script src="http://["></script><script src="/hcdn-cgi/jschallenge"></script>',
    '<!-- a --><script>1</script><script src="/hcdn-cgi/jschallenge"></script>'
  ]) {
    for (const statusCode of [200, 403]) {
      const result = isAntibot({
        url: 'https://example.com/',
        statusCode,
        html
      })
      t.is(result.provider, 'hostinger', html)
      t.is(result.detection, 'html', html)
      t.is(result.technique, 'javascript', html)
    }
  }
})

test('hostinger (a page that only mentions the challenge is not one)', t => {
  const script = '<script src="/hcdn-cgi/jschallenge"></script>'
  for (const html of [
    '<title>Checking your browser before accessing</title>',
    `<pre>${script.replaceAll('<', '&lt;')}</pre>`,
    `<!-- ${script} -->`,
    `<textarea>${script}</textarea>`,
    `<template>${script}</template>`,
    `<p title='${script}'></p>`,
    '<script>const a = \'<script src="/hcdn-cgi/jschallenge">\'</script>',
    '<script>const path = "/hcdn-cgi/jschallenge"</script>',
    '<a href="/hcdn-cgi/jschallenge">the challenge script</a>',
    '<img src="/hcdn-cgi/jschallenge">',
    '<script data-src="/hcdn-cgi/jschallenge"></script>',
    '<script data-note=\'src="/hcdn-cgi/jschallenge"\' src="/app.js"></script>',
    '<script src="/app.js" src="/hcdn-cgi/jschallenge"></script>',
    '<script src="/app.js?next=/hcdn-cgi/jschallenge"></script>',
    '<script src="//example.com?/hcdn-cgi/jschallenge"></script>',
    '<script src="data:/hcdn-cgi/jschallenge"></script>',
    '<script src="/hcdn-cgi/jschallenge/"></script>',
    '<script src="/hcdn-cgi/jschallenge-docs.js"></script>',
    '<script src="/docs/hcdn-cgi/jschallenge"></script>'
  ]) {
    t.is(isAntibot({ url: 'https://example.com/', html }).detected, false, html)
  }
})

test('hostinger (the 403 of a site behind hcdn is not a challenge)', t => {
  const result = isAntibot({
    url: 'https://example.com/',
    statusCode: 403,
    headers: { server: 'hcdn', 'x-hcdn-request-id': 'abc' },
    html: '<title> 403 Forbidden\n</title><h1>403</h1><h2>Forbidden</h2>'
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('hostinger (hcdn 200 article should not match)', t => {
  const url =
    'https://vtforeignpolicy.com/2026/09/the-berlin-precedent-how-the-merz-government-coordinates-the-purge-of-the-opposition-ahead-of-the-house-of-representatives-elections/'
  const result = isAntibot({
    url,
    statusCode: 200,
    headers: { server: 'hcdn', 'x-hcdn-request-id': 'abc' },
    html: '<title>The Berlin Precedent: How the Merz Government Coordinates the Purge</title><article>real content</article>'
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('hostinger (just a moment without hcdn is not hostinger)', t => {
  const url =
    'https://vtforeignpolicy.com/2026/09/the-berlin-precedent-how-the-merz-government-coordinates-the-purge-of-the-opposition-ahead-of-the-house-of-representatives-elections/'
  const result = isAntibot({
    url,
    statusCode: 200,
    html: '<title>Just a moment...</title><div id="cf-wrapper"></div>'
  })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('general (no antibot)', t => {
  const result = isAntibot({ headers: {} })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('no headers provided', t => {
  const result = isAntibot()
  t.is(result.detected, false)
  t.is(result.provider, null)
  t.is(result.detection, null)
  t.is(result.technique, null)
})

test('support Headers object', t => {
  const headers = new Map([['cf-mitigated', 'challenge']])
  // mock Headers.get
  headers.get = headers.get.bind(headers)
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
})

test('support Response object (headers only)', t => {
  const headers = new Map([['cf-mitigated', 'challenge']])
  headers.get = headers.get.bind(headers)
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
})

test('support Fetch Response with await text()', async t => {
  const response = new Response('<script>grecaptcha.execute();</script>', {
    headers: { 'x-dd-b': '2' }
  })
  const html = await response.text()
  const result = isAntibot({
    headers: response.headers,
    html,
    url: response.url
  })
  t.is(result.detected, true)
  t.is(result.provider, 'datadome')
})

test('fallback body string to html', t => {
  const result = isAntibot({
    body: '<script src="https://hcaptcha.com/1/api.js"></script>',
    statusCode: 403
  })
  t.is(result.detected, true)
  t.is(result.provider, 'hcaptcha')
})

test('a non-string html or body is ignored and a string body is kept', t => {
  t.is(isAntibot({ statusCode: 200, html: 1 }).detected, false)
  t.is(isAntibot({ statusCode: 200, body: 1 }).detected, false)
  const result = isAntibot({
    html: 1,
    body: '<script src="https://hcaptcha.com/1/api.js"></script>',
    statusCode: 403
  })
  t.is(result.provider, 'hcaptcha')
})

const CLOUDFLARE_BLOCK_HTML =
  '<!DOCTYPE html><html class="no-js" lang="en-US"><head><title>Attention Required! | Cloudflare</title><link rel="stylesheet" id="cf_styles-css" href="/cdn-cgi/styles/cf.errors.css" /></head><body><div id="cf-wrapper"><div id="cf-error-details" class="cf-error-details-wrapper"><div class="cf-wrapper cf-header cf-error-overview"><h1 data-translate="block_headline">Sorry, you have been blocked</h1><h2 class="cf-subheadline"><span data-translate="unable_to_access">You are unable to access</span> lrs.lt</h2></div><div class="cf-section cf-wrapper"><h2 data-translate="blocked_why_headline">Why have I been blocked?</h2><p data-translate="blocked_why_detail">This website is using a security service to protect itself from online attacks.</p></div><p>Cloudflare Ray ID: <strong>a64bfe51cb15037f</strong></p></div></div></body></html>'

test('cloudflare (403 block page without cf-mitigated)', t => {
  const result = isAntibot({
    html: CLOUDFLARE_BLOCK_HTML,
    statusCode: 403,
    headers: { server: 'cloudflare', 'cf-ray': 'a64bfe51cb15037f-MAD' },
    url: 'https://e-seimas.lrs.lt/portal/legalAct/lt'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
  t.is(result.detection, 'html')
  t.is(result.technique, 'waf')
})

test('cloudflare (block page template on a 200 is not a block)', t => {
  t.is(
    isAntibot({ html: CLOUDFLARE_BLOCK_HTML, statusCode: 200 }).detected,
    false
  )
})

const CLOUDFLARE_EDGE_BLOCK_HEADERS = {
  'cache-control':
    'private, max-age=0, no-store, no-cache, must-revalidate, post-check=0, pre-check=0',
  'cf-ray': 'a70297140d2b985c-EWR',
  expires: 'Thu, 01 Jan 1970 00:00:01 GMT',
  'referrer-policy': 'same-origin',
  server: 'cloudflare',
  'x-frame-options': 'SAMEORIGIN'
}

test('cloudflare (a block page the site restyled is told by the edge headers)', t => {
  const titles = [
    'Access blocked | Mecum Auctions',
    'Access Blocked - The Strong National Museum of Play',
    'Attention Required!'
  ]
  for (const title of titles) {
    for (const statusCode of [403, 429]) {
      const result = isAntibot({
        html: `<title>${title}</title>`,
        headers: CLOUDFLARE_EDGE_BLOCK_HEADERS,
        statusCode
      })
      t.is(result.detected, true, title)
      t.is(result.provider, 'cloudflare', title)
      t.is(result.detection, 'headers', title)
      t.is(result.technique, 'waf', title)
    }
  }
})

test('cloudflare (the edge headers without cf-ray are not attributed to cloudflare)', t => {
  const { 'cf-ray': _, ...headers } = CLOUDFLARE_EDGE_BLOCK_HEADERS
  t.is(isAntibot({ headers, statusCode: 403 }).detected, false)
})

test('cloudflare (the edge cache-control as a header array is a block)', t => {
  const headers = {
    ...CLOUDFLARE_EDGE_BLOCK_HEADERS,
    'cache-control': [CLOUDFLARE_EDGE_BLOCK_HEADERS['cache-control']]
  }
  t.is(isAntibot({ headers, statusCode: 403 }).provider, 'cloudflare')
})

test('cloudflare (the edge headers on a served page are not a block)', t => {
  t.is(
    isAntibot({ headers: CLOUDFLARE_EDGE_BLOCK_HEADERS, statusCode: 200 })
      .detected,
    false
  )
})

test('cloudflare (a 403 the origin answered through the edge is not a block)', t => {
  const headers = {
    ...CLOUDFLARE_EDGE_BLOCK_HEADERS,
    'cf-cache-status': 'DYNAMIC'
  }
  t.is(isAntibot({ headers, statusCode: 403 }).detected, false)
})

test('cloudflare (a more specific provider wins over the edge headers)', t => {
  const result = isAntibot({
    html: '<div class="cf-turnstile"></div>',
    headers: CLOUDFLARE_EDGE_BLOCK_HEADERS,
    statusCode: 403
  })
  t.is(result.provider, 'cloudflare-turnstile')
})

test('cloudflare (other 403 behind cloudflare is not a block)', t => {
  const html =
    '<html><head><title>403 Forbidden</title></head><body><h1>Forbidden</h1></body></html>'
  const headers = { server: 'cloudflare', 'cf-ray': 'a64bfe51cb15037f-MAD' }
  t.is(isAntibot({ html, headers, statusCode: 403 }).detected, false)
})

const AWS_ALB_FORBIDDEN_HTML =
  '<html>\r\n<head><title>403 Forbidden</title></head>\r\n<body>\r\n<center><h1>403 Forbidden</h1></center>\r\n</body>\r\n</html>\r\n'

test('aws-waf (application load balancer 403 block)', t => {
  const result = isAntibot({
    html: AWS_ALB_FORBIDDEN_HTML,
    statusCode: 403,
    headers: { server: 'awselb/2.0', 'content-type': 'text/html' },
    url: 'https://arstechnica.com/cars/2026/11/ford-unveils-the-gt41/'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'aws-waf')
  t.is(result.detection, 'headers')
  t.is(result.technique, 'waf')
})

test('aws-waf (application load balancer errors other than 403 are not blocks)', t => {
  const headers = { server: 'awselb/2.0' }
  t.is(isAntibot({ headers, statusCode: 502 }).detected, false)
  t.is(isAntibot({ headers, statusCode: 503 }).detected, false)
  t.is(isAntibot({ headers, statusCode: 200 }).detected, false)
})

test('aws-waf (origin 403 behind a load balancer keeps its own server header)', t => {
  const headers = { server: 'nginx' }
  t.is(
    isAntibot({ html: AWS_ALB_FORBIDDEN_HTML, headers, statusCode: 403 })
      .detected,
    false
  )
})

test('aws-waf (application load balancer 403 with a repeated server header)', t => {
  t.is(
    isAntibot({ statusCode: 403, headers: { server: ['awselb/2.0'] } })
      .provider,
    'aws-waf'
  )
  t.is(
    isAntibot({ statusCode: 403, headers: { server: ['nginx'] } }).detected,
    false
  )
})

test('aws-waf (application load balancer header yields to a cloudfront error)', t => {
  const result = isAntibot({
    statusCode: 403,
    headers: { server: 'awselb/2.0' },
    html: '<html><body>The request could not be satisfied</body></html>'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudfront')
})

const AKAMAI_ACCESS_DENIED_HTML = `<HTML>
\t<HEAD>
\t\t<TITLE>Access Denied</TITLE>
\t\t<meta name="robots" content="noindex">
\t</HEAD>
\t<BODY>
\t\t<H1>Access Denied</H1>
\t\tYou don't have permission to access this page.<P>
\t\t<h4>Reference: 18.c4b31202.1796399714.7bd6c9a6</h4>
\t</BODY>
</HTML>`

test('akamai (access denied page on a 200)', t => {
  const result = isAntibot({
    html: AKAMAI_ACCESS_DENIED_HTML,
    statusCode: 200,
    headers: { server: 'AkamaiNetStorage', 'content-type': 'text/html' },
    url: 'https://www.dillards.com/p/gianni-bini-eaves-pumps/522157726'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
  t.is(result.detection, 'html')
  t.is(result.technique, 'waf')
})

test('akamai (classic access denied page with encoded reference)', t => {
  const html =
    '<HTML><HEAD><TITLE>Access Denied</TITLE></HEAD><BODY><H1>Access Denied</H1>You don\'t have permission to access "http&#58;&#47;&#47;www&#46;example&#46;com&#47;" on this server.<P>Reference&#32;&#35;18&#46;5f2c1702&#46;1633024855&#46;1a2b3c4d</BODY></HTML>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
})

const AKAMAI_DENIED_BODY =
  '<BODY>\n<H1>Access Denied</H1>\n \nYou don\'t have permission to access "http&#58;&#47;&#47;www&#46;nba&#46;com&#47;" on this server.<P>\nReference&#32;&#35;18&#46;dd6c1402&#46;1798319449&#46;6680d934\n<P>https&#58;&#47;&#47;errors&#46;edgesuite&#46;net&#47;18&#46;dd6c1402&#46;1798319449&#46;6680d934</P>\n</BODY>'

const akamaiDeniedPage = (body, head = '') =>
  `<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n${head}</HEAD>${body}\n</HTML>`

test('akamai (access denied page with a large head is told by its body)', t => {
  const injected = {
    'cookie banner css': `<style id="autoconsent-prehide">${'.banner{display:none!important}'.repeat(
      2000
    )}</style>`,
    'boomerang script': `<script>${'BOOMR.push("x");'.repeat(1000)}</script>`
  }
  for (const [name, head] of Object.entries(injected)) {
    const html = akamaiDeniedPage(AKAMAI_DENIED_BODY, head)
    for (const statusCode of [200, 403]) {
      const result = isAntibot({ html, statusCode })
      t.is(result.detected, true, name)
      t.is(result.provider, 'akamai', name)
      t.is(result.technique, 'waf', name)
    }
  }
})

test('akamai (access denied page of an expired signed URL is the origin refusing)', t => {
  const styles = `<style>${'a{}'.repeat(2000)}</style>`
  for (const [name, head] of Object.entries({ raw: '', rendered: styles })) {
    const page = {
      html: akamaiDeniedPage(AKAMAI_DENIED_BODY, head),
      statusCode: 403,
      url: 'https://p16-sign.tiktokcdn-us.com/tos-useast5-p-0068-tx/image.jpeg?x-expires=1791666000'
    }
    const headers = { server: 'AkamaiGHost' }
    const expired = isAntibot({
      ...page,
      headers: { ...headers, 'x-failure-reason': 'failure-expired' }
    })
    t.is(expired.detected, false, name)
    t.is(isAntibot({ ...page, headers }).provider, 'akamai', name)
    t.is(isAntibot(page).provider, 'akamai', name)
  }
})

test('akamai (debug headers on an expired signed URL are the origin refusing)', t => {
  const debugHeaders = [
    { 'akamai-cache-status': 'Error from child' },
    {
      'x-akamai-session-info': 'name=PMUSER_AUTH_RESULT; value=failure-expired'
    }
  ]
  for (const headers of debugHeaders) {
    const name = Object.keys(headers)[0]
    const expired = isAntibot({
      headers: { ...headers, 'x-failure-reason': 'failure-expired' },
      statusCode: 403
    })
    t.is(expired.detected, false, name)
    t.is(isAntibot({ headers, statusCode: 403 }).provider, 'akamai', name)
  }
})

test('akamai (access denied body in the shapes a browser hands back)', t => {
  const shapes = {
    'rendered dom':
      '<body>\n<h1>Access Denied</h1>\n \nYou don\'t have permission to access "http://www.nba.com/" on this server.<p>\nReference #18.dd6c1402.1798319449.6680d934\n</p><p>https://errors.edgesuite.net/18.dd6c1402.1798319449.6680d934</p>\n</body>',
    'body attributes and styles': AKAMAI_DENIED_BODY.replace(
      '<BODY>',
      '<body class="x" data-x="<a">\n<style>a{}</style>\n<style id="b">b{}</style>'
    ),
    'style holding a <': AKAMAI_DENIED_BODY.replace(
      '<BODY>',
      '<BODY><style>a{background:url("data:image/svg+xml,<svg><style></svg>")}</style>'
    ),
    'long blocked url': AKAMAI_DENIED_BODY.replace(
      '&#47;" on',
      `&#47;?q=${'a&#61;'.repeat(2000)}" on`
    ),
    'custom page': AKAMAI_ACCESS_DENIED_HTML.slice(
      AKAMAI_ACCESS_DENIED_HTML.indexOf('<BODY>'),
      AKAMAI_ACCESS_DENIED_HTML.indexOf('</HTML>')
    ),
    'custom page rendered':
      "<body>\n<h1>Access Denied</h1>\nYou don't have permission to access this page.<p>\n</p><h4>Reference: 18.c4b31202.1796399714.7bd6c9a6</h4>\n</body>"
  }
  for (const [name, body] of Object.entries(shapes)) {
    const html = akamaiDeniedPage(body, `<style>${'a{}'.repeat(2000)}</style>`)
    t.is(isAntibot({ html, statusCode: 403 }).provider, 'akamai', name)
  }
})

test('akamai (access denied body missing one of its parts is not a block)', t => {
  const parts = {
    body: ['<BODY>', '<DIV>'],
    'only styles': [
      '<BODY>',
      '<BODY><style>a{}</style><p>Quoted below</p><style>b{}</style>'
    ],
    heading: ['<H1>Access Denied</H1>', '<H1>Forbidden</H1>'],
    sentence: ["You don't have permission to access", 'You may not open'],
    server: ['on this server.', 'on this site.'],
    paragraph: ['server.<P>', 'server. '],
    reference: ['Reference&#32;&#35;18', 'Ticket&#32;&#35;18']
  }
  for (const [name, [part, other]] of Object.entries(parts)) {
    const body = AKAMAI_DENIED_BODY.replace(part, other)
    const html = `<html><head></head>${body}</html>`
    t.is(isAntibot({ html, statusCode: 200 }).detected, false, name)
  }
})

test('akamai (an article quoting the access denied body is not a block)', t => {
  const html = `<html><head><title>How to fix it</title></head><body><h1>How to fix it</h1>${AKAMAI_DENIED_BODY.replace(
    /<\/?BODY>/g,
    ''
  )}</body></html>`
  t.is(isAntibot({ html, statusCode: 200 }).detected, false)
})

test('akamai (hostile markup is read without quadratic backtracking)', t => {
  const units = [
    '<body ',
    '<body><style>a</style>',
    '<body><style><',
    "<body><h1>Access Denied</h1>You don't have permission to access "
  ]
  for (const unit of units) {
    const html = unit.repeat(50000)
    const startedAt = process.hrtime.bigint()
    t.is(isAntibot({ html, statusCode: 403 }).detected, false, unit)
    const elapsedMs = Number(process.hrtime.bigint() - startedAt) / 1e6
    t.true(elapsedMs < 1000, `${unit} took ${elapsedMs}ms`)
  }
})

test('akamai (access denied without an akamai reference is not akamai)', t => {
  const html =
    "<html><head><title>Access Denied</title></head><body><h1>Access Denied</h1>You don't have permission to access this page. Contact support with reference 1234.</body></html>"
  t.is(isAntibot({ html, statusCode: 200 }).detected, false)
})

const TIKTOK_CAPTCHA_HTML =
  '<html><head><meta charset="utf-8"><title>Security Check</title><script charset="utf-8" src="https://sf16-website-login.neutral.tiktokcdn-eu.com/obj/tiktok_web_login_static_eu/oec-ttweb-captcha/loader/in/1.0.0.55/captcha/index.js"></script></head><body><div class="middle_page_loading"><span></span><span></span></div></body></html>'

test('tiktok (security check captcha on a 200)', t => {
  const result = isAntibot({
    html: TIKTOK_CAPTCHA_HTML,
    statusCode: 200,
    headers: { server: 'nginx', 'x-tt-system-error': '3' },
    url: 'https://www.tiktok.com/view/product/1738342377326871627'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'tiktok')
  t.is(result.detection, 'html')
  t.is(result.technique, 'captcha')
})

test('tiktok (shop product page is not a challenge)', t => {
  const html =
    '<html><head><title>Onlife Beauty - Shop | Tokopedia</title><script src="https://lf16-cdn-tos.tiktokcdn-us.com/obj/static/shop/index.js"></script></head><body><div id="root"></div></body></html>'
  t.is(
    isAntibot({
      html,
      statusCode: 200,
      url: 'https://shop-id.tokopedia.com/view/product/1'
    }).detected,
    false
  )
})

const LITESPEED_RECAPTCHA_HTML =
  '<!DOCTYPE html><html><head><title>Bot Verification</title><script>function onSubmit() { document.getElementById(\'lsrecaptcha-form\').submit(); } var onloadCallback = function() { var cont = grecaptcha.render(\'recaptchadiv\', { \'sitekey\': \'6LewU34UAAAAAHvXqFOcQlm8z1MP1xpGAZCYEeZY\', \'callback\': onSubmit }); }</script></head><body><form id="lsrecaptcha-form" method="POST" action="/.lsrecap/recaptcha?"><div id="recaptchadiv"></div></form><script src="https://www.recaptcha.net/recaptcha/api.js?onload=onloadCallback&render=explicit" async defer></script></body></html>'

test('litespeed (bot verification recaptcha on a 200)', t => {
  const result = isAntibot({
    html: LITESPEED_RECAPTCHA_HTML,
    statusCode: 200,
    headers: { server: 'LiteSpeed', 'content-type': 'text/html' },
    url: 'https://ntm.se/wp-content/uploads/2026/11/UNT_lop_Sirius_4_A3.pdf'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'litespeed')
  t.is(result.detection, 'html')
  t.is(result.technique, 'captcha')
})

test('litespeed (verification on a blocking status stays litespeed)', t => {
  for (const statusCode of [403, 429, 503]) {
    t.is(
      isAntibot({ html: LITESPEED_RECAPTCHA_HTML, statusCode }).provider,
      'litespeed',
      String(statusCode)
    )
  }
})

test('litespeed (a page served by litespeed is not a challenge)', t => {
  const html =
    "<html><head><title>Gunter's Honey</title></head><body><main>Pure honey</main></body></html>"
  t.is(
    isAntibot({ html, statusCode: 200, headers: { server: 'LiteSpeed' } })
      .detected,
    false
  )
})

test('tiktok (shop affiliate page with the captcha config script is not a challenge)', t => {
  const html =
    '<html><head><title>TikTok Shop Affiliate</title><script type="application/json" id="oec-ttweb-captcha-config">{"region":"US"}</script></head><body><div id="root"></div></body></html>'
  t.is(
    isAntibot({ html, statusCode: 200, url: 'https://affiliate.tiktok.com/' })
      .detected,
    false
  )
})

test('litespeed (documentation mentioning the /.lsrecap/ path is not a challenge)', t => {
  const html =
    '<html><head><title>CAPTCHA | LiteSpeed Web Server</title></head><body><p>To do so, add a static context with the URL <code>/.lsrecap/</code>, then add the desired response headers.</p><ul><li>Add a <code>&lt;Location "/.lsrecap/"&gt;</code> context to a global include</li></ul></body></html>'
  t.is(
    isAntibot({
      html,
      statusCode: 200,
      url: 'https://docs.litespeedtech.com/lsws/recaptcha/'
    }).detected,
    false
  )
})

test('litespeed (verification template posting to adcrecaptcha)', t => {
  const html =
    '<!DOCTYPE html><html><head><title>Bot Verification</title><script>function onSubmit() { document.getElementById(\'lsrecaptcha-form\').submit(); }</script></head><body><form id="lsrecaptcha-form" method="POST" action="/.adcrecaptcha_verify?"><div id="recaptchadiv"></div></form></body></html>'
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'litespeed')
})

test('akamai (forum post quoting the access denied error is not a block)', t => {
  const html =
    '<!DOCTYPE html><html lang="en-us"><head><title>Access denied when opening a website - Microsoft Q&amp;A</title></head><body><main><p>I get this error:</p><pre>Access Denied\nYou don\'t have permission to access "http://www.zalando-lounge.co.uk/?" on this server.\nReference #18.d4997a5c.1610786961.bbd0ec8</pre></main></body></html>'
  t.is(
    isAntibot({
      html,
      statusCode: 200,
      url: 'https://learn.microsoft.com/en-us/answers/a/2427665'
    }).detected,
    false
  )
})

const AKAMAI_CUSTOM_DENIALS = {
  dutch:
    '<html lang="nl-NL"><head><title>bol</title></head><body><h1>Toegang geblokkeerd</h1><p>0.98c82c17.1798528655.f43836d</p></body></html>',
  portuguese:
    '<html lang="pt-BR"><head><title>Magazine Luiza | Não é possível acessar a página</title></head><body><p>ID: <span id="error-id">0.5571060.1798586206.45d3ff7c</span></p></body></html>',
  'inside a sentence':
    '<html><head><title>Planned maintenance</title></head><body><p>Reference number:0.18571060.1798586206.12e61918</p></body></html>'
}

test('akamai (a 403 in the words of the site that prints the akamai reference)', t => {
  for (const [name, html] of Object.entries(AKAMAI_CUSTOM_DENIALS)) {
    const result = isAntibot({ html, statusCode: 403 })
    t.is(result.detected, true, name)
    t.is(result.provider, 'akamai', name)
    t.is(result.detection, 'html', name)
    t.is(result.technique, 'waf', name)
  }
})

const AKAMAI_RATE_LIMIT =
  '<!DOCTYPE html><html><head><title>Online Shopping India | Buy Mobiles, Electronics, Appliances, Clothing and More Online at Flipkart.com</title></head><body><div class="errorTitle">Wow, looks like all of India is here!</div><div class="deny-ref">GRN: <span>0.29132817.1798800313.8766474</span></div></body></html>'

test('akamai (a 429 in the words of the site that prints the akamai reference)', t => {
  const result = isAntibot({
    url: 'https://www.flipkart.com/product/p/itm0dc58b8a3068f',
    headers: { 'ak-grn': '0.29132817.1798800313.8766474' },
    html: AKAMAI_RATE_LIMIT,
    statusCode: 429
  })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
  t.is(result.detection, 'html')
  t.is(result.technique, 'waf')
})

test('akamai (a 429 with no akamai reference in the page is not a block)', t => {
  const html = AKAMAI_RATE_LIMIT.replace(/<span>.*<\/span>/, '')
  const headers = { 'ak-grn': '0.29132817.1798800313.8766474' }
  t.is(isAntibot({ html, headers, statusCode: 429 }).detected, false)
})

test('akamai (every shape of a reference a 403 prints)', t => {
  const references = [
    '18.dd6c1402.1798319449.6680d934',
    '102.dd6c1402.1798319449.6680d934',
    '0.98c82c.1798528655.f438',
    '0.98C82C17.1798528655.F43836D',
    '0&#46;98c82c17&#46;1798528655&#46;f43836d',
    'Your reference is 0.98c82c17.1798528655.f43836d.',
    'Ref.0.98c82c17.1798528655.f43836d',
    'https://errors.edgesuite.net/0.98c82c17.1798528655.f43836d'
  ]
  for (const reference of references) {
    const html = `<html><head><title>bol</title></head><body><p>${reference}</p></body></html>`
    t.is(isAntibot({ html, statusCode: 403 }).provider, 'akamai', reference)
  }
})

test('akamai (a page that quotes a reference is not a block)', t => {
  for (const [name, html] of Object.entries(AKAMAI_CUSTOM_DENIALS)) {
    for (const statusCode of [200, 404, 503]) {
      t.is(isAntibot({ html, statusCode }).detected, false, name)
    }
  }
})

test('akamai (a custom denial of an expired signed URL is the origin refusing)', t => {
  const headers = { 'x-failure-reason': 'failure-expired' }
  const html = AKAMAI_CUSTOM_DENIALS.dutch
  for (const statusCode of [403, 429]) {
    t.is(
      isAntibot({ html, headers, statusCode }).detected,
      false,
      `${statusCode}`
    )
  }
})

test('akamai (dotted numbers of a 403 that are not a reference)', t => {
  const numbers = [
    '10.0.0.1',
    '1.7985286.1798528655.12',
    '0.98c82c17.2798528655.f43836d',
    '0.98c82c17.1798528655.f43836d.js',
    'v0.98c82c17.1798528655.f43836d',
    '1.0.98c82c17.1798528655.f43836d',
    '1&#46;0&#46;98c82c17&#46;1798528655&#46;f43836d',
    '0&#46;98c82c17&#46;1798528655&#46;f43836d&#46;js',
    '1000.98c82c17.1798528655.f43836d',
    '0.98c82.1798528655.f43836d',
    '0.98c82c171.1798528655.f43836d',
    '0.98c82c17.179852865.f43836d',
    '0.98c82c17.17985286551.f43836d',
    '0.98c82c17.1798528655.f43',
    '0.98c82c17.1798528655.f43836d12',
    'GA1.2.1234567890.1798528655'
  ]
  for (const number of numbers) {
    const html = `<html><head><title>403 Forbidden</title></head><body><p>${number}</p></body></html>`
    t.is(isAntibot({ html, statusCode: 403 }).detected, false, number)
  }
})

test('akamai (an IPv4 address is not an akamai reference)', t => {
  const html =
    "<html><head><title>Access Denied</title></head><body><p>You don't have permission to access this folder. Please contact IT and quote Reference: 10.0.0.1</p></body></html>"
  t.is(isAntibot({ html, statusCode: 200 }).detected, false)
})

test('akamai (classic access denied page with a long encoded url)', t => {
  const encodedUrl = '&#47;search&#63;q&#61;a'.repeat(40)
  const html = `<HTML><HEAD>\n<TITLE>Access Denied</TITLE>\n</HEAD><BODY>\n<H1>Access Denied</H1>\n \nYou don't have permission to access "http&#58;&#47;&#47;www&#46;example&#46;com${encodedUrl}" on this server.<P>\nReference&#32;&#35;18&#46;5f2c1702&#46;1633024855&#46;1a2b3c4d\n</BODY>\n</HTML>\n`
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
})

test('akamai (access denied document with a doctype and a hash reference)', t => {
  const html = `
<!DOCTYPE html>
<html lang="en">
<head id="akamai">
<title id="t"> Access Denied </title>
Reference #18.abc123.123456789.abcd
</html>`
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'akamai')
})

test('akamai (reference at the end of the scan window)', t => {
  const html = `<html><head><title>Access Denied</title>${'x'.repeat(
    4000
  )}Reference: 18.c4b31202.1796399714.7bd6c9a6</html>`
  t.is(isAntibot({ html }).provider, 'akamai')
})

test('akamai (reference past the scan window is not a block)', t => {
  const html = `<html><head><title>Access Denied</title>${'x'.repeat(
    4001
  )}Reference: 18.c4b31202.1796399714.7bd6c9a6</html>`
  t.is(isAntibot({ html }).detected, false)
})

test('akamai (tag prefixes are not the access denied document)', t => {
  const reference = 'Reference #18.c4b31202.1796399714.7bd6c9a6'
  const pages = [
    `<htmlfoo><head><title>Access Denied</title>${reference}</htmlfoo>`,
    `<html><header><title>Access Denied</title>${reference}</header></html>`,
    `<html><head><titlefoo>Access Denied</title>${reference}</head></html>`
  ]
  for (const html of pages) t.is(isAntibot({ html }).detected, false)
})

test('cloudflare (403 error 1020 access denied page)', t => {
  const html =
    '<!DOCTYPE html><html lang="en-US"><head><title>Access denied | example.com used Cloudflare to restrict access</title></head><body><div id="cf-wrapper"><div id="cf-error-details" class="p-0"><header class="mx-auto pt-10 lg:pt-6 lg:px-8 w-240 lg:w-full mb-15 antialiased"><h1 class="inline-block md:block mr-2 md:mb-2 font-light text-60 md:text-3xl text-black-dark leading-tight"><span data-translate="error">Error</span><span>1020</span></h1><h2 class="text-gray-600 leading-1.3 text-3xl lg:text-2xl font-light">Ray ID: a64bfe51cb15037f</h2></header><section class="w-240 lg:w-full mx-auto mb-8 lg:px-8"><div id="what-happened-section" class="w-1/2 md:w-full"><h2 class="text-3xl leading-tight font-normal mb-4 text-black-dark antialiased" data-translate="what_happened">What happened?</h2><p data-translate="error_desc">This website is using a security service to protect itself from online attacks.</p></div></section></div></div></body></html>'
  const result = isAntibot({
    html,
    statusCode: 403,
    headers: { server: 'cloudflare' }
  })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
  t.is(result.technique, 'waf')
})

const CLOUDFLARE_IP_BAN_HTML = code =>
  `<!DOCTYPE html><html class="no-js" lang="en-US"><head><title>Access denied | www.tabletoptcg.com.br used Cloudflare to restrict access | www.tabletoptcg.com.br | Cloudflare</title><meta charset="UTF-8" /></head><body><div id="cf-wrapper"><div id="cf-error-details" class="p-0"><header class="mx-auto pt-10 lg:pt-6 lg:px-8 w-240 lg:w-full mb-15 antialiased"><h1 class="inline-block md:block mr-2 md:mb-2 font-light text-60 md:text-3xl text-black-dark leading-tight"><span data-translate="error">Error</span><span>${code}</span></h1><span class="inline-block md:block heading-ray-id font-mono text-15 lg:text-sm lg:leading-relaxed">Ray ID: a6d6b631b80289e3 &bull;</span><h2 class="text-gray-600 leading-1.3 text-3xl lg:text-2xl font-light">Access denied</h2></header><section class="w-240 lg:w-full mx-auto mb-8 lg:px-8"><div id="what-happened-section" class="w-1/2 md:w-full"><h2 class="text-3xl leading-tight font-normal mb-4 text-black-dark antialiased" data-translate="what_happened">What happened?</h2><p>The owner of this website (www.tabletoptcg.com.br) has banned your IP address (192.0.2.1).</p></div></section></div></div></body></html>`

const CLOUDFLARE_EDGE_HEADERS = {
  server: 'cloudflare',
  'cf-ray': 'a6d6b631b80289e3-EWR',
  'content-type': 'text/html; charset=UTF-8'
}

test('cloudflare (403 error 1005 to 1008 ban page and 429 error 1015 rate limit page)', t => {
  const pages = [
    { code: 1005, statusCode: 403 },
    { code: 1006, statusCode: 403 },
    { code: 1007, statusCode: 403 },
    { code: 1008, statusCode: 403 },
    { code: 1015, statusCode: 429 }
  ]
  for (const { code, statusCode } of pages) {
    const result = isAntibot({
      html: CLOUDFLARE_IP_BAN_HTML(code),
      statusCode,
      headers: CLOUDFLARE_EDGE_HEADERS,
      url: 'https://www.tabletoptcg.com.br/?view=ecom%2Fitem'
    })
    t.is(result.detected, true, String(code))
    t.is(result.provider, 'cloudflare')
    t.is(result.detection, 'html')
    t.is(result.technique, 'waf')
  }
})

test('cloudflare (the IP ban template on a 200 is not a block)', t => {
  t.is(
    isAntibot({
      html: CLOUDFLARE_IP_BAN_HTML(1006),
      statusCode: 200,
      headers: CLOUDFLARE_EDGE_HEADERS
    }).detected,
    false
  )
})

test('cloudflare (a page quoting the IP ban title is not a block)', t => {
  const pages = [
    '<html><head><title>Why do I see Access denied?</title></head><body><p>Access denied | example.com used Cloudflare to restrict access | example.com | Cloudflare</p></body></html>',
    '<html><head><title>Why my shop used Cloudflare to restrict access</title></head><body><p>A post about firewall rules.</p></body></html>'
  ]
  for (const html of pages) {
    t.is(
      isAntibot({ html, statusCode: 403, headers: CLOUDFLARE_EDGE_HEADERS })
        .detected,
      false,
      html
    )
  }
})

test('cloudflare (many title tag starts on a 403 are read without backtracking)', t => {
  t.is(
    isAntibot({
      html: '<title '.repeat(1e5),
      statusCode: 403,
      headers: CLOUDFLARE_EDGE_HEADERS
    }).detected,
    false
  )
})

const CLOUDFLARE_CUSTOM_PAGE_TOKENS = [
  '::CLOUDFLARE_ERROR_500S_BOX::',
  '::CLOUDFLARE_ERROR_1000S_BOX::',
  '::CAPTCHA_BOX::',
  '::IM_UNDER_ATTACK_BOX::',
  '::CF_WIDGET_BOX::'
]

const CLOUDFLARE_CUSTOM_PAGE_HTML = token =>
  `<!DOCTYPE html><html lang="pt-BR"><head><meta charset="UTF-8"><title>Site em Manutenção - Pru Pru</title></head><body><main><h1>Estamos em manutenção</h1><div class="cf-box">${token}</div><div class="cf-box">::ALWAYS_ONLINE_NO_COPY_BOX::</div></main></body></html>`

test('cloudflare (403 custom error or challenge page with its token unfilled)', t => {
  for (const token of CLOUDFLARE_CUSTOM_PAGE_TOKENS) {
    const result = isAntibot({
      html: CLOUDFLARE_CUSTOM_PAGE_HTML(token),
      statusCode: 403,
      headers: CLOUDFLARE_EDGE_HEADERS,
      url: 'https://www.pichau.com.br/webcam-kisonli-d4-2k-2k-usb-preta-d4-2k'
    })
    t.is(result.detected, true, token)
    t.is(result.provider, 'cloudflare', token)
    t.is(result.detection, 'html', token)
    t.is(result.technique, 'waf', token)
  }
})

test('cloudflare (token-like names without both :: delimiters are not an unfilled custom page)', t => {
  const html =
    '<html><head><style>.captcha_box::before,#cf_widget_box::after,.im_under_attack_box::marker,.cloudflare_error_1000s_box::before{content:""}</style></head><body><div class="captcha_box"></div><pre>ns::CAPTCHA_BOX_HEIGHT</pre></body></html>'
  t.is(
    isAntibot({ html, statusCode: 403, headers: CLOUDFLARE_EDGE_HEADERS })
      .detected,
    false
  )
})

test('cloudflare (a custom error page served on a 200 is not a block)', t => {
  t.is(
    isAntibot({
      html: CLOUDFLARE_CUSTOM_PAGE_HTML('::CLOUDFLARE_ERROR_500S_BOX::'),
      statusCode: 200,
      headers: CLOUDFLARE_EDGE_HEADERS
    }).detected,
    false
  )
})

test('cloudflare (error_desc template on a 5xx origin error is not a block)', t => {
  const html =
    '<div id="cf-error-details"><span data-translate="error">Error</span><span>522</span><p data-translate="error_desc">Connection timed out</p></div>'
  t.is(
    isAntibot({ html, statusCode: 522, headers: { server: 'cloudflare' } })
      .detected,
    false
  )
})

const IMUNIFY360_SPLASH_HTML =
  '<!DOCTYPE html><html lang="en"><head><meta charset="utf8"><title>One moment, please...</title></head><body><div id="outer-container"><div id="container"><div class="throbber"><svg class="spinner"></svg></div><div id="text"> Please wait while your request is being verified... </div></div></div><script>var a0Z={webdriverCheck:function(){},zeroOuterDimensions:function(){}}</script></body></html>'

test('imunify360 (html)', t => {
  const responses = [
    {
      statusCode: 200,
      headers: { server: 'openresty/1.31.1.1' },
      url: 'https://cmmns.com/communities/'
    },
    { statusCode: 429, headers: { server: 'cloudflare' } }
  ]
  for (const response of responses) {
    const result = isAntibot({ html: IMUNIFY360_SPLASH_HTML, ...response })
    const label = String(response.statusCode)
    t.is(result.detected, true, label)
    t.is(result.provider, 'imunify360', label)
    t.is(result.detection, 'html', label)
    t.is(result.technique, 'javascript', label)
  }
})

test('imunify360 (an article quoting the splash screen is not a challenge)', t => {
  const html =
    '<html><head><title>Splash Screen loops until an IP is whitelisted</title></head><body><article><p>Customers see the message <q>Please wait while your request is being verified...</q> on every visit.</p></article></body></html>'
  t.is(
    isAntibot({
      html,
      statusCode: 200,
      url: 'https://cloudlinux.zendesk.com/hc/en-us/articles/18915715479580'
    }).detected,
    false
  )
})

test('myra (security check on a 503)', t => {
  const html =
    '<!DOCTYPE html><html><head><title>Security Check</title></head><body><p>Our systems have detected unusual traffic from your computer network.</p><script type="text/javascript" src="https://www.myrasecurity.com/x-myracloud-73890d4b0f9c46e5feec832967babf01/" async="async"></script></body></html>'
  const result = isAntibot({
    html,
    statusCode: 503,
    headers: { server: 'myracloud' }
  })
  t.is(result.detected, true)
  t.is(result.provider, 'myra')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('myra (the fingerprint script on a page myra fronts is not a challenge)', t => {
  const html =
    '<html><head><title>Myra Security</title><script type="text/javascript" src="https://www.myrasecurity.com/x-myracloud/myrafp.min.js" async=""></script></head><body><main>Protect your web applications</main></body></html>'
  t.is(
    isAntibot({ html, statusCode: 200, headers: { server: 'myracloud' } })
      .detected,
    false
  )
})

test('myra (the challenge script with any src quoting)', t => {
  const src =
    'https://www.myrasecurity.com/x-myracloud-73890d4b0f9c46e5feec832967babf01/'
  for (const script of [
    `<script src='${src}' async></script>`,
    `<script async src=${src}></script>`,
    `<script\n  src = "${src}"></script>`,
    `<script type='module' data-note="a > b" src="${src}"></script>`,
    `<script data-note="it's" src="${src}"></script>`,
    `<script data-note='say "a > b"' src="${src}"></script>`,
    `<script data-note = "a" src="${src}"></script>`,
    `<script data-note=it's src="${src}"></script>`,
    `<script data-note=a"b src="${src}"></script>`,
    `<script it's src="${src}"></script>`,
    `<script data-note=b="c src=${src}"></script>`,
    `<script data-note="a\nb" src="${src}"></script>`,
    `<script data-note='a\nb' src="${src}"></script>`,
    `<script data-note="a"src="${src}"></script>`,
    `<script data-note='a'src="${src}"></script>`,
    `<script/src="${src}"></script>`,
    `<script async/src="${src}"></script>`,
    `<script data-note="a"/src="${src}"></script>`,
    `<script\tsrc="${src}"></script>`,
    `<script\fsrc="${src}"></script>`,
    `<script\rsrc="${src}"></script>`,
    `<SCRIPT SRC="${src}"></SCRIPT>`,
    `<script data-note=\u00a0"a src=${src}"></script>`,
    `<script src="> ${src}"></script>`,
    `<script src="a b${src}"></script>`,
    `<script src='a"${src}'></script>`,
    `<script src=a"${src}></script>`,
    `<script src=\u00a0"${src}"></script>`,
    `<script src= '${src}'></script>`,
    `<script src=${new URL(src).pathname}></script>`,
    `<script src=<${src}></script>`,
    `<script src="<p>${src}"></script>`,
    `<script src='<p>${src}'></script>`,
    `<script data-note="a<b"src="${src}"></script>`,
    `<script data-note='a<b'src="${src}"></script>`,
    `<script data-note="a<b" src="${src}"></script>`,
    `<script data-note='<b>x</b>' src="${src}"></script>`,
    `<script data-note="</p>" src="${src}"></script>`,
    `<script a<b src="${src}"></script>`,
    `<script data-note=a<b src="${src}"></script>`,
    `<script data-note=<b src="${src}"></script>`,
    `<script src=a<b${src}></script>`
  ]) {
    t.is(
      isAntibot({
        html: `<html><body>${script}</body></html>`,
        statusCode: 503
      }).provider,
      'myra',
      script
    )
  }
})

test('myra (a myracloud path outside a script src is not a challenge)', t => {
  const hashed = '/x-myracloud-73890d4b0f9c46e5feec832967babf01/'
  for (const body of [
    '<a href="/x-myracloud-explained/">Myra integration guide</a>',
    `<a href="${hashed}">Challenge URL</a>`,
    `<script src="/app.js"></script><img src="${hashed}">`,
    `<script src=/app.js>${hashed}</script>`,
    `<script data-src="${hashed}"></script>`,
    `<script data-note="a src=${hashed}"></script>`,
    `<script data-note='a src=${hashed}'></script>`,
    `<script data-note= src="${hashed}"></script>`,
    `<script data-note= "a src=${hashed}"></script>`,
    `<script data-note="a" title="b src=${hashed}"></script>`,
    `<script data-note='a' title='b src=${hashed}'></script>`,
    `<script data-note=b/src=${hashed}></script>`,
    `<script data-note=a"src=${hashed}></script>`,
    `<script x"src=${hashed}></script>`,
    `<script data-note="a"xsrc="${hashed}"></script>`,
    `<script data-note="a"\u00a0src="${hashed}"></script>`,
    `<script\u00a0src="${hashed}"></script>`,
    `<script\vsrc="${hashed}"></script>`,
    `<script-loader src="${hashed}"></script-loader>`,
    `<script src\u00a0="${hashed}"></script>`,
    `<script>a src=${hashed}</script>`,
    `<script data-note=\u00a0"a b=" src="${hashed}"></script>`,
    `<script data-note=b\u00a0/src=${hashed}></script>`,
    `<script src=\u00a0"a ${hashed}"></script>`,
    `<script src="a"${hashed}></script>`,
    `<script src="/x-myracloud-${'g'.repeat(32)}/"></script>`,
    `<script src="/x-myracloud-${'a'.repeat(33)}/"></script>`,
    '<script src="/x-myracloud-explained/"></script>',
    `<script>var challenge = "${hashed}"</script>`
  ]) {
    t.is(
      isAntibot({ html: `<html><body>${body}</body></html>`, statusCode: 200 })
        .detected,
      false,
      body
    )
  }
})

test('myra (the challenge regex stays linear on adversarial html)', t => {
  const src =
    'https://www.myrasecurity.com/x-myracloud-73890d4b0f9c46e5feec832967babf01/'
  const start = cpuMilliseconds()
  for (const html of [
    `<p>${`a${src}`.repeat(5000)}</p>`,
    `<p ${` src=${src}`.repeat(3000)}></p>`,
    `<p ${` src="${src}"`.repeat(3000)}></p>`,
    `<script ${'a b c '.repeat(50)}`.repeat(3000),
    `<script ${' src=x'.repeat(100000)}`,
    '<script a="x" c="'.repeat(10000),
    "<script a='x' c='".repeat(10000),
    `${'<script a='.repeat(10000)} `,
    `${'<script a=x'.repeat(10000)} `,
    '<script/src=x'.repeat(10000),
    '<script a<b'.repeat(10000),
    '<script a="<b" c="<b'.repeat(10000),
    "<script a='<b' c='<b".repeat(10000),
    `${'<script a=<b<b'.repeat(10000)} `,
    '<script src=<b<b'.repeat(10000)
  ]) {
    t.is(isAntibot({ html, statusCode: 200 }).detected, false)
  }
  t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS)
})

test('ddos-guard (browser check page on a 403)', t => {
  const html =
    '<!doctype html><html><head><title>DDoS-Guard</title><link rel="stylesheet" href="/.well-known/ddos-guard/js-challenge/index.css"><script defer="defer" src="/.well-known/ddos-guard/js-challenge/index.js"></script><script src="https://check.ddos-guard.net/check.js"></script></head><body data-ddg-origin="true"><h1 id="ddg-l10n-title">Checking your browser before accessing <span class="ddg-origin"></span></h1></body></html>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.detected, true)
  t.is(result.provider, 'ddos-guard')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('ddos-guard (server header on a blocking status with no body)', t => {
  for (const statusCode of [403, 429, 503]) {
    const result = isAntibot({ statusCode, headers: { server: 'ddos-guard' } })
    t.is(result.provider, 'ddos-guard', String(statusCode))
    t.is(result.detection, 'headers', String(statusCode))
  }
})

test('ddos-guard (a challenge from another provider behind ddos-guard keeps its provider)', t => {
  const html =
    '<html><head><script src="https://js.hcaptcha.com/1/api.js" async defer></script></head><body><div class="h-captcha" data-sitekey="10000000-ffff-ffff-ffff-000000000001"></div></body></html>'
  const result = isAntibot({
    html,
    statusCode: 403,
    headers: { server: 'ddos-guard' }
  })
  t.is(result.provider, 'hcaptcha')
})

test('ddos-guard (a page ddos-guard fronts is not a challenge)', t => {
  for (const statusCode of [200, 302, 404]) {
    t.is(
      isAntibot({
        html: '<html><head><title>DDoS-Guard | Reliable DDoS Protection &amp; Mitigation</title></head><body><main>Protection</main></body></html>',
        statusCode,
        headers: { server: 'ddos-guard' }
      }).detected,
      false,
      String(statusCode)
    )
  }
})

const F5_SUPPORT_ID = '16553738617634932359'
const F5_REJECTED_TEXT =
  'The requested URL was rejected. Please consult with your administrator.'
const F5_REJECTED = `${F5_REJECTED_TEXT}<br><br>`
const F5_UUID = '8fff5343-f040-4321-bb25-57b28c8d21d1'
const F5_BREAKS = ['<br>', '<br/>', '<br />', '<BR>', '<Br>']

test('f5 (asm request rejected page)', t => {
  const injectedStyle = `<style>${'[data-ad-wrapper],\n'.repeat(
    4000
  )}{display:none!important}</style>`
  const cases = {
    'support ID in angle brackets': `<html><head><title>Request Rejected</title></head><body>${F5_REJECTED}Your support ID is: <${F5_SUPPORT_ID}><br><br><a href='javascript:history.back();'>[Go Back]</body></html>`,
    'support ID in escaped angle brackets': `<html><head><title>Request Rejected</title></head><body>${F5_REJECTED}Your support ID is: &lt;${F5_SUPPORT_ID}&gt;<br><br><a href='javascript:history.back();'>[Go Back]</body></html>`,
    'prerendered, with injected style between the title and the body': `<!DOCTYPE html><html><head><title>Request Rejected</title>${injectedStyle}</head><body>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}<br><br><a href="javascript:history.back();">[Go Back]</a></body></html>`,
    'prerendered, with an injected iframe and styles opening the body': `<!DOCTYPE html><html><head><title>Request Rejected</title><script>${'window.BOOMR_mq=window.BOOMR_mq||[];\n'.repeat(
      1000
    )}</script></head><body><iframe src="about:blank" title="" role="presentation" loading="eager" style="width: 0px; height: 0px; border: 0px; display: none;"></iframe><style>${'.\\[\\&_\\.gdprAdTransparencyCogWheelButton\\]\\:\\!pe-none{pointer-events:none!important}\n'.repeat(
      200
    )}</style><style>*, ::before, ::after { animation-delay: 0s !important; transition-duration: 0s !important; }</style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}<br><br><a href="javascript:history.back();">[Go Back]</a></body></html>`,
    'injected style with attributes, CSS holding a less-than sign and a non-closing </styles, and an iframe after it': `<html><body><style id="injected" type="text/css">a::before{content:"<"} a::after{content:"</styles>"} a>b{}</style><iframe></iframe>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    'injected empty style': `<html><body><style></style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    'body with attributes and no title': `<html><body class="ready" data-theme="dark">${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    'customized body, anchored on the title': `<html><head><title>Request Rejected</title></head><body>Access denied by the security policy.<br>Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    ...Object.fromEntries(
      F5_BREAKS.map(br => [
        `${br} line breaks and no title`,
        `<html><body>${F5_REJECTED_TEXT}${br}${br}Your support ID is: ${F5_SUPPORT_ID}</body></html>`
      ])
    )
  }
  t.true(
    cases['prerendered, with injected style between the title and the body']
      .length > 70000
  )
  for (const [label, html] of Object.entries(cases)) {
    const result = isAntibot({
      html,
      statusCode: 200,
      url: 'https://editions.flammarion.com/apprendre-a-guider-les-ia/9782290405376'
    })
    t.is(result.detected, true, label)
    t.is(result.provider, 'f5', label)
    t.is(result.detection, 'html', label)
    t.is(result.technique, 'waf', label)
  }
})

test('f5 (block page reworded by the site)', t => {
  const injectedStyle = `<style>${'[data-ad-wrapper],\n'.repeat(
    4000
  )}{display:none!important}</style>`
  const pastWindow = 'a'.repeat(2000)
  const page = (body, head = '') =>
    `<html><head><title>Request Rejected</title>${head}</head><body>${body}</body></html>`
  const cases = {
    'support ID is': page(
      `You are not authorized to view this page. Please consult with Support Team.<br><br>Support ID is:${F5_SUPPORT_ID}<br><br><a href="javascript:history.back();">[Go Back]</a>`
    ),
    'support ID': page(
      `<div id="desc">${'Nếu chắc chắn đây là thao tác bình thường và hợp lệ, vui lòng liên hệ. '.repeat(
        8
      )}<b>Support ID:  ${F5_SUPPORT_ID}</b></div>`
    ),
    UUID: page(
      `${F5_REJECTED_TEXT}<br/><br/>\nYour support ID is ${F5_UUID}<br/><br/><a href='javascript:history.back();'>[Go Back]</a>`
    ),
    'injected style between the title and the body': page(
      `${F5_REJECTED_TEXT}<br/><br/>\nYour support ID is ${F5_UUID}`,
      injectedStyle.repeat(2)
    ),
    'injected style at the start of the body': page(
      `${injectedStyle}Your support ID is ${F5_UUID}`
    ),
    'injected style after a line break in the head': page(
      `Your support ID is ${F5_UUID}`,
      `\n<meta charset="utf-8">\n${injectedStyle}`
    ),
    'style with attributes, a less-than sign and an uppercase closing tag':
      page(
        `<style id="injected">a::before{content:"<<"} b::after{content:"</b>"}${pastWindow}</STYLE >Your support ID is ${F5_UUID}`
      ),
    'style that mentions a title element': page(
      `<style>/* <title> */${pastWindow}</style>Your support ID is ${F5_UUID}`
    ),
    'inline SVG with its own title': page(
      `<svg><title>Logo</title></svg>Your support ID is ${F5_UUID}`
    ),
    'custom element named like a style': page(
      `<style-guide></style-guide>Your support ID is ${F5_UUID}`
    ),
    'support ID, colon and UUID': page(`Support ID: ${F5_UUID}`),
    'support ID is, colon and UUID': page(`Support ID is: ${F5_UUID}`),
    'support ID and an uppercase UUID': page(
      `Support ID is ${F5_UUID.toUpperCase()}`
    ),
    'style holding a non-closing </styles': page(
      `<style>a::before{content:"</styles>"}${pastWindow}</style>Your support ID is ${F5_UUID}`
    ),
    'style closed with a slash': page(
      `<style>${pastWindow}</style/>Your support ID is ${F5_UUID}`
    ),
    'style closed with an attribute': page(
      `<style>${pastWindow}</style data-end>Your support ID is ${F5_UUID}`
    ),
    'digits in angle brackets': page(`Support ID: <${F5_SUPPORT_ID}>`),
    'digits in escaped angle brackets': page(
      `Support ID: &lt;${F5_SUPPORT_ID}&gt;`
    ),
    'uppercase style element': page(
      `<STYLE>${pastWindow}</STYLE>Your support ID is ${F5_UUID}`
    ),
    'non-breaking space before the digits': page(
      `Support ID:&nbsp; ${F5_SUPPORT_ID}`
    ),
    'non-breaking space before the UUID': page(`Support ID:&nbsp;${F5_UUID}`),
    'the template text after a script that writes a style': page(
      `<script>document.write('<style>a{}<\\/style>')</script>Your support ID is: ${F5_SUPPORT_ID}`
    ),
    'UUID in angle brackets': page(`Your support ID is: <${F5_UUID}>`),
    'UUID in escaped angle brackets': page(
      `Your support ID is &lt;${F5_UUID}&gt;`
    )
  }
  for (const [label, html] of Object.entries(cases)) {
    const result = isAntibot({ html, statusCode: 200 })
    t.is(result.provider, 'f5', label)
    t.is(result.technique, 'waf', label)
  }
})

const F5_DISTRIBUTED_CLOUD_HEADERS = { server: 'volt-adc' }
const f5DistributedCloudBlock = (head = '', breaks = '<br/><br/>\n') =>
  `<html><head><title>Error Page</title>${head}</head>\n<body>${F5_REJECTED_TEXT}${breaks}Your support ID is ${F5_UUID}<h2>Error 403 - Forbidden</h2>F5 site: md2-mad<br/><br/><a href='javascript:history.back();'>[Go Back]</a></body></html>`

test('f5 (the block page of Distributed Cloud)', t => {
  const injectedStyle = `<style>${'[data-ad-wrapper],\n'.repeat(
    4000
  )}{display:none!important}</style>`
  for (const html of [
    f5DistributedCloudBlock(),
    f5DistributedCloudBlock(injectedStyle, '<br><br>\n'),
    f5DistributedCloudBlock().replace('Error Page', 'Acceso denegado')
  ]) {
    for (const headers of [F5_DISTRIBUTED_CLOUD_HEADERS, {}]) {
      const result = isAntibot({ html, headers, statusCode: 403 })
      t.is(result.detected, true)
      t.is(result.provider, 'f5')
      t.is(result.detection, 'html')
      t.is(result.technique, 'waf')
    }
  }
})

test('f5 (a page Distributed Cloud fronts is not a block)', t => {
  const headers = F5_DISTRIBUTED_CLOUD_HEADERS
  for (const input of [
    { statusCode: 200, html: '<title>Advanced Search</title>' },
    { statusCode: 200, html: f5DistributedCloudBlock() },
    { statusCode: 403, html: '<title>403 Forbidden</title>' },
    { statusCode: 403, html: '<h2>Error 403 - Forbidden</h2>' },
    { statusCode: 403, html: '' },
    {
      statusCode: 403,
      html: `<pre>${f5DistributedCloudBlock().replaceAll('<', '&lt;')}</pre>`
    }
  ]) {
    t.is(
      isAntibot({ ...input, headers }).detected,
      false,
      `${input.statusCode} ${input.html}`
    )
  }
})

test('f5 (a support ID on another page is not a block page)', t => {
  for (const html of [
    `<html><head><title>Contact us</title></head><body>Support ID: ${F5_SUPPORT_ID}</body></html>`,
    `<html><head><title>Request Rejected · Issue #362</title></head><body>Your support ID is ${F5_UUID}</body></html>`,
    '<html><head><title>Request Rejected</title></head><body>Support ID: 4521</body></html>',
    '<html><head><title>Request Rejected</title></head><body>Your support ID is 8fff5343</body></html>',
    `<html><head><title>Request Rejected</title></head><body><p>Ticket ${F5_UUID}</p></body></html>`,
    `<html><body>Support ID: ${F5_SUPPORT_ID}<title>Request Rejected</title></body></html>`,
    `<html><head><title>Request Rejected</title><style>/* Support ID: ${F5_SUPPORT_ID} */</style></head><body></body></html>`,
    `<html><head><title>Request Rejected</title><STYLE>/* Support ID: ${F5_SUPPORT_ID} */</STYLE></head><body></body></html>`
  ]) {
    t.is(isAntibot({ html, statusCode: 200 }).detected, false, html)
  }
})

test('f5 (bot defense javascript challenge)', t => {
  for (const br of F5_BREAKS) {
    const html = `<!DOCTYPE html><html><head><script type="text/javascript">window["bobcmn"] = "10111011111010200000006";</script><script type="text/javascript" src="/TSPD/0830e4f322ab2000?type=11"></script>\n<noscript>Please enable JavaScript to view the page content.${br}Your support ID is: ${F5_SUPPORT_ID}.<link rel="stylesheet" href="/TSPD/?type=25" ></noscript></head><body></body></html>`
    const result = isAntibot({ html, statusCode: 200 })
    t.is(result.provider, 'f5', br)
    t.is(result.technique, 'waf', br)
  }
})

test('f5 (bot defense captcha)', t => {
  const html = `<html><body><b>What code is in the image?</b>\n<input type="text" id="ans" name="answer" value="">\n\n<br>\n<button id="jar" type="button">submit</button>\n\n<br>\n<br>\nYour support ID is: ${F5_SUPPORT_ID}  .</body></html>`
  const result = isAntibot({ html, statusCode: 200 })
  t.is(result.provider, 'f5')
  t.is(result.technique, 'waf')
})

test('f5 (text quoting the block page is not a challenge)', t => {
  for (const html of [
    `<html><body><p>I get: The requested URL was rejected. Please consult with your administrator. Your support ID is: ${F5_SUPPORT_ID}</p></body></html>`,
    '<html><body><pre>Request Rejected<br>Your support ID is: &lt;%TS.request.ID()%&gt;</pre></body></html>',
    `<html><body>${F5_REJECTED}Your support ID is: 4521</body></html>`,
    `<html><body>${F5_REJECTED_TEXT}<br>Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body>${F5_REJECTED_TEXT}<br>\n  <br>Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><head><title>Request Rejected · Issue #362 · NatLabRockies/developer.nlr.gov · GitHub</title></head><body><p>The requested URL was rejected. Please consult with your administrator.<br>\nYour support ID is: ${F5_SUPPORT_ID}</p></body></html>`,
    `<html><head><title>Request Rejected · Issue #2 · CARA-ch/ikit-docs · GitHub</title></head><body><p>The requested URL was rejected. Please consult with your administrator.<br>\n  <br>Your support ID is: ${F5_SUPPORT_ID}</p></body></html>`,
    '<html><body><b>What code is in the image?</b><p>A quiz about QR codes.</p></body></html>',
    `<html><body>${F5_REJECTED.toLowerCase()}your support id is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body>${F5_REJECTED}Your support ID is ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><blockquote>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</blockquote></body></html>`,
    `<html><body><p>The F5 page said:</p>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><bodyguard>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</bodyguard></body></html>`,
    `<html><body><style>p{margin:0}</style><p>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</p></body></html>`,
    `<html><body><iframe src="/embed">the F5 page</iframe>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>p{margin:0}</style><div></div>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>p{margin:0}</style>${F5_REJECTED}Your support ID is: 4521</body></html>`,
    `<html><body><style-guide>p{margin:0}</style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><iframe-embed></iframe>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>p{margin:0}</style></style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>a{}</style ><div>ordinary content</div><style></style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>a{}</STYLE><div>ordinary content</div><style></style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>a{}</style\n><div>ordinary content</div><style></style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><body><style>a{}</style/><div>ordinary content</div><style></style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    '<html><head><title>Request Rejected</title></head><body>Contact us.<br>Your support ID is: 4521</body></html>',
    `<html><head><title>request rejected</title></head><body>your support id is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><head><title>request rejected</title></head><body>Your support ID is: ${F5_SUPPORT_ID}</body></html>`,
    `<html><head><title>Request Rejected</title></head><body>Your support ID is ${F5_SUPPORT_ID}</body></html>`
  ]) {
    t.is(isAntibot({ html, statusCode: 200 }).detected, false, html)
  }
})

test('f5 (a page f5 fronts is not a challenge)', t => {
  const result = isAntibot({
    html: '<html><head><title>Justel databank</title></head><body><main>Wet van 17 juni 2016</main></body></html>',
    statusCode: 200,
    headers: {
      'set-cookie':
        'TS01a91abd=010e209861885022341358a7fab52ea0e195d0f153b7c73dd867d155d; Path=/'
    }
  })
  t.is(result.detected, false)
})

test('f5 (the regex stays linear and bounded on adversarial html)', t => {
  const start = cpuMilliseconds()
  for (const html of [
    'What code is in the image?</b>'.repeat(20000),
    `What code is in the image?</b>${' '.repeat(
      401
    )}Your support ID is: 12345678`,
    `What code is in the image?</b>${'<br>'.repeat(20000)}`,
    '<br>'.repeat(50000),
    '<title>Request Rejected</title>'.repeat(20000),
    `<title>Request Rejected</title>${' '.repeat(
      1001
    )}Your support ID is: 12345678`,
    '<title>Request Rejected</title><style>'.repeat(20000),
    '<title>Request Rejected</title><style '.repeat(20000),
    `<title>Request Rejected</title>${'<style>a</style>'.repeat(
      20000
    )}${' '.repeat(1001)}Support ID: 12345678`,
    'Support ID: 12345678 '.repeat(20000),
    `<title>Request Rejected</title>${' '.repeat(
      100000
    )}Your support ID is: 12345678`,
    F5_REJECTED.repeat(5000),
    `${F5_REJECTED_TEXT}${'<br/>'.repeat(20000)}Your support ID is: 12345678`,
    `${F5_REJECTED}${' '.repeat(100000)}Your support ID is: 12345678`,
    `<bodx${' a'.repeat(50000)}>${F5_REJECTED}Your support ID is: 12345678`,
    `<body>${F5_REJECTED}`.repeat(5000),
    `<body>${'<style>a</style>'.repeat(20000)}`,
    `<body>${'<style></style><iframe></iframe>'.repeat(
      20000
    )}${F5_REJECTED}Your support ID is: 1234`,
    `<body><style>${'a'.repeat(
      100000
    )}${F5_REJECTED}Your support ID is: 12345678`,
    `<body>${'<iframe '.repeat(
      20000
    )}${F5_REJECTED}Your support ID is: 12345678`,
    `${'<body><style>'.repeat(20000)}Your support ID is: 12345678`,
    `<body><style>${'<'.repeat(
      100000
    )}</style>${F5_REJECTED}Your support ID is: 1234`,
    `<body>${'<style><</style>'.repeat(
      20000
    )}${F5_REJECTED}Your support ID is: 1234`,
    `<body><style ${'<style '.repeat(
      20000
    )}></style>${F5_REJECTED}Your support ID is: 1234`,
    '<br/> \n'.repeat(50000),
    'Your support ID is: '.repeat(20000),
    `<br>${' '.repeat(100000)}Your support ID is: x`,
    'Please enable JavaScript to view the page content.<br/>'.repeat(10000)
  ]) {
    t.is(isAntibot({ html, statusCode: 200 }).detected, false)
  }
  t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS)
})

test('f5 (a title repeated before a huge style is scanned once)', t => {
  const { regex } = providers
    .find(({ name }) => name === 'f5')
    .detections[0].rules.at(-1)
  const style = `<style>${'a'.repeat(12 * 2 ** 20)}</style>`
  const scanTime = titles => {
    const html = `${'<title>Request Rejected</title>'.repeat(titles)}${style}`
    const start = cpuMilliseconds()
    t.false(new RegExp(regex).test(html))
    return cpuMilliseconds() - start
  }
  const oneTitle = scanTime(1)
  t.true(scanTime(2000) < oneTitle * 8 + 50)
})

test('f5 (a huge style does not make the reworded page throw)', t => {
  const style = `<style>${'a'.repeat(12 * 2 ** 20)}</style>`
  const page = body =>
    `<html><head><title>Request Rejected</title>${style}</head><body>${body}</body></html>`
  t.is(isAntibot({ html: page('Contact us.') }).detected, false)
  t.is(isAntibot({ html: page(`Support ID: ${F5_SUPPORT_ID}`) }).provider, 'f5')
  for (const styles of [
    `<style>${'<'.repeat(2 ** 22)}`,
    `<style>${'<a'.repeat(2 ** 22)}</style>`,
    '<style></style>'.repeat(2 ** 21)
  ]) {
    const html = `<title>Request Rejected</title>${styles}`
    t.is(isAntibot({ html }).detected, false)
  }
})

test('f5 (a 12 MiB style opening the body does not make the regex throw)', t => {
  const html = `<html><body><style>${'a'.repeat(
    12 * 2 ** 20
  )}</style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`
  t.is(isAntibot({ html, statusCode: 200 }).provider, 'f5')
})

test('f5 (a style with 1000 < still matches, 1001 does not)', t => {
  const page = count =>
    `<html><body><style>${'<'.repeat(
      count
    )}</style>${F5_REJECTED}Your support ID is: ${F5_SUPPORT_ID}</body></html>`
  t.is(isAntibot({ html: page(1000), statusCode: 200 }).provider, 'f5')
  t.false(isAntibot({ html: page(1001), statusCode: 200 }).detected)
})

test('akamai (a 12 MiB style opening the body still matches)', t => {
  const html = `<html>${AKAMAI_DENIED_BODY.replace(
    '<BODY>',
    `<BODY><style>${'a'.repeat(12 * 2 ** 20)}</style>`
  )}</html>`
  t.is(isAntibot({ html, statusCode: 403 }).provider, 'akamai')
})

test('akamai (a 12 MiB body attribute still matches)', t => {
  const html = `<html>${AKAMAI_DENIED_BODY.replace(
    '<BODY>',
    `<BODY data-a="${'a'.repeat(12 * 2 ** 20)}">`
  )}</html>`
  t.is(isAntibot({ html, statusCode: 403 }).provider, 'akamai')
})

test('akamai (a body style or attribute with 1000 < still matches, 1001 does not)', t => {
  const page = open =>
    `<html>${AKAMAI_DENIED_BODY.replace('<BODY>', open)}</html>`
  for (const open of [
    `<BODY><style>${'<'.repeat(1000)}</style>`,
    `<BODY data-a="${'<'.repeat(1000)}">`
  ]) {
    t.is(
      isAntibot({ html: page(open), statusCode: 200 }).provider,
      'akamai',
      open
    )
  }
  for (const open of [
    `<BODY><style>${'<'.repeat(1001)}</style>`,
    `<BODY data-a="${'<'.repeat(1001)}">`
  ]) {
    t.false(isAntibot({ html: page(open), statusCode: 200 }).detected, open)
  }
})

for (const [name, open, close] of [
  ['style', '<body><style>', '</style>'],
  ['body attribute', '<body data-a="', '">']
]) {
  test(`no rule throws on a 12 MiB ${name} full of <`, t => {
    const html = `<html>${open}${'<'.repeat(
      12 * 2 ** 20
    )}${close}page</body></html>`
    t.false(isAntibot({ html, statusCode: 200 }).detected)
  })
}

const ONESHIELD_COLLECTOR =
  '<script src="/_osh/collect.js" integrity="sha256-LYxVmGK2qXpYtySe2Jy/9l8Du1FVYkG3EQVXxv6FrxU=" async></script>'

const ONESHIELD_CHALLENGE_HEAD =
  '<!DOCTYPE html><html lang="en"><head>\n<meta charset="UTF-8">\n<meta name="viewport" content="width=device-width,initial-scale=1">\n<meta name="color-scheme" content="light dark">\n<meta name="description" content="An automatic security check is running. You will be redirected when it is complete.">\n<meta name="robots" content="noindex,nofollow,noarchive,nosnippet">\n<title>Security check</title></head>'

const EDGEONE_SCRIPT =
  '<script>var e={zh:{a:"请求已被站点的安全策略拦截。",j:"由 Tencent Cloud EdgeOne 提供防护"},en:{a:"Restricted Access",j:"Protected by Tencent Cloud EdgeOne"}}</script>'

const EDGEONE_FRONTED = {
  server: 'TencentEdgeOne',
  'eo-log-uuid': '9949041733800093006'
}

test('edgeone (block page on every status a site gives it, raw and rendered)', t => {
  const pages = {
    raw: `<!doctype html><html lang=zh-CN><title></title><body><div i18n=j></div>${EDGEONE_SCRIPT}`,
    rendered: `<!DOCTYPE html><html lang="en"><head><title>Access Restricted</title></head><body><div i18n="j">Protected by Tencent Cloud EdgeOne</div>${EDGEONE_SCRIPT}</body></html>`
  }
  for (const [name, html] of Object.entries(pages)) {
    for (const statusCode of [403, 488, 566, 567]) {
      const result = isAntibot({ html, headers: EDGEONE_FRONTED, statusCode })
      t.is(result.provider, 'edgeone', `${name} ${statusCode}`)
      t.is(result.technique, 'waf', `${name} ${statusCode}`)
    }
  }
})

test('edgeone (a 403 of the site behind it is not a block)', t => {
  const headers = { ...EDGEONE_FRONTED, 'eo-cache-status': 'MISS' }
  t.is(
    isAntibot({ html: 'Forbidden', headers, statusCode: 403 }).detected,
    false
  )
})

test('edgeone (another script is not the block page)', t => {
  const scripts = [
    '<script>var e={zh:{a:"页面加载中"}}</script>',
    '<script>var article={title:"请求已被站点的安全策略拦截。"}</script>'
  ]
  for (const html of scripts) {
    const result = isAntibot({
      html,
      headers: EDGEONE_FRONTED,
      statusCode: 403
    })
    t.is(result.detected, false, html)
  }
})

test('edgeone (an article quoting the block page is not a block)', t => {
  const html = `<html><head><title>Access Restricted</title></head><body><p>请求已被站点的安全策略拦截。Protected by Tencent Cloud EdgeOne</p><pre>${EDGEONE_SCRIPT.replaceAll(
    '<',
    '&lt;'
  )}</pre></body></html>`
  t.is(
    isAntibot({ html, headers: EDGEONE_FRONTED, statusCode: 200 }).detected,
    false
  )
})

const ONESHIELD_FRONTED = {
  statusCode: 200,
  headers: {
    'x-injected-by':
      'oneshield-bot-protection; ref=/.well-known/oneshield.json; script=/_osh/collect.js'
  },
  url: 'https://baobimangghep.vn/tui-nilon-dung-lich-tet'
}

test('oneshield (the challenge names its path in the comment before the doctype)', t => {
  const html = `<!-- OnePanel Security Check | IP: 203.0.113.1 | RID: 01M9J34KTEFP75EP9JRD00Y9ME | Host: baobimangghep.vn | Path: /__oneshield_waf_challenge__ --><!DOCTYPE html><html lang="en"><head><title>Security check</title></head><body><article></article>${ONESHIELD_COLLECTOR}</body></html>`
  const result = isAntibot({ html, ...ONESHIELD_FRONTED })
  t.is(result.detected, true)
  t.is(result.provider, 'oneshield')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
})

test('oneshield (a prerendered challenge without the leading comment is still a challenge)', t => {
  const html = `${ONESHIELD_CHALLENGE_HEAD}<body><article><noscript><p class="noscript">JavaScript is required to complete this automatic security check. Enable JavaScript, then reload this page.</p></noscript></article>${ONESHIELD_COLLECTOR}</body></html>`
  const result = isAntibot({ html, ...ONESHIELD_FRONTED })
  t.is(result.detected, true)
  t.is(result.provider, 'oneshield')
})

test('oneshield (comments a proxy adds around the challenge head keep it a challenge)', t => {
  for (const html of [
    ONESHIELD_CHALLENGE_HEAD.replace('<head>', '<head><!-- proxy -->'),
    ONESHIELD_CHALLENGE_HEAD.replace('<html', '<!-- proxy --><html'),
    ONESHIELD_CHALLENGE_HEAD.replace('<title>', '<!-- proxy --><title>')
  ]) {
    t.is(isAntibot({ html, ...ONESHIELD_FRONTED }).provider, 'oneshield', html)
  }
})

test('oneshield (a challenge head quoted inside an attribute or a head comment is not a challenge)', t => {
  const quoted =
    '<meta name="description" content="An automatic security check is running."><title>Security check</title>'
  for (const head of [`<meta content='>${quoted}'>`, `<!-- ${quoted} -->`]) {
    const html = `<!DOCTYPE html><html><head>${head}<title>Article</title></head><body></body></html>`
    t.is(isAntibot({ html, ...ONESHIELD_FRONTED }).detected, false, head)
  }
})

test('oneshield (a page oneshield fronts loads its collector and is not a challenge)', t => {
  const html = `<!DOCTYPE html><html lang="vi"><head><title>Túi Nilon Đựng Lịch Tết</title>${ONESHIELD_COLLECTOR}</head><body><h1>Túi Nilon Đựng Lịch Tết</h1><p>Security check of every bag before shipping. JavaScript is required to view the gallery.</p></body></html>`
  t.is(isAntibot({ html, ...ONESHIELD_FRONTED }).detected, false)
})

test('oneshield (a byte-order mark before the leading comment is still a challenge)', t => {
  const html =
    '\ufeff\n<!-- OnePanel Security Check | Host: baobimangghep.vn | Path: /__oneshield_waf_challenge__ --><!DOCTYPE html><html><head><title>Security check</title></head><body></body></html>'
  t.is(isAntibot({ html, ...ONESHIELD_FRONTED }).provider, 'oneshield')
})

test('oneshield (an article quoting the challenge comment and noscript notice is not a challenge)', t => {
  for (const quote of [
    '<p>Blocked visitors are routed to /__oneshield_waf_challenge__ and read: JavaScript is required to complete this automatic security check.</p>',
    '<pre><code>&lt;!-- OnePanel Security Check | Path: /__oneshield_waf_challenge__ --&gt;</code></pre>',
    '<pre>/__oneshield_waf_challenge__ --></pre>',
    '<!-- OnePanel Security Check | Path: /__oneshield_waf_challenge__ -->',
    '<p class="noscript">JavaScript is required to complete this automatic security check.</p>',
    '<!-- <noscript>JavaScript is required to complete this automatic security check.</noscript> -->',
    '<script>const notice = "<noscript>JavaScript is required to complete this automatic security check.</noscript>"</script>',
    `<!-- ${ONESHIELD_CHALLENGE_HEAD} -->`
  ]) {
    const html = `<!DOCTYPE html><html><head><title>How OneShield challenges bots</title></head><body><article>${quote}</article></body></html>`
    t.is(
      isAntibot({ html, statusCode: 200, url: 'https://example.com/oneshield' })
        .detected,
      false,
      quote
    )
  }
})

test('oneshield (a page titled Security check quoting the notice is not a challenge)', t => {
  for (const notice of [
    '<p>JavaScript is required to complete this automatic security check.</p>',
    '<noscript>JavaScript is required to complete this automatic security check.</noscript>',
    '<!-- <noscript>JavaScript is required to complete this automatic security check.</noscript> -->',
    '<script>const notice = "JavaScript is required to complete this automatic security check."</script>'
  ]) {
    const html = `<!DOCTYPE html><html><head><meta charset="UTF-8"><title>Security check</title></head><body>${notice}</body></html>`
    t.is(isAntibot({ html, ...ONESHIELD_FRONTED }).detected, false, notice)
  }
})

test('oneshield (the regexes stay linear on adversarial html)', t => {
  const start = cpuMilliseconds()
  for (const html of [
    `<!-- OnePanel Security Check ${'a'.repeat(200000)}`,
    `<!-- OnePanel Security Check ${'/__oneshield_waf_challenge__ '.repeat(
      20000
    )}`,
    `<html><head>${'<meta a>'.repeat(50000)}`,
    `<html><head>${'<!--'.repeat(50000)}`,
    `<html><head>${'<!-- a -->'.repeat(50000)}`,
    `<html><head><meta ${'"a" '.repeat(50000)}`,
    '<!-- a -->'.repeat(50000),
    `<html><head>${'<meta name="description" content="An automatic security check is running.">'.repeat(
      50000
    )}`
  ]) {
    t.is(isAntibot({ html }).detected, false)
  }
  t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS)
})

test('oneshield (a 12 MiB body does not make the regexes throw)', t => {
  const body = 'a'.repeat(12 * 2 ** 20)
  for (const html of [
    `<!-- OnePanel Security Check ${body}`,
    `<html><head><meta name="description" content="An automatic security check is running.${body}`,
    `<html><head><meta content='${body}`,
    `<html><head><meta ${'""'.repeat(6 * 2 ** 20)}`,
    `<html><head><!--${body}`
  ]) {
    t.is(isAntibot({ html }).detected, false)
  }
})

const AZURE_CHALLENGE =
  '<title>Azure WAF</title><script src="/.azwaf/jsc/challenge.6d150e3a23cfe647a1dc.js"></script>'
const WANGSU_CHALLENGE =
  '<title>Embed Iframe</title><script>(function (){ window._jsc_ch_conf={"ev":"1"};})()</script>'
const KNOWNSEC_BLOCK = "<div id='notice-jiasule'><p>当前网址：</p></div>"

const VENDOR_BLOCK_PAGES = [
  ['azure-waf', 'javascript', AZURE_CHALLENGE],
  ...['https://www.ed.gov', '//www.ed.gov'].map(host => [
    'azure-waf',
    'javascript',
    AZURE_CHALLENGE.replace('src="', `src="${host}`)
  ]),
  [
    'azure-waf',
    'javascript',
    "<script defer src = '/.azwaf/jsc/challenge.a.js'></script>"
  ],
  [
    'azure-waf',
    'javascript',
    '<script/src=/.azwaf/jsc/challenge.a.js></script>'
  ],
  ['wangsu', 'javascript', WANGSU_CHALLENGE],
  ['wangsu', 'javascript', WANGSU_CHALLENGE.replace('conf=', 'conf = ')],
  [
    'wangsu',
    'javascript',
    WANGSU_CHALLENGE.replace('<script>', '<script data-a="a > b">')
  ],
  [
    'azure-waf',
    'javascript',
    AZURE_CHALLENGE.replace('<script ', '<script data-a="a > b" ')
  ],
  ['knownsec', 'waf', KNOWNSEC_BLOCK.replace('<div ', '<div data-a="a > b" ')],
  ['knownsec', 'waf', KNOWNSEC_BLOCK],
  ['knownsec', 'waf', KNOWNSEC_BLOCK.replaceAll("'", '"')],
  ['knownsec', 'waf', '<div id = notice-jiasule></div>']
]

for (const vendor of ['azure-waf', 'wangsu', 'knownsec']) {
  const pages = VENDOR_BLOCK_PAGES.filter(([provider]) => provider === vendor)

  test(`${vendor} (the block page on a 403)`, t => {
    for (const [provider, technique, html] of pages) {
      const result = isAntibot({ html, statusCode: 403 })
      t.is(result.provider, provider, html)
      t.is(result.detection, 'html', html)
      t.is(result.technique, technique, html)
    }
  })

  test(`${vendor} (a page served with a 200 is not a block)`, t => {
    for (const [, , html] of pages) {
      t.is(isAntibot({ html, statusCode: 200 }).detected, false, html)
    }
  })
}

for (const [vendor, headers] of [
  [
    'azure-waf',
    {
      'x-azure-ref': '20261231T070819Z-r197cc579df7',
      'x-cache': 'CONFIG_NOCACHE'
    }
  ],
  [
    'wangsu',
    {
      'x-ws-request-id': '6b35ff63_shd65',
      'x-via': '1.1 shd65:11 (Cdn Cache Server V2.0)'
    }
  ],
  [
    'knownsec',
    {
      'x-via-jsl': 'b5593ff,-',
      'set-cookie': '__jsluid_s=c603a1f3; path=/; HttpOnly'
    }
  ]
]) {
  test(`${vendor} (the headers of the CDN alone are not a block)`, t => {
    const html = '<title>403 Forbidden</title><h1>Forbidden</h1>'
    t.is(isAntibot({ headers, html, statusCode: 403 }).detected, false)
  })
}

const AZURE_CAPTCHA =
  '<title>Azure WAF</title><header id="challenge-header"><img id="index-gif-tracking-pixel" src="/.azwaf/captcha/telemetry/tp/index.gif?azureRef=20270101T103812Z" width="1" height="1" alt="" loading="lazy"/></header>'
const AZURE_CHALLENGE_BEFORE_ITS_SCRIPT_RUNS =
  '<title>Azure WAF</title><img src="/.azwaf/jsc/tp/index.gif"/><script>(function(){var s=document.createElement("script");s.setAttribute("src", "/.azwaf/jsc/challenge.6d150e3a23cfe647a1dc.js");document.head.appendChild(s);}());</script>'

for (const [name, technique, html] of [
  ['captcha page', 'captcha', AZURE_CAPTCHA],
  [
    'challenge page read before its script runs',
    'javascript',
    AZURE_CHALLENGE_BEFORE_ITS_SCRIPT_RUNS
  ]
]) {
  test(`azure-waf (the ${name} on a 403)`, t => {
    for (const host of ['', 'https://www.nrc.govt.nz', '//www.nrc.govt.nz']) {
      const result = isAntibot({
        html: html.replace('src="/.azwaf', `src="${host}/.azwaf`),
        statusCode: 403
      })
      t.is(result.provider, 'azure-waf', host)
      t.is(result.detection, 'html', host)
      t.is(result.technique, technique, host)
    }
    t.is(isAntibot({ html, statusCode: 200 }).detected, false)
  })
}

for (const [technique, pixel] of [
  ['captcha', '/.azwaf/captcha/telemetry/tp/index.gif'],
  ['javascript', '/.azwaf/jsc/tp/index.gif']
]) {
  test(`azure-waf (its ${technique} tracking pixel in any spelling)`, t => {
    for (const html of [
      `<IMG SRC="${pixel}">`,
      `<img src = '${pixel}'>`,
      `<img/src=${pixel}>`,
      `<img alt="a > b" data-a='c > d' src="${pixel}">`,
      `<img src="http://www.nrc.govt.nz${pixel}">`,
      `<img src="${pixel}?azureRef=a">`,
      `<img src="${pixel}#a">`,
      `<img src=${pixel} alt="">`
    ]) {
      const result = isAntibot({ html, statusCode: 403 })
      t.is(result.provider, 'azure-waf', html)
      t.is(result.technique, technique, html)
    }
  })

  test(`azure-waf (a look-alike of its ${technique} tracking pixel is not a block)`, t => {
    for (const html of [
      `<a href="${pixel}">pixel</a>`,
      `<a src="${pixel}">pixel</a>`,
      `<imgs src="${pixel}">`,
      `<img data-src="${pixel}">`,
      `<img alt=" src=${pixel}">`,
      `<img alt=' src=${pixel}'>`,
      `<img src="/docs${pixel}">`,
      `<img src="${pixel.replace('/tp/index.gif', '/logo.gif')}">`,
      `<img src="${pixel.replace('/.azwaf', '/-azwaf')}">`,
      `<img src="${pixel.replace('index.gif', 'index-gif')}">`,
      `<img src="${pixel}.backup">`,
      `<pre>&lt;img src="${pixel}"&gt;</pre>`
    ]) {
      t.is(isAntibot({ html, statusCode: 403 }).detected, false, html)
    }
  })
}

test('azure-waf (the block page of Front Door)', t => {
  const html =
    "<title>Service unavailable</title><div id='content'><div id='message'><h2>The request is blocked.</h2></div><div id='errorref'><span>20270101T103943Z</span></div></div>"
  const headers = { 'x-azure-ref': '20270101T103943Z' }

  for (const statusCode of [403, 405, 406, 429]) {
    const result = isAntibot({ html, headers, statusCode })
    t.is(result.provider, 'azure-waf', `${statusCode}`)
    t.is(result.detection, 'html', `${statusCode}`)
    t.is(result.technique, 'waf', `${statusCode}`)
  }

  t.is(isAntibot({ html, statusCode: 403 }).detected, false)
  t.is(isAntibot({ html, headers, statusCode: 200 }).detected, false)
  for (const lookAlike of [
    '<h2>Down for maintenance.</h2>',
    '<h2>The request is blocked</h2>',
    '<h2>The request is blocked. Why?</h2>',
    '<h2>Why? The request is blocked.</h2>',
    '<p>The request is blocked.</p>'
  ]) {
    t.is(
      isAntibot({ html: lookAlike, headers, statusCode: 403 }).detected,
      false,
      lookAlike
    )
  }
})

const OZON_BLOCK =
  '<html lang="en" data-support-domain="www.ozon.ru"><head><link rel="stylesheet" href="https://st.ozone.ru/s3/abt-challenge/incidents/styles_v3/common.css"><title>It seems there is no connection</title></head><body><h1>It seems there is no connection</h1></body></html>'

test('ozon (the page that says there is no connection)', t => {
  const input = {
    url: 'https://www.ozon.ru/',
    html: OZON_BLOCK,
    statusCode: 403
  }
  const result = isAntibot(input)
  t.is(result.provider, 'ozon')
  t.is(result.detection, 'html')
  t.is(result.technique, 'waf')
  t.is(isAntibot({ ...input, statusCode: 200 }).detected, false)
})

test('ozon (the block page in another language)', t => {
  const html = OZON_BLOCK.replaceAll(
    'It seems there is no connection',
    'Похоже, нет соединения'
  )
  t.is(isAntibot({ html, statusCode: 403 }).provider, 'ozon')
})

test('ozon (the JavaScript challenge)', t => {
  const html =
    '<link rel="stylesheet" href="https://st.ozone.ru/s3/abt-challenge/incidents/styles_v3/common.css"><title>Antibot Challenge Page</title><script src="https://st.ozone.ru/s3/abt-challenge/v51/a0021bfcd45df7cb.js" onerror="showInformation()"></script>'
  const result = isAntibot({ html, statusCode: 403 })
  t.is(result.provider, 'ozon')
  t.is(result.detection, 'html')
  t.is(result.technique, 'javascript')
  t.is(isAntibot({ html, statusCode: 200 }).detected, false)
})

test('ozon (a script of the block page is not its JavaScript challenge)', t => {
  const html = `${OZON_BLOCK}<script src="https://st.ozone.ru/s3/abt-challenge/incidents/index.js"></script>`
  t.is(isAntibot({ html, statusCode: 403 }).technique, 'waf')
})

for (const [technique, tag, attribute, path] of [
  ['javascript', 'script', 'src', 'abt-challenge/v51/a.js'],
  ['waf', 'link', 'href', 'abt-challenge/incidents/common.css']
]) {
  test(`ozon (its ${technique} asset in any spelling)`, t => {
    for (const html of [
      `<${tag.toUpperCase()} ${attribute.toUpperCase()}="/s3/${path}">`,
      `<${tag} ${attribute} = '/s3/${path}'>`,
      `<${tag}/${attribute}=/s3/${path}>`,
      `<${tag} title="a > b" data-a='c > d' ${attribute}="/s3/${path}">`,
      `<${tag} ${attribute}="//st.ozone.ru/s3/${path}">`,
      `<${tag} ${attribute}="http://st.ozone.ru/s3/${path}">`,
      `<${tag} ${attribute}="/${path}">`,
      `<${tag} ${attribute}="/a/b/c/${path}">`
    ]) {
      const result = isAntibot({ html, statusCode: 403 })
      t.is(result.provider, 'ozon', html)
      t.is(result.technique, technique, html)
    }
  })

  test(`ozon (a look-alike of its ${technique} asset is not a block)`, t => {
    for (const html of [
      `<a ${attribute}="/s3/${path}">asset</a>`,
      `<${tag}s ${attribute}="/s3/${path}">`,
      `<${tag} data-${attribute}="/s3/${path}">`,
      `<${tag} title=" ${attribute}=/s3/${path}">`,
      `<${tag} title=' ${attribute}=/s3/${path}'>`,
      `<${tag} ${attribute}="/s3/not-${path}">`,
      `<${tag} ${attribute}="/s3/?from=/${path}">`,
      `<${tag} ${attribute}="/s3/#/${path}">`,
      `<${tag} ${attribute}="/s3/${path.replace(/v51|incidents/, 'vendor')}">`
    ]) {
      t.is(isAntibot({ html, statusCode: 403 }).detected, false, html)
    }
  })
}

test('ozon (a script outside of a version of its challenge is not a block)', t => {
  for (const version of ['v', 'v51-example', '51', 'version']) {
    const html = `<script src="/s3/abt-challenge/${version}/a.js"></script>`
    t.is(isAntibot({ html, statusCode: 403 }).detected, false, html)
  }
})

test('ozon (a page that shows the block page as text is not one)', t => {
  const html = `<pre>${OZON_BLOCK.replaceAll('<', '&lt;')}</pre>`
  t.is(isAntibot({ html, statusCode: 403 }).detected, false)
})

test('azure-waf (a page that shows the challenge script as text is not one)', t => {
  const html = `<pre>${AZURE_CHALLENGE.replaceAll('<', '&lt;').replaceAll(
    '"',
    '&quot;'
  )}</pre>`
  t.is(isAntibot({ html, statusCode: 403 }).detected, false)
})

test('azure-waf, wangsu and knownsec (a look-alike marker is not a block)', t => {
  for (const html of [
    '<img src="/.azwaf/jsc/challenge.a.js">',
    '<script data-src="/.azwaf/jsc/challenge.a.js"></script>',
    '<script src="/docs/.azwaf/jsc/challenge.a.js"></script>',
    '<script src="/.azwaf/jsc/fingerprint.a.js"></script>',
    '<script>window._jsc_ch_conf.mo = location.hash</script>',
    '<script>window.page_conf={}</script>',
    '<div data-id="notice-jiasule"></div>',
    '<div id="notice-jiasule-docs"></div>',
    '<pre>&lt;script&gt;window._jsc_ch_conf={};&lt;/script&gt;</pre>',
    '<p>_jsc_ch_conf=1</p>',
    '<script>a()</script><pre>_jsc_ch_conf=1</pre>',
    '<scripts>_jsc_ch_conf=1</scripts>',
    '<scripts src="/.azwaf/jsc/challenge.a.js"></scripts>',
    "<pre>&lt;div id='notice-jiasule'&gt;&lt;/div&gt;</pre>",
    '<div title=" id=notice-jiasule "></div>',
    '<script data-note=" src=/.azwaf/jsc/challenge.a.js"></script>'
  ]) {
    t.is(isAntibot({ html, statusCode: 403 }).detected, false, html)
  }
})

const RECAPTCHA_URL = 'https://www.google.com/recaptcha/challengepage/'
const RECAPTCHA_BASE = `<base href="${RECAPTCHA_URL}">`
const RECAPTCHA_TITLE = '<title>Checking your browser - reCAPTCHA</title>'

test('recaptcha (the challenge page of Google on a 200)', t => {
  for (const html of [
    `<head>${RECAPTCHA_BASE}${RECAPTCHA_TITLE}</head>`,
    `<base href='${RECAPTCHA_URL}'>`,
    `<base href=${RECAPTCHA_URL}>`,
    `<base href="${RECAPTCHA_URL.slice(0, -1)}" />`,
    `<base target="_top" data-note='a > b' href = "${RECAPTCHA_URL}">`,
    `<base/href="${RECAPTCHA_URL}">`,
    `\uFEFF <!-- a > b --> <!doctype html> <html lang="en" dir="ltr"> <head data-a> ${RECAPTCHA_BASE}${RECAPTCHA_TITLE}`,
    `<!doctype html><!----><html><!----><head><meta content='a > b'><link rel="preconnect" href="//www.gstatic.com">${RECAPTCHA_TITLE}<!---->${RECAPTCHA_BASE}`
  ]) {
    const result = isAntibot({ html, statusCode: 200 })
    t.is(result.provider, 'recaptcha', html)
    t.is(result.detection, 'html', html)
    t.is(result.technique, 'captcha', html)
  }
})

const CANONICAL_URL = RECAPTCHA_URL.slice(0, -1)
const RECAPTCHA_CANONICAL = `<link rel="canonical" href="${CANONICAL_URL}">`

test('recaptcha (the challenge page of Google with a script or a style before its base)', t => {
  for (const first of [
    '<script>var a = 1</script>',
    '<style>a > b {}</style>',
    '<noscript></noscript>'
  ]) {
    const html = `<!doctype html><html><head>${first}${RECAPTCHA_BASE}${RECAPTCHA_TITLE}${RECAPTCHA_CANONICAL}</head>`
    const result = isAntibot({ html, statusCode: 203 })
    t.is(result.provider, 'recaptcha', html)
    t.is(result.detection, 'html', html)
    t.is(result.technique, 'captcha', html)
  }
})

test('recaptcha (the canonical link of the challenge page in any spelling)', t => {
  for (const html of [
    `<link rel="canonical" href="${RECAPTCHA_URL}">`,
    `<link rel='canonical' href='${CANONICAL_URL}'>`,
    `<link rel=canonical href=${CANONICAL_URL}>`,
    `<link rel=canonical href=${CANONICAL_URL} >`,
    `<LINK REL="CANONICAL" HREF="${CANONICAL_URL}"/>`,
    `<link\n  rel = "canonical"\n  href = "${CANONICAL_URL}">`,
    `<link/rel="canonical"/href="${CANONICAL_URL}">`,
    `<link href="${CANONICAL_URL}" rel="canonical">`,
    `<link href="${CANONICAL_URL}" rel=canonical>`,
    `<link rel="canonical alternate" href="${CANONICAL_URL}">`,
    `<link data-a="b > c" data-d='e > f' rel="canonical" href="${CANONICAL_URL}">`,
    `<link rel="canonical" data-a="b > c" data-d='e > f' href="${CANONICAL_URL}">`,
    `<link ${'a'.repeat(190)} rel="canonical" href="${CANONICAL_URL}">`,
    `<scripts>${RECAPTCHA_CANONICAL}</script>`
  ]) {
    const result = isAntibot({ html, statusCode: 200 })
    t.is(result.provider, 'recaptcha', html)
    t.is(result.detection, 'html', html)
    t.is(result.technique, 'captcha', html)
  }
})

const RAW_TEXT_ELEMENTS = [
  'script',
  'style',
  'noscript',
  'textarea',
  'title',
  'xmp',
  'iframe',
  'noembed',
  'noframes'
]

test('recaptcha (the canonical link of the challenge page after other markup)', t => {
  for (const before of [
    '\uFEFF<?xml version="1.0"?><!doctype html>text',
    '<!-- a > b -->',
    '<!-->',
    '<!--->',
    '<!-- a --!>',
    '1 < 2 <',
    '<div title="\'>" data-a=\'">\'></div>',
    `<p ${'a'.repeat(190)}></p>`,
    '<br>'.repeat(1000),
    ...RAW_TEXT_ELEMENTS.flatMap(name => [
      `<${name}>a < b "</${name}>`,
      `<${name} data-a>'</${name} >`,
      `<${name}/>'</${name}/>`
    ]),
    '<scripts>',
    '<templates>'
  ]) {
    const html = `${before}${RECAPTCHA_CANONICAL}`
    t.is(isAntibot({ html, statusCode: 200 }).provider, 'recaptcha', html)
  }
})

test('recaptcha (a page with another canonical, or that quotes this one, is not the challenge)', t => {
  for (const html of [
    `<link rel="canonical" href="${RECAPTCHA_URL}docs">`,
    `<link rel="canonical" href="${CANONICAL_URL}?a=b">`,
    `<link rel="canonical" href="${CANONICAL_URL.replace('https', 'http')}">`,
    `<link rel="canonical" href="${CANONICAL_URL.replace('www.', '')}">`,
    `<link rel="canonical" href="${CANONICAL_URL.replace('www.', 'www-')}">`,
    `<link rel="canonical" href="${CANONICAL_URL.replace('.com', '-com')}">`,
    `<link rel="canonical" href="https://www.google.com/recaptcha/"><p>${RECAPTCHA_URL}</p>`,
    `<link rel="canonical" data-href="${CANONICAL_URL}">`,
    `<link data-rel="canonical" href="${CANONICAL_URL}">`,
    `<link rel="canonicals" href="${CANONICAL_URL}">`,
    `<link href="${CANONICAL_URL}" rel=canonical/>`,
    `<link title=' rel=canonical ' href="${CANONICAL_URL}">`,
    `<link rel="canonical" title=' href=${CANONICAL_URL} '>`,
    `<links rel="canonical" href="${CANONICAL_URL}">`,
    `<link rel="alternate" href="${RECAPTCHA_URL}">`,
    `<link rel="canonical" href="https://example.com/?u=${RECAPTCHA_URL}">`,
    `<pre>${RECAPTCHA_CANONICAL.replace('<', '&lt;')}</pre>`,
    `<script>const page = ${JSON.stringify(RECAPTCHA_CANONICAL)}</script>`,
    `<!-- ${RECAPTCHA_CANONICAL} -->`,
    `<!-- ${RECAPTCHA_CANONICAL}`,
    `<!-- > ${RECAPTCHA_CANONICAL}`,
    `<div data-sample='${RECAPTCHA_CANONICAL}'></div>`,
    `<div data-sample='> ${RECAPTCHA_CANONICAL}'></div>`,
    `<meta content='${RECAPTCHA_CANONICAL}'>`,
    `<template>${RECAPTCHA_CANONICAL}</template>`,
    `<template><template></template>${RECAPTCHA_CANONICAL}</template>`,
    `<template data-a>${RECAPTCHA_CANONICAL}</template>`,
    `<template/>${RECAPTCHA_CANONICAL}</template>`,
    `<plaintext>${RECAPTCHA_CANONICAL}`,
    `<style></script>${RECAPTCHA_CANONICAL}</style>`,
    ...RAW_TEXT_ELEMENTS.flatMap(name => [
      `<${name}>${RECAPTCHA_CANONICAL}</${name}>`,
      `<${name}></${name}s>${RECAPTCHA_CANONICAL}</${name}>`,
      `<${name}>${RECAPTCHA_CANONICAL}`
    ])
  ]) {
    t.is(isAntibot({ html, statusCode: 200 }).detected, false, html)
  }
})

test('recaptcha (a page about the challenge page is not one)', t => {
  for (const html of [
    `${RECAPTCHA_TITLE}<a href="${RECAPTCHA_URL}">docs</a>`,
    `<base href="${RECAPTCHA_URL}docs">`,
    `<base data-href="${RECAPTCHA_URL}">`,
    `<basefont href="${RECAPTCHA_URL}">`,
    `<base href="${RECAPTCHA_URL.replace('www.', '')}">`,
    `<base title=' href=${RECAPTCHA_URL} '>`,
    `<div data-sample='${RECAPTCHA_BASE}'></div>`,
    `<!-- ${RECAPTCHA_BASE} -->`,
    `<head><meta content='${RECAPTCHA_BASE}'>`,
    `<metadata>${RECAPTCHA_BASE}`,
    `<head><meta charset="utf-8"><script>const sample = '${RECAPTCHA_BASE}'</script>`,
    `<body><pre>${RECAPTCHA_BASE}</pre>`
  ]) {
    t.is(isAntibot({ html, statusCode: 200 }).detected, false, html)
  }
})

const ALIBABA_BLOCK_MESSAGE =
  "Sorry, your request has been blocked as it may cause potential threats to the server's security."
const ALIBABA_BLOCK_PAGE = `<!doctypehtml><html lang="zh-cn"><meta charset="utf-8"><meta name="data-spm"content="a3c0e"><title>405</title><style>.message{background:url(https://errors.aliyun.com/images/TB1TpamHpXXXXaJXXXXeB7nYVXX-104-162.png)}</style><body data-spm="7663354"><div id="block_message"></div><script>var en_tips={block_message:"${ALIBABA_BLOCK_MESSAGE}",block_url_tips:"Current URL: "}</script><textarea id="renderData" style="display:none">{"traceid":"089376d917988737959881474eb7ed","lang":"cn"}</textarea>`
const ALIBABA_HEADERS = {
  server: 'Tengine',
  'set-cookie': 'acw_tc=089376d9;path=/;HttpOnly;Max-Age=1800'
}

test('alibaba-waf (the block page)', t => {
  const rendered = ALIBABA_BLOCK_PAGE.replace(
    '<div id="block_message"></div>',
    `<div id="block_message">${ALIBABA_BLOCK_MESSAGE}</div>`
  )
  const withAppealLink = `${ALIBABA_BLOCK_PAGE}<a href="https://waf.oceanbase.com/appeal/76b20f41">如系误封，点此申诉</a>`

  for (const html of [ALIBABA_BLOCK_PAGE, rendered, withAppealLink]) {
    for (const headers of [ALIBABA_HEADERS, {}]) {
      const result = isAntibot({ html, headers, statusCode: 405 })
      t.is(result.detected, true)
      t.is(result.provider, 'alibaba-waf')
      t.is(result.detection, 'html')
      t.is(result.technique, 'waf')
    }
  }
})

test('alibaba-waf (a page that is not the block page)', t => {
  for (const input of [
    { statusCode: 200, html: '<title>Home</title>' },
    { statusCode: 200, html: ALIBABA_BLOCK_PAGE },
    { statusCode: 404, html: ALIBABA_BLOCK_PAGE },
    { statusCode: 405, html: '<title>405</title>' },
    { statusCode: 405, html: '' },
    {
      statusCode: 405,
      html: '<html><head><title>405 Not Allowed</title></head><body><center><h1>405 Not Allowed</h1></center><hr><center>tengine</center></body></html>'
    },
    {
      statusCode: 405,
      html: '<title>405</title><p>Your request has been blocked.</p>'
    }
  ]) {
    t.is(
      isAntibot({ ...input, headers: ALIBABA_HEADERS }).detected,
      false,
      `${input.statusCode} ${input.html.slice(0, 90)}`
    )
  }
})

test('every provider is a member of the ProviderName type', t => {
  const types = readFileSync(path.join(__dirname, '../src/index.d.ts'), 'utf8')
  const [, union] = types.match(/type ProviderName =\n((?: +\| '.+'\n)+)/)
  const members = Array.from(union.matchAll(/'(.+)'/g), ([, name]) => name)

  t.deepEqual(members.sort(), providers.map(({ name }) => name).sort())
})
