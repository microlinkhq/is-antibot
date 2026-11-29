'use strict'

const test = require('ava')

const isAntibot = require('../src')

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
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'cloudflare')
  t.is(result.detection, 'cookies')
  t.is(result.technique, 'cookie')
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
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'reblaze')
})

test('reblaze (rbzsessionid set-cookie)', t => {
  const headers = { 'set-cookie': 'rbzsessionid=xyz; path=/' }
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'reblaze')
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

test('douban (image cdn 418 without referer)', t => {
  const result = isAntibot({
    statusCode: 418,
    url: 'https://img1.doubanio.com/icon/ul1000001-30.jpg'
  })
  t.is(result.detected, true)
  t.is(result.provider, 'douban')
  t.is(result.detection, 'statusCode')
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

test('linkedin (status 999 ignored for non-linkedin url)', t => {
  const result = isAntibot({ statusCode: 999, url: 'https://example.com' })
  t.is(result.detected, false)
  t.is(result.provider, null)
})

test('linkedin (no antibot without status 999)', t => {
  const headers = {
    'x-li-fabric': 'prod-lor1',
    'set-cookie': 'other=value; Max-Age=5'
  }
  const result = isAntibot({ headers, statusCode: 200 })
  t.is(result.detected, false)
  t.is(result.provider, null)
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

test('youtube (empty title in html)', t => {
  const html =
    '<!DOCTYPE html><html><head><title> - YouTube</title></head><body><ytd-app disable-upgrade="true"></ytd-app></body></html>'
  const result = isAntibot({ html })
  t.is(result.detected, true)
  t.is(result.provider, 'youtube')
})

test('youtube (no antibot with normal title)', t => {
  const html =
    '<!DOCTYPE html><html><head><title>My Video - YouTube</title></head><body></body></html>'
  const result = isAntibot({ html })
  t.is(result.detected, false)
  t.is(result.provider, null)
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
  const result = isAntibot({ headers })
  t.is(result.detected, true)
  t.is(result.provider, 'fullstory-challenge')
  t.is(result.detection, 'cookies')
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

test('hostinger (challenge html on other host should not match)', t => {
  const result = isAntibot({
    url: 'https://example.com/',
    statusCode: 403,
    headers: { server: 'hcdn' },
    html: '<title>Checking your browser before accessing. Just a moment...</title><script src="/hcdn-cgi/jschallenge"></script>'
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
