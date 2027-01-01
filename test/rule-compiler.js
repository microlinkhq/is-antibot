'use strict'

const test = require('ava')

const { createDetector } = require('../src')

test('supports header operators', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'test',
        detections: [
          {
            type: 'headers',
            rules: [
              { header: 'x-equals', equals: 'yes' },
              { header: 'x-prefix', startsWith: 'Error' },
              { header: 'x-exists', exists: true },
              { header: 'x-one-of', oneOf: ['a', 'b'] },
              { header: 'x-except', exists: true, except: 'protected' },
              { headerNamePattern: '^x-[a-z0-9]{8}-[abcdfz]$', flags: 'i' }
            ]
          }
        ]
      }
    ]
  })

  t.is(detect({ headers: { 'x-equals': 'yes' } }).provider, 'test')
  t.is(detect({ headers: { 'x-prefix': 'Error from edge' } }).provider, 'test')
  t.is(detect({ headers: { 'x-exists': '1' } }).provider, 'test')
  t.is(detect({ headers: { 'x-one-of': 'b' } }).provider, 'test')
  t.is(detect({ headers: { 'X-One-Of': 'b' } }).provider, 'test')
  const canonical = createDetector({
    providers: [
      {
        name: 'test',
        detections: [
          {
            type: 'headers',
            rules: [{ header: 'X-One-Of', oneOf: ['b'] }]
          }
        ]
      }
    ]
  })
  t.is(canonical({ headers: { 'x-one-of': 'b' } }).provider, 'test')
  t.is(detect({ headers: { 'x-except': 'challenge' } }).provider, 'test')
  t.is(detect({ headers: { 'x-except': 'PROTECTED' } }).detected, false)
  t.is(detect({ headers: { 'x-abc12345-a': '1' } }).provider, 'test')
})

test('matches a header value against a regex', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'test',
        detections: [
          {
            type: 'headers',
            rules: [{ header: 'X-Refresh', regex: '^\\d+;/challenge' }]
          }
        ]
      }
    ]
  })
  t.is(detect({ headers: { 'x-refresh': '0;/challenge' } }).provider, 'test')
  t.is(
    detect({ headers: { 'x-refresh': ['5', '0;/challenge'] } }).provider,
    'test'
  )
  t.is(
    detect({ headers: new Headers({ 'x-refresh': '0;/challenge' }) }).provider,
    'test'
  )
  t.is(detect({ headers: { 'x-refresh': '0;/CHALLENGE' } }).detected, false)
  t.is(detect({ headers: { 'x-refresh': 'go 0;/challenge' } }).detected, false)
  t.is(detect({ headers: { 'x-refresh': ['5', '10'] } }).detected, false)
  t.is(detect({ headers: { 'x-refresh': [] } }).detected, false)
  t.is(detect({ headers: new Headers() }).detected, false)
  t.is(detect({ headers: {} }).detected, false)
  const insensitive = createDetector({
    providers: [
      {
        name: 'test',
        detections: [
          {
            type: 'headers',
            rules: [{ header: 'x-refresh', regex: '/challenge', flags: 'i' }]
          }
        ]
      }
    ]
  })
  t.is(
    insensitive({ headers: { 'x-refresh': '0;/CHALLENGE' } }).provider,
    'test'
  )
  const absent = createDetector({
    providers: [
      {
        name: 'test',
        detections: [
          {
            type: 'headers',
            rules: [{ header: 'x-refresh', regex: '^(?:undefined|null)$' }]
          }
        ]
      }
    ]
  })
  t.is(absent({ headers: {} }).detected, false)
  t.is(absent({ headers: new Headers() }).detected, false)
  t.is(absent({ headers: { 'x-refresh': 'null' } }).provider, 'test')
  for (const flags of ['g', 'y']) {
    const stateful = createDetector({
      providers: [
        {
          name: 'test',
          detections: [
            {
              type: 'headers',
              rules: [{ header: 'x-refresh', regex: 'challenge', flags }]
            }
          ]
        }
      ]
    })
    for (const headers of [
      { 'x-refresh': 'challenge' },
      { 'x-refresh': 'challenge' },
      { 'x-refresh': ['challenge', 'challenge'] },
      { 'x-refresh': ['challenge', 'challenge'] }
    ]) {
      t.is(stateful({ headers }).provider, 'test', flags)
    }
  }
})

test('supports cookie, contains, regex, and status operators', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'cookies',
        detections: [{ type: 'cookies', rules: [{ cookie: 'token=' }] }]
      },
      {
        name: 'html-contains',
        detections: [
          { type: 'html', rules: [{ contains: 'challenge marker' }] }
        ]
      },
      {
        name: 'url-regex',
        detections: [
          { type: 'url', rules: [{ regex: 'example\\.com\\/X', flags: 'i' }] }
        ]
      },
      {
        name: 'status',
        detections: [{ type: 'status_code', rules: [{ status: 451 }] }]
      }
    ]
  })

  t.is(
    detect({ headers: { 'set-cookie': 'token=abc123; Path=/' } }).provider,
    'cookies'
  )
  t.is(detect({ html: 'CHALLENGE MARKER' }).provider, 'html-contains')
  t.is(detect({ url: 'https://example.com/x' }).provider, 'url-regex')
  t.is(detect({ statusCode: 451 }).provider, 'status')
  t.is(detect({ statusCode: 451 }).detection, 'statusCode')
})

test('statusCodes AND-gates detection', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'gated',
        detections: [
          {
            type: 'headers',
            statusCodes: [500],
            rules: [{ header: 'x-cache', startsWith: 'Error' }]
          }
        ]
      }
    ]
  })

  t.is(
    detect({
      headers: { 'x-cache': 'Error from cloudfront' },
      statusCode: 500
    }).provider,
    'gated'
  )
  t.is(
    detect({
      headers: { 'x-cache': 'Error from cloudfront' },
      statusCode: 200
    }).detected,
    false
  )
})

test('unlessHeaders vetoes a detection when any listed header is present', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'vetoed',
        detections: [
          {
            type: 'headers',
            statusCodes: [403],
            unlessHeaders: ['x-failure-reason', 'x-origin-denied'],
            rules: [{ header: 'server', oneOf: ['edge'] }]
          }
        ]
      }
    ]
  })

  t.is(
    detect({ headers: { server: 'edge' }, statusCode: 403 }).provider,
    'vetoed'
  )
  t.is(
    detect({
      headers: { server: 'edge', 'X-Failure-Reason': 'failure-expired' },
      statusCode: 403
    }).detected,
    false
  )
  t.is(
    detect({
      headers: { server: 'edge', 'x-origin-denied': '' },
      statusCode: 403
    }).detected,
    false
  )
})

test('unlessHeaders vetoes a detection by the value of a header', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'vetoed',
        detections: [
          {
            type: 'headers',
            unlessHeaders: [
              'x-failure-reason',
              { header: 'content-length', equals: '0' }
            ],
            rules: [{ header: 'server', equals: 'edge' }]
          }
        ]
      }
    ]
  })
  const detected = headers =>
    detect({ headers: { server: 'edge', ...headers } }).detected

  t.true(detected({}))
  t.true(detected({ 'content-length': '10' }))
  t.false(detected({ 'Content-Length': '0' }))
  t.false(detected({ 'x-failure-reason': 'expired' }))
})

test('requiredHeaders gates a detection on every listed header', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'edge-only',
        detections: [
          {
            type: 'status_code',
            technique: 'waf',
            requiredHeaders: ['x-edge-id', 'x-edge-pop'],
            rules: [{ status: 403 }]
          }
        ]
      }
    ]
  })
  const detected = headers => detect({ headers, statusCode: 403 }).detected

  t.true(detected({ 'X-Edge-Id': '1', 'x-edge-pop': '' }))
  t.true(detected(new Headers({ 'x-edge-id': '1', 'x-edge-pop': 'mad' })))
  t.false(detected({ 'x-edge-id': '1' }))
  t.false(detected({ 'x-edge-pop': 'mad' }))
  t.false(detected(new Headers()))
})

test('unlessHeaders keeps a domain gate', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'vetoed',
        detections: [
          {
            type: 'headers',
            domain: 'example.com',
            unlessHeaders: ['x-failure-reason'],
            rules: [{ header: 'server', equals: 'edge' }]
          }
        ]
      }
    ]
  })

  t.is(
    detect({
      url: 'https://example.com/a',
      headers: { server: 'edge' }
    }).provider,
    'vetoed'
  )
  t.is(
    detect({
      url: 'https://other.test/a',
      headers: { server: 'edge' }
    }).detected,
    false
  )
  t.is(
    detect({
      url: 'https://example.com/a',
      headers: { server: 'edge', 'x-failure-reason': 'x' }
    }).detected,
    false
  )
})

test('unlessHeaders keeps a domainWithoutSuffix gate', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'vetoed',
        detections: [
          {
            type: 'headers',
            domainWithoutSuffix: 'amazon',
            unlessHeaders: ['x-failure-reason'],
            rules: [{ header: 'server', equals: 'edge' }]
          }
        ]
      }
    ]
  })

  t.is(
    detect({
      url: 'https://www.amazon.co.uk/a',
      headers: { server: 'edge' }
    }).provider,
    'vetoed'
  )
  t.is(
    detect({
      url: 'https://example.com/a',
      headers: { server: 'edge' }
    }).detected,
    false
  )
  t.is(
    detect({
      url: 'https://www.amazon.co.uk/a',
      headers: { server: 'edge', 'x-failure-reason': 'x' }
    }).detected,
    false
  )
})

test('unlessHtml vetoes a detection when the html holds any listed text', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'vetoed',
        detections: [
          {
            type: 'html',
            unlessHtml: ['"status":"ERROR"', 'Page gone'],
            rules: [{ contains: '<title>Shell</title>' }]
          }
        ]
      }
    ]
  })

  t.is(detect({ html: '<title>Shell</title>' }).provider, 'vetoed')
  t.is(
    detect({ html: '<title>Shell</title><script>{"status":"ERROR"}</script>' })
      .detected,
    false
  )
  t.is(detect({ html: '<title>Shell</title><p>Page gone</p>' }).detected, false)
  t.is(
    detect({ html: '<title>Shell</title><p>page gone</p>' }).provider,
    'vetoed'
  )
  t.is(detect({ html: '<p>Page gone</p>' }).detected, false)
})

test('unlessHtml vetoes a non-html detection too', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'vetoed',
        detections: [
          {
            type: 'status_code',
            unlessHtml: ['Not found'],
            rules: [{ status: 429 }]
          }
        ]
      }
    ]
  })

  t.is(detect({ statusCode: 429 }).provider, 'vetoed')
  t.is(detect({ statusCode: 429, html: '<h1>Not found</h1>' }).detected, false)
})

test('provider and detection order determines precedence', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'first-provider',
        detections: [
          { type: 'url', rules: [{ contains: 'overlap' }] },
          { type: 'html', rules: [{ contains: 'overlap' }] }
        ]
      },
      {
        name: 'second-provider',
        detections: [{ type: 'html', rules: [{ contains: 'overlap' }] }]
      }
    ]
  })

  const result = detect({
    url: 'https://example.com/overlap',
    html: '<p>overlap</p>'
  })

  t.is(result.provider, 'first-provider')
  t.is(result.detection, 'url')
  t.is(result.technique, null)
})

test('regex flags honors explicit empty string and defaults to i when omitted', t => {
  const explicitFlags = createDetector({
    providers: [
      {
        name: 'explicit',
        detections: [{ type: 'html', rules: [{ regex: 'abc', flags: '' }] }]
      }
    ]
  })

  t.is(explicitFlags({ html: 'ABC' }).detected, false)
  t.is(explicitFlags({ html: 'abc' }).provider, 'explicit')

  const defaultFlags = createDetector({
    providers: [
      {
        name: 'default',
        detections: [{ type: 'html', rules: [{ regex: 'abc' }] }]
      }
    ]
  })

  t.is(defaultFlags({ html: 'ABC' }).provider, 'default')
})

test('html contains matches the literal, including case and regex metacharacters', t => {
  const detect = createDetector({
    providers: [
      {
        name: 'literal',
        detections: [{ type: 'html', rules: [{ contains: 'A+B' }] }]
      }
    ]
  })

  t.is(detect({ html: 'prefix A+B suffix' }).provider, 'literal')
  t.is(detect({ html: 'prefix a+b suffix' }).provider, 'literal')
  t.false(detect({ html: 'prefix AB suffix' }).detected)
  t.false(detect({ html: 'prefix aXb suffix' }).detected)
})

test.serial(
  'html contains prefilter does not scan when no html literal is present',
  t => {
    const detect = createDetector({
      providers: [
        {
          name: 'markers',
          detections: [
            { type: 'html', rules: [{ contains: 'html-marker' }] },
            { type: 'url', rules: [{ contains: 'url-marker' }] }
          ]
        }
      ]
    })
    const html = 'a page that mentions url-marker only'
    const lowerHtml = html.toLowerCase()
    const original = String.prototype.indexOf
    let htmlScans = 0
    // eslint-disable-next-line no-extend-native
    String.prototype.indexOf = function (search, position) {
      if (String(this) === lowerHtml) htmlScans++
      return original.call(this, search, position)
    }
    let result
    try {
      result = detect({ html, url: 'https://example.com/nope' })
    } finally {
      // eslint-disable-next-line no-extend-native
      String.prototype.indexOf = original
    }

    // A url literal on the page must not count as an html literal. The screen
    // then skips indexOf. Deleting that skip, or folding url literals into it,
    // still returns no detection, so the scan count is the lock.
    t.false(result.detected)
    t.is(htmlScans, 0)
  }
)

test('document-wide html lookaheads match either order and scan forward', t => {
  const { providers } = require('../src/providers.json')
  const ruleFor = name => {
    const provider = providers.find(item => item.name === name)
    for (const detection of provider.detections) {
      for (const rule of detection.rules) {
        if (rule.regex && rule.regex.includes('[\\s\\S]*')) return rule
      }
    }
    return null
  }
  const cases = [
    {
      provider: 'perimeterx',
      yes: [
        'window._pxAppId <div id="px-captcha">',
        '<div id="px-captcha"></div> window._pxAppId',
        'WINDOW._PXAPPID PX-CAPTCHA',
        'window._pxAppId <title data-rh="true">Robot or human?</title>'
      ],
      no: ['window._pxAppId', 'px-captcha', '<title>Robot or human?</title>']
    },
    {
      provider: 'recaptcha',
      yes: [' id="captcha-form" g-recaptcha', 'g-recaptcha id="captcha-form"'],
      no: [
        ' id="captcha-form"',
        'g-recaptcha',
        'class="captcha-form" g-recaptcha'
      ]
    },
    {
      provider: 'hcaptcha',
      yes: [
        'h-captcha Verify you are human',
        'Verify you are a human <div class="h-captcha">'
      ],
      no: [
        'h-captcha',
        'Verify you are human',
        'h-captcha-response Verify you are human'
      ]
    },
    {
      provider: 'funcaptcha',
      yes: [
        'arkoselabs.com enforcement.js',
        'enforcement.js https://arkoselabs.com/v2'
      ],
      no: ['arkoselabs.com', 'Attention Required']
    },
    {
      provider: 'cloudflare-turnstile',
      yes: [
        'cf-turnstile <title>Just a moment</title>',
        '<title>Just a moment</title> cf-turnstile'
      ],
      no: [
        'cf-turnstile',
        '<title>Just a moment</title>',
        'cf-turnstile Just a moment'
      ]
    },
    {
      provider: 'friendly-captcha',
      yes: [
        'frc-captcha Please verify',
        'Please verify <div class="frc-captcha">'
      ],
      no: ['frc-captcha', 'Please verify']
    },
    {
      provider: 'qcloud-captcha',
      yes: [
        'TencentCaptcha tcaptcha_transform',
        'tcaptcha_transform TencentCaptcha',
        'turing.captcha 请点击按钮开始验证'
      ],
      no: ['TencentCaptcha', '请点击按钮开始验证']
    },
    {
      provider: 'fullstory-challenge',
      yes: [
        '_fs-ch- <title>Client Challenge</title>',
        '<title>Client Challenge</title> _fs-ch-',
        '_fs-ch- <title data-rh="true">Client Challenge</title>'
      ],
      no: ['_fs-ch-', '<title>Client Challenge</title>']
    }
  ]

  t.is(cases.length, 8)
  for (const item of cases) {
    const rule = ruleFor(item.provider)
    t.truthy(rule, item.provider)
    t.regex(rule.regex, /\[\\s\\S\]\*\?/)
    const pattern = new RegExp(rule.regex, rule.flags ?? '')
    for (const html of item.yes) {
      t.true(pattern.test(html), `${item.provider} ${html}`)
    }
    for (const html of item.no) {
      t.false(pattern.test(html), `${item.provider} ${html}`)
    }
  }
})

test('throws for invalid header rule shape', t => {
  const error = t.throws(() =>
    createDetector({
      providers: [
        {
          name: 'invalid-header-rule',
          detections: [{ type: 'headers', rules: [{ header: 'x-foo' }] }]
        }
      ]
    })
  )

  t.regex(error.message, /Invalid header rule shape/)
})

test('html literals start with at most 16 distinct characters so V8 keeps the fast scan of the prefilter regex', t => {
  const { providers } = require('../src/providers.json')
  const firstCharacters = new Set(
    providers
      .flatMap(provider => provider.detections)
      .filter(detection => detection.type === 'html')
      .flatMap(detection => detection.rules)
      .filter(rule => rule.contains !== undefined)
      .map(rule => rule.contains[0].toLowerCase())
  )
  t.true(firstCharacters.size <= 16, [...firstCharacters].sort().join(''))
})
