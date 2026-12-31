'use strict'

const test = require('ava')

const isAntibot = require('../src')
const { providers } = require('../src/providers.json')
const {
  cpuMilliseconds,
  LINEAR_SCAN_BUDGET_MS,
  testReportingEachResult
} = require('./util')

const HUGE_SIZE = 32 * 1024 * 1024
const LINEAR_SCAN_SIZE = 20 * 1024 * 1024

const fill = unit => unit.repeat(Math.ceil(HUGE_SIZE / unit.length))

const MYRA_CHALLENGE_SRC = '/x-myracloud-73890d4b0f9c46e5feec832967babf01/'

const detectMyra = isAntibot.createDetector({
  providers: providers.filter(({ name }) => name === 'myra')
})

for (const [shape, unfinished] of [
  ['a tag name', () => `<script ${fill('a')}`],
  ['spaces', () => `<script ${fill(' ')}`],
  ['line breaks', () => `<script ${fill('\n')}`],
  ['quotes', () => `<script ${fill('"')}`],
  ['angle brackets', () => `<script ${fill('<')}`],
  ['bare attributes', () => `<script ${fill('a ')}`],
  ['quoted attributes', () => `<script ${fill('a="b" ')}`],
  ['a quoted value', () => `<script a="${fill('a')}`],
  ['a quoted value of markup', () => `<script a="${fill('<a')}`],
  ['an unquoted value', () => `<script a=${fill('a')} `],
  ['a quoted src', () => `<script src="${fill('a')}`],
  ['an unquoted src', () => `<script src=${fill('a')}`],
  ['an unquoted src of angle brackets', () => `<script src=${fill('<')}`],
  [
    'values full of angle brackets',
    () => `<script ${fill(`a="${'<'.repeat(1000)}" `)}`
  ],
  ['unclosed tags', () => fill('<script a="x" c="')],
  ['tags with a src', () => fill('<script src=x')]
]) {
  testReportingEachResult(
    `myra (32 MiB of ${shape} does not overflow the challenge regex)`,
    t => {
      t.is(detectMyra({ html: unfinished() }).detected, false)
    }
  )
}

for (const [shape, page] of [
  [
    'after a huge script',
    () =>
      `<script>${fill(
        'a'
      )}</script><script src="${MYRA_CHALLENGE_SRC}"></script>`
  ],
  [
    'after a huge attribute',
    () => `<script data-a="${fill('a')}" src="${MYRA_CHALLENGE_SRC}"></script>`
  ],
  [
    'ending a huge quoted src',
    () => `<script src="${fill('a')}${MYRA_CHALLENGE_SRC}"></script>`
  ],
  [
    'ending a huge unquoted src',
    () => `<script src=${fill('a')}${MYRA_CHALLENGE_SRC}></script>`
  ],
  [
    'after a huge run of spaces',
    () => `<script ${fill(' ')}src="${MYRA_CHALLENGE_SRC}"></script>`
  ]
]) {
  testReportingEachResult(`myra (the challenge src ${shape} is found)`, t => {
    t.is(isAntibot({ html: page() }).provider, 'myra')
  })
}

testReportingEachResult(
  'myra (a script tag with 200 attributes still matches)',
  t => {
    const attributes = Array.from(
      { length: 200 },
      (_, index) => `\n    data-${index}="<b>${index}</b>"`
    ).join('')
    const html = `<script${attributes}\n    src="${MYRA_CHALLENGE_SRC}"></script>`
    t.is(isAntibot({ html }).provider, 'myra')
  }
)

testReportingEachResult(
  'myra (a value with 1000 < still matches, 1001 does not)',
  t => {
    const page = count =>
      `<script data-a="${'<'.repeat(count)}" src="${MYRA_CHALLENGE_SRC}">`
    t.is(isAntibot({ html: page(1000) }).provider, 'myra')
    t.false(isAntibot({ html: page(1001) }).detected)
  }
)

const detectF5 = isAntibot.createDetector({
  providers: providers.filter(({ name }) => name === 'f5')
})

testReportingEachResult(
  'f5 (20 MiB without a support ID are scanned in under a second)',
  t => {
    const html = `<script ${' '.repeat(LINEAR_SCAN_SIZE)}`
    const start = cpuMilliseconds()
    t.false(detectF5({ html }).detected)
    t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS)
  }
)

const AKAMAI_TITLE = '<html><head><title>Access Denied</title></head>Reference'

const AKAMAI_H1 =
  "<h1>Access Denied</h1>You don't have permission to access this page.<p>Reference"

const AKAMAI_BODY = `<body>${AKAMAI_H1}`

const REJECTION_UP_TO_SUPPORT_ID =
  'The requested URL was rejected. Please consult with your administrator.<br><br>Your support ID is: '

const SGCAPTCHA_VALUE = '="/.well-known/sgcaptcha/"'

const HTML_AND_URL_REGEXES = providers.flatMap(({ name, detections }) =>
  detections
    .filter(({ type }) => type === 'html' || type === 'url')
    .flatMap(({ rules, statusCodes }) =>
      rules
        .filter(({ regex }) => regex)
        .map(({ regex, flags }) => [
          name,
          new RegExp(regex, flags ?? 'i'),
          statusCodes
        ])
    )
)

for (const [shape, unfinished] of [
  ['an open comment', () => `<!--${fill('-')}`],
  ['closed comments', () => fill('<!--a-->')],
  ['open quoted attributes', () => `<script ${fill('a="')}`],
  ['spaces in a script tag', () => `<script ${fill(' ')}`],
  ['a script src', () => `<script src="//${fill('a')}`],
  ['slashes in a script value', () => `<script a=${fill('b/')}`],
  ['html attributes', () => `<html ${fill('a ')}`],
  ['a meta content', () => `<meta content='${fill('a')}`],
  ['a title', () => `<title>${fill('a')}`],
  ['a style full of <', () => `<body><style>${fill('<a')}`],
  ['spaces after an akamai title', () => `${AKAMAI_TITLE}${fill(' ')}`],
  ['spaces after an akamai body', () => `${AKAMAI_BODY}${fill(' ')}`],
  ['empty styles opening a body', () => `<body>${fill('<style></style>')}`],
  [
    'spaces before a support ID',
    () => `<title>Request Rejected</title> support ID:${fill(' ')}`
  ],
  ['a member chain', () => `${fill('top.')}location${SGCAPTCHA_VALUE}`],
  [
    'spaces before an assignment',
    () => `location${fill(' ')}${SGCAPTCHA_VALUE}`
  ],
  [
    'block comments before an assignment',
    () => `location${fill('/**/')}${SGCAPTCHA_VALUE}`
  ],
  [
    'line comments before an assignment',
    () => `location${fill('//\n')}${SGCAPTCHA_VALUE}`
  ],
  [
    'spaces after a member dot',
    () => `x.${fill(' ')}location${SGCAPTCHA_VALUE}`
  ],
  ['a hex id', () => `_Incapsula_Resource?a=${fill('a')}`],
  ['a reference hex group', () => `${AKAMAI_TITLE}#18.${fill('a')}`],
  ['a reference timestamp', () => `${AKAMAI_BODY}#18.abcdef.${fill('1')}`],
  ['a support ID', () => `<body>${REJECTION_UP_TO_SUPPORT_ID}${fill('1')}`],
  [
    'a reference suffix',
    () => `${AKAMAI_TITLE}#18.abcdef.1633024855.${fill('a')}`
  ]
]) {
  testReportingEachResult(
    `no html or url regex throws on 32 MiB of ${shape}`,
    t => {
      const html = unfinished()
      for (const [name, regex] of HTML_AND_URL_REGEXES) {
        t.notThrows(() => regex.test(html), name)
      }
    }
  )
}

const detectsOnAnyStatus = (provider, html) =>
  HTML_AND_URL_REGEXES.some(
    ([name, regex, statusCodes]) =>
      name === provider && !statusCodes && regex.test(html)
  )

const REFERENCE_ID = '#18.abcdef.1633024855.1a2b'
const REQUEST_REJECTED = `${REJECTION_UP_TO_SUPPORT_ID}12345678`
for (const [shape, provider, max, page] of [
  [
    'attributes before a src',
    'myra',
    500,
    n => `<script${' a'.repeat(n)} src="${MYRA_CHALLENGE_SRC}">`
  ],
  [
    '< in a single quoted value',
    'myra',
    1000,
    n => `<script a='${'<'.repeat(n)}' src="${MYRA_CHALLENGE_SRC}">`
  ],
  [
    '< in an unquoted value',
    'myra',
    1000,
    n => `<script a=x${'<'.repeat(n)} src="${MYRA_CHALLENGE_SRC}">`
  ],
  [
    '< in an unquoted src',
    'myra',
    1000,
    n => `<script src=x${'<'.repeat(n)}${MYRA_CHALLENGE_SRC}>`
  ],
  [
    'entities after an akamai title',
    'akamai',
    20,
    n => `${AKAMAI_TITLE} ${'&#32; '.repeat(n)}${REFERENCE_ID}`
  ],
  [
    'entities after an akamai body',
    'akamai',
    20,
    n => `${AKAMAI_BODY} ${'&#32; '.repeat(n)}${REFERENCE_ID}`
  ],
  [
    'styles before an akamai heading',
    'akamai',
    20,
    n => `<body>${'<style></style> '.repeat(n)}${AKAMAI_H1}${REFERENCE_ID}`
  ],
  [
    'entities before a numeric support ID',
    'f5',
    20,
    n =>
      `<title>Request Rejected</title> support ID: ${'&nbsp; '.repeat(
        n
      )}12345678`
  ],
  [
    'entities before a UUID support ID',
    'f5',
    20,
    n =>
      `<title>Request Rejected</title> support ID is ${'&nbsp; '.repeat(
        n
      )}abcdef12-1234-1234-1234-123456789012`
  ],
  [
    'styles before a rejection',
    'f5',
    20,
    n => `<body>${'<style></style>'.repeat(n)}${REQUEST_REJECTED}`
  ],
  [
    'angle brackets in style attributes',
    'f5',
    1000,
    n =>
      `<title>Request Rejected</title><style x="${'<'.repeat(
        n
      )}">b{}</style>Support ID: 12345678`
  ],
  [
    'window members before location',
    'siteground',
    10,
    n => `${'window.'.repeat(n)}location${SGCAPTCHA_VALUE}`
  ]
]) {
  testReportingEachResult(
    `${provider} (${max} ${shape} match, one more does not)`,
    t => {
      t.true(detectsOnAnyStatus(provider, page(max)))
      t.false(detectsOnAnyStatus(provider, page(max + 1)))
    }
  )
}

testReportingEachResult(
  'myra (the 1001st segment before a src does not match)',
  t => {
    const page = tail =>
      `<script${' a'.repeat(500)}${tail} src="${MYRA_CHALLENGE_SRC}">`
    t.true(detectsOnAnyStatus('myra', page('')))
    t.false(detectsOnAnyStatus('myra', page('<')))
  }
)

const MAX_SCRIPT_COMMENTS = 20

const URL_STRING = '"/.well-known/sgcaptcha/"'

for (const tokens of [
  ['window', '.', 'location', '.', 'href', '=', URL_STRING],
  ['self', '.', 'location', '=', URL_STRING],
  ['location', '=', URL_STRING],
  ['location', '.', 'replace', '(', URL_STRING],
  ['sgsubmit_url', '=', URL_STRING]
]) {
  testReportingEachResult(
    `siteground (${MAX_SCRIPT_COMMENTS} comments fit between any two tokens of ${tokens.join(
      ''
    )})`,
    t => {
      for (const comment of [' /* c */ ', ' // c\n ']) {
        for (let gap = 1; gap < tokens.length; gap++) {
          const hidesTheMemberDot =
            tokens[gap - 1] === '.' && tokens[gap] === 'location'
          const statement = count =>
            [
              ...tokens.slice(0, gap),
              comment.repeat(count),
              ...tokens.slice(gap)
            ].join('')
          t.true(
            detectsOnAnyStatus('siteground', statement(MAX_SCRIPT_COMMENTS)),
            statement(1)
          )
          t.is(
            detectsOnAnyStatus(
              'siteground',
              statement(MAX_SCRIPT_COMMENTS + 1)
            ),
            hidesTheMemberDot,
            statement(1)
          )
        }
      }
    }
  )
}

for (const member of ['location', 'sgsubmit_url']) {
  testReportingEachResult(
    `siteground (a member named ${member} is excluded across ${MAX_SCRIPT_COMMENTS} comments)`,
    t => {
      const assignment = count =>
        `x.${'/* c */'.repeat(count)}${member}=${URL_STRING}`
      t.false(detectsOnAnyStatus('siteground', assignment(MAX_SCRIPT_COMMENTS)))
      t.true(
        detectsOnAnyStatus('siteground', assignment(MAX_SCRIPT_COMMENTS + 1))
      )
    }
  )
}

testReportingEachResult(
  'siteground (a comment naming a redirect token does not unhide a member)',
  t => {
    for (const member of ['location', 'sgsubmit_url']) {
      for (const comment of ['/* location */', '// window\n']) {
        t.false(
          detectsOnAnyStatus(
            'siteground',
            `x.${comment}${member}=${URL_STRING}`
          )
        )
      }
    }
  }
)

testReportingEachResult(
  'siteground (a comment between redirect tokens cannot name a redirect word)',
  t => {
    const statements = comment => [
      `location.replace ${comment} (${URL_STRING}`,
      `sgsubmit_url ${comment} =${URL_STRING}`
    ]
    for (const word of ['href', 'replace', 'assign', 'note']) {
      for (const source of statements(`/* ${word} */`)) {
        t.true(detectsOnAnyStatus('siteground', source), source)
      }
    }
    for (const word of [
      'window',
      'self',
      'top',
      'parent',
      'globalThis',
      'document',
      'location',
      'sgsubmit_url'
    ]) {
      for (const comment of [`/* ${word} */`, `// ${word} x\n`]) {
        for (const source of statements(comment)) {
          t.false(detectsOnAnyStatus('siteground', source), source)
        }
      }
    }
  }
)

testReportingEachResult(
  'f5 (style attributes stop at a second rejection title)',
  t => {
    const title = '<title>Request Rejected'
    const html = `${title}</title><style x="${title}">b{}</style>Support ID: 12345678`
    t.false(detectsOnAnyStatus('f5', html))
  }
)

testReportingEachResult(
  'siteground (a < inside an attribute does not end the tag)',
  t => {
    const attributes = 'x=a<b alt="<b" title=\'<b\' y=c<d'
    for (const html of [
      `<input ${attributes} type=image ${attributes} src=/.well-known/captcha>`,
      '<img srcset="a<b.png 1x, /.well-known/captcha 2x">',
      '<img srcset="s.png 1x, /.well-known/captcha 2x">',
      `<meta ${attributes} http-equiv=refresh ${attributes} content="0;/.well-known/sgcaptcha/">`
    ]) {
      t.true(detectsOnAnyStatus('siteground', html), html)
    }
  }
)

testReportingEachResult(
  'instagram (meta tags that each walk to the same far end stay linear)',
  t => {
    const html = `<title>Instagram</title>${'="<meta " '.repeat(40000)}>`
    const url = 'https://www.instagram.com/p/Dg7MHNGGFCW/'
    const start = cpuMilliseconds()
    t.true(isAntibot({ url, html, statusCode: 200 }).detected)
    t.true(cpuMilliseconds() - start < LINEAR_SCAN_BUDGET_MS)
  }
)

testReportingEachResult(
  'f5 (a style tag with long attributes before the support ID)',
  t => {
    const style = `<style nonce="${
      'a<'.repeat(1000) + 'a'.repeat(5000)
    }">b{}</style>`
    t.true(
      detectsOnAnyStatus(
        'f5',
        `<title>Request Rejected</title>${style}Support ID: 12345678`
      )
    )
  }
)

for (const [shape, provider, min, page] of [
  [
    'akamai title reference hex group',
    'akamai',
    6,
    n => `${AKAMAI_TITLE}#18.${'a'.repeat(n)}.1633024855.1a2b`
  ],
  [
    'akamai title reference timestamp',
    'akamai',
    9,
    n => `${AKAMAI_TITLE}#18.abcdef.${'1'.repeat(n)}.1a2b`
  ],
  [
    'akamai title reference suffix',
    'akamai',
    4,
    n => `${AKAMAI_TITLE}#18.abcdef.1633024855.${'a'.repeat(n)}`
  ],
  [
    'akamai body reference hex group',
    'akamai',
    6,
    n => `${AKAMAI_BODY}#18.${'a'.repeat(n)}.1633024855.1a2b`
  ],
  [
    'akamai body reference timestamp',
    'akamai',
    9,
    n => `${AKAMAI_BODY}#18.abcdef.${'1'.repeat(n)}.1a2b`
  ],
  [
    'akamai body reference suffix',
    'akamai',
    4,
    n => `${AKAMAI_BODY}#18.abcdef.1633024855.${'a'.repeat(n)}`
  ],
  [
    'f5 support ID',
    'f5',
    8,
    n => `<body>${REJECTION_UP_TO_SUPPORT_ID}${'1'.repeat(n)}`
  ],
  [
    'imperva first resource id',
    'imperva',
    8,
    n => `_Incapsula_Resource?a=${'a'.repeat(n)},12345678`
  ],
  [
    'imperva second resource id',
    'imperva',
    8,
    n => `_Incapsula_Resource?a=12345678,${'a'.repeat(n)}`
  ]
]) {
  testReportingEachResult(
    `${provider} (the ${shape} needs ${min} characters and may be longer)`,
    t => {
      t.false(detectsOnAnyStatus(provider, page(min - 1)))
      t.true(detectsOnAnyStatus(provider, page(min)))
      t.true(detectsOnAnyStatus(provider, page(min * 3)))
    }
  )
}

const UNBOUNDED_QUANTIFIER = /^(?:[*+]|\{\d+,\})/
const OPEN_COUNT = /^\{\d+,\}/

const overflowingQuantifiers = source => {
  const found = []
  for (let index = 0; index < source.length; index++) {
    const rest = source.slice(index)
    const skipped = /^(?:\\.|\[(?:\\.|[^\\\]])*\])/.exec(rest)
    if (skipped) {
      index += skipped[0].length - 1
      continue
    }
    const repeatsGroup =
      source[index] === ')' && UNBOUNDED_QUANTIFIER.test(rest.slice(1))
    if (repeatsGroup || OPEN_COUNT.test(rest)) {
      found.push(source.slice(Math.max(0, index - 30), index + 10))
    }
  }
  return found
}

const ALL_REGEX_SOURCES = providers
  .flatMap(({ detections }) => detections)
  .flatMap(({ rules }) => rules)
  .map(({ regex, headerNamePattern }) => regex ?? headerNamePattern)
  .filter(Boolean)

test('a repeated group or an open count is reported', t => {
  for (const source of [
    '(?:ab)*',
    '(ab)+',
    '(?:ab){2,}',
    'a{4,}',
    '[0-9]{8,}',
    '(?:a)*?',
    '[)](?:a)+'
  ]) {
    t.true(overflowingQuantifiers(source).length > 0, source)
  }
})

test('a bounded repetition or a repeated character is not reported', t => {
  for (const source of [
    'a*b+',
    '[ab]*',
    '(?:ab){0,20}',
    '(?:ab)?',
    'a{8}',
    '\\)*',
    '[)*]',
    '[\\]a{2,}]',
    'a\\{2,}'
  ]) {
    t.deepEqual(overflowingQuantifiers(source), [], source)
  }
})

test('no provider regex repeats a group or an open count without a limit', t => {
  t.true(ALL_REGEX_SOURCES.length > 50)
  t.deepEqual(ALL_REGEX_SOURCES.flatMap(overflowingQuantifiers), [])
})

test('recaptcha (a page that never names the challenge page is not walked)', t => {
  const RUNS = 200
  const MIN_SPEEDUP = 5
  const { regex } = providers
    .find(({ name }) => name === 'recaptcha')
    .detections.flatMap(({ rules }) => rules)
    .find(({ regex }) => regex?.includes('canonical'))
  const canonicalLink = new RegExp(regex, 'i')
  const cpuTimeOn = html => {
    const start = cpuMilliseconds()
    for (let run = 0; run < RUNS; run++) canonicalLink.test(html)
    return cpuMilliseconds() - start
  }
  const page = '<link rel="stylesheet" href="/a.css">'.repeat(1000)
  const walked = cpuTimeOn(`${page}google.com/recaptcha/challengepage`)
  const skipped = cpuTimeOn(page)
  t.true(skipped * MIN_SPEEDUP < walked, `${skipped}ms against ${walked}ms`)
})
