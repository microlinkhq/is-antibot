'use strict'

const test = require('ava')

const isAntibot = require('../src')
const { providers } = require('../src/providers.json')
const schema = require('../src/schema.json')
const { inputsFor, build } = require('./pattern-inputs')
const { cpuMilliseconds, testReportingEachResult } = require('./util')

const SCREEN_SIZE = 2 * 1024
const BUDGET_SIZES = [1, 16, 64, 256, 1024].map(kilobytes => kilobytes * 1024)
const BUDGET_MS_PER_16K = 5
const MIN_BUDGET_MS = 5
const SLOWEST_KEPT = 16
const RUNS_PER_SIZE = 3
const FIVE_MINUTES_MS = 5 * 60 * 1000
const HOPELESS_SCREEN_MS = 100

const timeOnce = (run, input, size) => {
  const text = build(input, size)
  text.indexOf('\u0000')
  const start = cpuMilliseconds()
  run(text)
  return cpuMilliseconds() - start
}

const slowestInputs = (run, inputs) => {
  let slowest = []
  for (const input of inputs) {
    const time = timeOnce(run, input, SCREEN_SIZE)
    if (slowest.length === SLOWEST_KEPT && time <= slowest.at(-1).time) continue
    slowest = [...slowest, { input, time }]
      .sort((a, b) => b.time - a.time)
      .slice(0, SLOWEST_KEPT)
    if (time > HOPELESS_SCREEN_MS) break
  }
  return slowest.map(({ input }) => input)
}

const budgetFor = size =>
  Math.max(MIN_BUDGET_MS, (BUDGET_MS_PER_16K * size) / (16 * 1024))

const exceedsBudget = (run, input, size) => {
  for (let attempt = 0; attempt < RUNS_PER_SIZE; attempt++) {
    if (timeOnce(run, input, size) <= budgetFor(size)) return false
  }
  return true
}

const overBudget = (run, inputs) => {
  const slowest = slowestInputs(run, inputs)
  for (const size of BUDGET_SIZES) {
    const input = slowest.find(input => exceedsBudget(run, input, size))
    if (input) return { size, ...input }
  }
}

const escapeRegExp = text => text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

const inputsForLiterals = literals =>
  inputsFor(literals.map(escapeRegExp).join(''), 'i')

const regexRunner = regex => text => {
  regex.lastIndex = 0
  return regex.test(text)
}

const flagsFor = (type, { flags }) => flags ?? (type === 'headers' ? '' : 'i')

const detections = providers.flatMap(provider =>
  provider.detections.map(detection => ({ ...detection, name: provider.name }))
)

const typedRules = detections.flatMap(
  ({ name, type, rules, unlessHeaders = [] }) => [
    ...rules.map(rule => ({ name, type, rule })),
    ...unlessHeaders.map(rule => ({ name, type: 'headers', rule }))
  ]
)

const regexSubjects = typedRules
  .map(typedRule => ({
    ...typedRule,
    source: typedRule.rule.regex ?? typedRule.rule.headerNamePattern
  }))
  .filter(({ source }) => source)
  .map(({ name, type, rule, source }) => ({
    title: `${name} ${type} ${source.slice(0, 80)} … ${source.slice(-40)}`,
    inputs: () => inputsFor(source, flagsFor(type, rule)),
    run: regexRunner(new RegExp(source, flagsFor(type, rule)))
  }))

const rulesOfType = wanted =>
  detections.filter(({ type }) => type === wanted).flatMap(({ rules }) => rules)

const containsOfType = type =>
  rulesOfType(type).flatMap(({ contains }) => contains ?? [])

const openGraphDetector = name =>
  isAntibot.createDetector({
    providers: [
      {
        name,
        detections: [
          {
            type: 'html',
            rules: [{ contains: 'shell-marker', unlessOpenGraph: true }]
          }
        ]
      }
    ]
  })

const detectOpenGraph = openGraphDetector('open-graph')
const detectInstagram = openGraphDetector('instagram')

const detectMetaRefresh = isAntibot.createDetector({
  providers: [
    {
      name: 'meta-refresh',
      detections: [
        { type: 'html', rules: [{ regex: 'shell-marker', metaRefresh: true }] }
      ]
    }
  ]
})

const detectScriptPath = isAntibot.createDetector({
  providers: [
    {
      name: 'script-path',
      detections: [{ type: 'html', rules: [{ scriptPath: '/shell-marker' }] }]
    }
  ]
})

const detectInlineScript = isAntibot.createDetector({
  providers: [
    {
      name: 'inline-script',
      detections: [
        {
          type: 'html',
          rules: [
            { regex: '^shell-marker', inlineScriptContains: 'shell-marker' }
          ]
        }
      ]
    }
  ]
})

const detectBlocked = input => isAntibot({ ...input, statusCode: 403 })

const setCookieSubject = {
  title: 'every provider on one set-cookie header',
  literals: [...rulesOfType('cookies').map(({ cookie }) => cookie), ', ', '; '],
  run: cookie => detectBlocked({ headers: { 'set-cookie': cookie } })
}

const detectorSubjects = [
  {
    title: 'the open graph reader',
    literals: ['shell-marker', '<meta ', 'property="og:title" ', 'content="'],
    run: html => detectOpenGraph({ html: `shell-marker${html}` })
  },
  {
    title: 'the script path reader',
    literals: [
      '<!--',
      '-->',
      '<script ',
      '</script',
      '<template>',
      'a="',
      "b='",
      'src="//',
      'src=/',
      '>'
    ],
    run: html => detectScriptPath({ html: `shell-marker${html}` })
  },
  {
    title: 'the inline script reader',
    literals: [
      '<!--',
      '-->',
      '<script',
      '</script',
      '<template>',
      'a="',
      "b='",
      '>'
    ],
    run: html => detectInlineScript({ html: `shell-marker${html}` })
  },
  {
    title: 'the meta refresh reader',
    literals: [
      '<!--',
      '-->',
      '<!x',
      '<script',
      '</script',
      '<template>',
      '<meta ',
      'a="',
      "b='",
      'content="0;url=',
      '>'
    ],
    run: html => detectMetaRefresh({ html: `http-equiv${html}` })
  },
  {
    title: 'the shell title reader',
    literals: ['login', '•', 'instagram'],
    run: title =>
      detectInstagram({
        html: `shell-marker<meta property="og:title" content="login${title}"><meta property="og:image" content="https://example.com/post.png">`
      })
  },
  {
    title: 'every provider on one page',
    literals: containsOfType('html'),
    run: html => detectBlocked({ html })
  },
  {
    title: 'every provider on one url',
    literals: ['https://', ...containsOfType('url')],
    run: url => detectBlocked({ url })
  },
  setCookieSubject
]

const testLinear = ({ title, literals, inputs, run }) =>
  testReportingEachResult(`linear time: ${title}`, t => {
    t.timeout(FIVE_MINUTES_MS)
    t.is(
      overBudget(run, inputs ? inputs() : inputsForLiterals(literals)),
      undefined
    )
  })

regexSubjects.forEach(testLinear)
detectorSubjects.forEach(testLinear)

const PATTERN_KEYS = new Set(
  Object.values(schema.$defs).flatMap(({ properties = {} }) =>
    Object.keys(properties).filter(key => properties[key].format === 'regex')
  )
)

const patternsIn = node =>
  Object.entries(node).flatMap(([key, value]) => {
    if (PATTERN_KEYS.has(key)) return value
    return value && typeof value === 'object' ? patternsIn(value) : []
  })

test('every pattern the schema allows is measured', t => {
  t.is(regexSubjects.length, patternsIn(providers).length)
})

test('the set-cookie input reaches the cookie rules', t => {
  const [{ cookie }] = rulesOfType('cookies')
  t.is(setCookieSubject.run(`${cookie}1`).detection, 'cookies')
})

test('patterns are measured with the flags the detector gives them', t => {
  t.is(flagsFor('headers', {}), '')
  t.is(flagsFor('html', {}), 'i')
  t.is(flagsFor('url', {}), 'i')
  t.is(flagsFor('html', { flags: '' }), '')
})

for (const source of [
  '<img src=\\s*\\s*x',
  '(?:<img|<source)\\b[^<>"]{0,100}srcset=\\s*(?:[^>"]*,)?x',
  '<title\\b[^>]*>\\s*x',
  '<section\\b[^>]*>\\s*x',
  '(?<=(?=<b\\b[^>"]{0,1000}(?:"[^"]{0,2000}"[^>"]{0,1000}){0,10}d=)<b[^>"]{0,1000}(?:"[^"]{0,2000}"[^>"]{0,1000}){0,10}c=)z',
  '^(?=[\\s\\S]*?px-marker)(?=[\\s\\S]*?<section\\b[^>]*>\\s*x)'
]) {
  testReportingEachResult(`the measurement rejects ${source}`, t => {
    const run = regexRunner(new RegExp(source, 'i'))
    t.timeout(FIVE_MINUTES_MS)
    t.not(overBudget(run, inputsFor(source, 'i')), undefined)
  })
}
