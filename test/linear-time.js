'use strict'

const test = require('ava')

const isAntibot = require('../src')
const { providers } = require('../src/providers.json')
const schema = require('../src/schema.json')
const { cpuMilliseconds, testReportingEachResult } = require('./util')

const SCREEN_SIZES = [8 * 1024, 32 * 1024]
const GROWTH_SIZES = [32 * 1024, 64 * 1024, 128 * 1024]
const NOISE_FLOOR_MS = 1
const SUSPECT_SCREEN_GROWTH = 8
const MAX_DOUBLING_GROWTH = 3
const RUNS_PER_SIZE = 3

const REPEATED_FRAGMENTS = [
  '<title ',
  '<a ',
  '<script ',
  '<meta ',
  '<body ',
  '<style ',
  '<',
  '>',
  '<a="',
  '<!--',
  '/*',
  '&#32;',
  ' ',
  '\n',
  'a',
  '1',
  '"',
  "'",
  '=',
  '="',
  '/',
  '.',
  '-'
]
const TAILS = ['', '>']

const literalsOf = source => {
  const literals = new Set()
  let current = ''
  const end = () => {
    if (current.length > 1 || /[<>"'=]/.test(current)) literals.add(current)
    current = ''
  }
  const tokens =
    /\\(.)|\[(?:\\.|[^\]\\])*\]|\(\?(?:<?[=!]|:)|\{[\d,]+\}|[?*]|[()|^$.+]|([^])/g
  for (const [token, escaped, plain] of source.matchAll(tokens)) {
    if (plain) current += plain
    else if (escaped && !/[a-z\d]/i.test(escaped)) current += escaped
    else {
      if (/^[?*{]/.test(token)) current = current.slice(0, -1)
      end()
    }
  }
  end()
  return [...literals]
}

const repeatTo = (unit, size) =>
  unit.repeat(Math.ceil(size / unit.length)).slice(0, size)

const flatten = text => {
  text.indexOf('\u0000')
  return text
}

const inputsFor = literals => {
  const units = new Set(REPEATED_FRAGMENTS)
  literals.forEach((literal, index) => {
    const upToHere = literals.slice(0, index + 1)
    units
      .add(literal)
      .add(`${literal} `)
      .add(upToHere.join(''))
      .add(`${upToHere.join(' ')} `)
  })
  const markers = new Set([
    '',
    literals.join(' '),
    literals.slice(0, 1).join('')
  ])
  return [...markers].flatMap(marker =>
    [...units].flatMap(unit => TAILS.map(tail => ({ marker, unit, tail })))
  )
}

const timeOnce = (run, { marker, unit, tail }, size) => {
  const text = flatten(marker + repeatTo(unit, size) + tail)
  const start = cpuMilliseconds()
  run(text)
  return cpuMilliseconds() - start
}

const median = (run, input, size) =>
  Array.from({ length: RUNS_PER_SIZE }, () => timeOnce(run, input, size)).sort(
    (a, b) => a - b
  )[RUNS_PER_SIZE >> 1]

const looksSuperlinear = (run, input) => {
  const [small, large] = SCREEN_SIZES
  const largeTime = timeOnce(run, input, large)
  if (largeTime < NOISE_FLOOR_MS) return false
  return largeTime > SUSPECT_SCREEN_GROWTH * timeOnce(run, input, small)
}

const keepsGrowing = (run, input) => {
  let previous = median(run, input, GROWTH_SIZES[0])
  for (const size of GROWTH_SIZES.slice(1)) {
    const current = median(run, input, size)
    if (current < NOISE_FLOOR_MS) return false
    if (current <= MAX_DOUBLING_GROWTH * previous) return false
    previous = current
  }
  return true
}

const superlinearInput = (run, literals) =>
  inputsFor(literals).find(
    input => looksSuperlinear(run, input) && keepsGrowing(run, input)
  )

const regexRunner = regex => text => {
  regex.lastIndex = 0
  return regex.test(text)
}

const flagsFor = (type, { flags }) => flags ?? (type === 'headers' ? '' : 'i')

const detections = providers.flatMap(provider =>
  provider.detections.map(detection => ({ ...detection, name: provider.name }))
)

const regexSubjects = detections.flatMap(({ name, type, rules }) =>
  rules
    .map(rule => ({ rule, source: rule.regex ?? rule.headerNamePattern }))
    .filter(({ source }) => source)
    .map(({ rule, source }) => ({
      title: `${name} ${type} ${source.slice(0, 80)}`,
      literals: literalsOf(source),
      run: regexRunner(new RegExp(source, flagsFor(type, rule)))
    }))
)

const rulesOfType = wanted =>
  detections.filter(({ type }) => type === wanted).flatMap(({ rules }) => rules)

const containsOfType = type =>
  rulesOfType(type).flatMap(({ contains }) => contains ?? [])

const READ_HEADERS = rulesOfType('headers').flatMap(
  ({ header }) => header ?? []
)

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

const detectorSubjects = [
  {
    title: 'the open graph reader',
    literals: ['shell-marker', '<meta ', 'property="og:title" ', 'content="'],
    run: html => detectOpenGraph({ html: `shell-marker${html}` })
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
    run: html => isAntibot({ html, statusCode: 403 })
  },
  {
    title: 'every provider on one url',
    literals: ['https://', ...containsOfType('url')],
    run: url => isAntibot({ url })
  },
  {
    title: 'every provider on one set-cookie header',
    literals: [
      ...rulesOfType('cookies').map(({ cookie }) => cookie),
      ', ',
      '; '
    ],
    run: cookie => isAntibot({ headers: { 'set-cookie': cookie } })
  },
  {
    title: 'every provider on one header value',
    literals: ['challenge', '0;url='],
    run: value =>
      isAntibot({
        headers: Object.fromEntries(READ_HEADERS.map(name => [name, value]))
      })
  },
  {
    title: 'every provider on one header name',
    literals: ['x-', '-a'],
    run: name => isAntibot({ headers: { [name]: '1' } })
  }
]

const testLinear = ({ title, literals, run }) =>
  testReportingEachResult(`linear time: ${title}`, t => {
    t.is(superlinearInput(run, literals), undefined)
  })

regexSubjects.forEach(testLinear)
detectorSubjects.forEach(testLinear)

const PATTERN_KEYS = new Set(
  Object.values(schema.$defs).flatMap(({ properties = {} }) =>
    Object.keys(properties).filter(key => properties[key].format === 'regex')
  )
)

test('every pattern the schema allows is measured', t => {
  const patterns = detections
    .flatMap(({ rules }) => rules)
    .flatMap(rule => [...PATTERN_KEYS].filter(key => key in rule))
  t.is(regexSubjects.length, patterns.length)
})

test('patterns are measured with the flags the detector gives them', t => {
  t.is(flagsFor('headers', {}), '')
  t.is(flagsFor('html', {}), 'i')
  t.is(flagsFor('url', {}), 'i')
  t.is(flagsFor('html', { flags: '' }), '')
})

test('literals are the text a pattern spells out', t => {
  t.deepEqual(
    literalsOf(
      '^(?=[\\s\\S]*?window\\._px)<title\\b[^<>]*>\\s*Human\\??\\d(?:ab|c)="x{0,3}'
    ),
    ['window._px', '<title', '>', 'Human', 'ab', '="']
  )
})

for (const source of [
  '<title\\b[^>]*>\\s*x',
  '<section\\b[^>]*>\\s*x',
  '^(?=[\\s\\S]*?px-marker)(?=[\\s\\S]*?<section\\b[^>]*>\\s*x)'
]) {
  testReportingEachResult(`the measurement rejects ${source}`, t => {
    const run = regexRunner(new RegExp(source, 'i'))
    t.not(superlinearInput(run, literalsOf(source)), undefined)
  })
}
