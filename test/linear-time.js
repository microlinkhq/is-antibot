'use strict'

const { setImmediate } = require('node:timers/promises')
const test = require('ava')

const isAntibot = require('../src')
const { providers } = require('../src/providers.json')
const { cpuMilliseconds } = require('./util')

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
  const markers = new Set(['', literals.join(' '), literals[0] ?? ''])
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

const regexSubjects = providers.flatMap(({ name, detections }) =>
  detections.flatMap(({ type, rules }) =>
    rules
      .map(rule => ({ rule, source: rule.regex ?? rule.headerNamePattern }))
      .filter(({ source }) => source)
      .map(({ rule, source }) => ({
        title: `${name} ${type} ${source.slice(0, 80)}`,
        literals: literalsOf(source),
        run: regexRunner(
          new RegExp(source, rule.flags ?? (type === 'headers' ? '' : 'i'))
        )
      }))
  )
)

const detectOpenGraph = isAntibot.createDetector({
  providers: [
    {
      name: 'open-graph',
      detections: [
        {
          type: 'html',
          rules: [{ contains: 'shell-marker', unlessOpenGraph: true }]
        }
      ]
    }
  ]
})

const htmlLiterals = providers
  .flatMap(({ detections }) => detections)
  .filter(({ type }) => type === 'html')
  .flatMap(({ rules }) => rules)
  .flatMap(({ contains }) => contains ?? [])

const detectorSubjects = [
  {
    title: 'the open graph reader',
    literals: ['shell-marker', '<meta ', 'property="og:title" ', 'content="'],
    run: html => detectOpenGraph({ html: `shell-marker${html}` })
  },
  {
    title: 'every provider on one page',
    literals: htmlLiterals,
    run: html => isAntibot({ html, statusCode: 403 })
  }
]

const testLinear = ({ title, literals, run }) =>
  test.serial(`linear time: ${title}`, async t => {
    await setImmediate()
    t.is(superlinearInput(run, literals), undefined)
  })

regexSubjects.forEach(testLinear)
detectorSubjects.forEach(testLinear)

test.serial('the measurement rejects a quadratic pattern', async t => {
  await setImmediate()
  const run = regexRunner(/<title\b[^>]*>\s*x/i)
  t.not(superlinearInput(run, literalsOf('<title\\b[^>]*>\\s*x')), undefined)
})
