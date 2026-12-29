'use strict'

const test = require('ava')

const { providers } = require('../src/providers.json')
const { $defs } = require('../src/schema.json')
const { cpuMilliseconds } = require('./util')

const SMALL_SIZE = 8 * 1024
const GROWTH = 4
const LARGE_SIZE = SMALL_SIZE * GROWTH
const MAX_GROWTH_RATIO = GROWTH * 2
const NOISE_FLOOR_MS = 16
const RUNS = 3

const TEXT_DETECTIONS = new Set(['html', 'url'])
const REGEX_KEYS = [
  ...new Set(
    Object.values($defs).flatMap(({ properties = {} }) =>
      Object.keys(properties).filter(key => properties[key].format === 'regex')
    )
  )
]
const GENERIC_UNITS = [' ', '\n', 'a', '<', '"', '=', '/']
const UNIT_SUFFIXES = ['', ' ', 'a', '"', '>', '/']
const ESCAPED_CLASS = /^[dDsSwWbBnrtfv0-9kpPux]$/
const QUANTIFIER = /^(?:[*+?]|\{\d+(?:,\d*)?\})/

const literalFragments = source => {
  const fragments = []
  let run = ''
  const flush = () => {
    if (run.length > 1) fragments.push(run)
    run = ''
  }
  for (let index = 0; index < source.length; index++) {
    const char = source[index]
    if (char === '\\') {
      const escaped = source[++index]
      if (ESCAPED_CLASS.test(escaped)) flush()
      else run += escaped
    } else if (char === '[') {
      flush()
      while (index < source.length && source[index] !== ']') {
        if (source[index] === '\\') index++
        index++
      }
    } else if (QUANTIFIER.test(source.slice(index))) {
      run = run.slice(0, -1)
      flush()
      index += QUANTIFIER.exec(source.slice(index))[0].length - 1
    } else if ('()|^$.'.includes(char)) {
      flush()
      if (char === '(' && source[index + 1] === '?') {
        const group = /^\(\?(?:<[a-zA-Z]\w*>|<[=!]|[:=!])/.exec(
          source.slice(index)
        )
        if (group) index += group[0].length - 1
      }
    } else {
      run += char
    }
  }
  flush()
  return [...new Set(fragments)]
}

const PROVIDER_REGEXES = providers.flatMap(({ name, detections }) =>
  detections.flatMap(({ type, rules }) =>
    rules.flatMap(rule =>
      REGEX_KEYS.filter(key => typeof rule[key] === 'string').map(key => ({
        name,
        source: rule[key],
        regex: new RegExp(
          rule[key],
          rule.flags ?? (TEXT_DETECTIONS.has(type) ? 'i' : '')
        )
      }))
    )
  )
)

const repeatedInputs = source => {
  const fragments = literalFragments(source)
  const units = [
    ...GENERIC_UNITS,
    ...fragments.flatMap(fragment =>
      UNIT_SUFFIXES.map(suffix => fragment + suffix)
    )
  ]
  return ['', ...fragments].flatMap(prefix =>
    units.map(
      unit => size => prefix + unit.repeat(Math.ceil(size / unit.length))
    )
  )
}

const fastestRun = (regex, input) => {
  let fastest = Infinity
  for (let run = 0; run < RUNS; run++) {
    regex.lastIndex = 0
    const start = cpuMilliseconds()
    regex.test(input)
    fastest = Math.min(fastest, cpuMilliseconds() - start)
  }
  return fastest
}

const timed = (regex, input) => {
  regex.lastIndex = 0
  const start = cpuMilliseconds()
  regex.test(input)
  return cpuMilliseconds() - start
}

const superlinearGrowth = ({ name, source, regex }) => {
  for (const build of repeatedInputs(source)) {
    const large = build(LARGE_SIZE)
    if (timed(regex, large) < NOISE_FLOOR_MS) continue
    const largeMs = fastestRun(regex, large)
    if (largeMs < NOISE_FLOOR_MS) continue
    const smallMs = fastestRun(regex, build(SMALL_SIZE))
    const ratio = largeMs / Math.max(smallMs, NOISE_FLOOR_MS / MAX_GROWTH_RATIO)
    if (ratio > MAX_GROWTH_RATIO) {
      return `${name}: ${JSON.stringify(
        large.slice(0, 40)
      )}… took ${largeMs.toFixed(
        1
      )}ms at ${LARGE_SIZE} characters and ${smallMs.toFixed(
        1
      )}ms at ${SMALL_SIZE}`
    }
  }
  return null
}

test('the literal fragments of a pattern are its plain runs', t => {
  t.deepEqual(
    literalFragments(
      '^(?=[\\s\\S]*?window\\._pxAppId)(?=[\\s\\S]*?(?:px-captcha|<title\\b[^>]*>\\s*Robot or human\\??\\s*<\\/title>))'
    ),
    ['window._pxAppId', 'px-captcha', '<title', 'Robot or human', '</title>']
  )
  t.deepEqual(literalFragments('(?<name>ab)c{2,}d+(?<=ef)'), ['ab', 'ef'])
})

test('a pattern that backtracks over a repeated fragment is reported', t => {
  const quadratic = {
    name: 'quadratic',
    source: '^(?=[\\s\\S]*?marker)(?=[\\s\\S]*?<title\\b[^>]*>\\s*Robot)',
    regex: /^(?=[\s\S]*?marker)(?=[\s\S]*?<title\b[^>]*>\s*Robot)/i
  }
  t.truthy(superlinearGrowth(quadratic))
  t.is(
    superlinearGrowth({
      ...quadratic,
      regex: /^(?=[\s\S]*?marker)(?=[\s\S]*?<title\b[^<>]*>\s*Robot)/i
    }),
    null
  )
})

test('every provider regex runs in linear time on repeated input', t => {
  t.true(PROVIDER_REGEXES.length > 50)
  t.deepEqual(PROVIDER_REGEXES.map(superlinearGrowth).filter(Boolean), [])
})
