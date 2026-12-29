'use strict'

const test = require('ava')

const { createDetector } = require('../src')
const { providers } = require('../src/providers.json')
const { $defs } = require('../src/schema.json')
const { cpuMilliseconds } = require('./util')

const SMALL_SIZE = 8 * 1024
const GROWTH = 4
const LARGE_SIZE = SMALL_SIZE * GROWTH
const MAX_GROWTH_RATIO = GROWTH * 2
const NOISE_FLOOR_MS = 16
const RUNS = 3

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
      while (source[index] !== ']') {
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

const compiledBy = provider => {
  const NativeRegExp = global.RegExp
  const compiled = []
  global.RegExp = new Proxy(NativeRegExp, {
    construct: (Target, args) => {
      const regex = new Target(...args)
      compiled.push({ name: provider.name, source: regex.source, regex })
      return regex
    }
  })
  try {
    createDetector({ providers: [provider] })
  } finally {
    global.RegExp = NativeRegExp
  }
  return compiled
}

const COMPILED_REGEXES = providers.flatMap(compiledBy)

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

const fastestRun = (regex, input, stopBelowMs = 0) => {
  let fastest = Infinity
  for (let run = 0; run < RUNS && fastest >= stopBelowMs; run++) {
    const start = cpuMilliseconds()
    regex.test(input)
    fastest = Math.min(fastest, cpuMilliseconds() - start)
  }
  return fastest
}

const growthOf = (regex, build) => {
  const largeMs = fastestRun(regex, build(LARGE_SIZE), NOISE_FLOOR_MS)
  if (largeMs < NOISE_FLOOR_MS) return null
  const smallMs = fastestRun(regex, build(SMALL_SIZE))
  return largeMs / smallMs > MAX_GROWTH_RATIO ? { largeMs, smallMs } : null
}

const superlinearGrowth = ({ name, source, regex }) => {
  for (const build of repeatedInputs(source)) {
    const growth = growthOf(regex, build) && growthOf(regex, build)
    if (growth) {
      return `${name}: ${JSON.stringify(
        build(LARGE_SIZE).slice(0, 40)
      )}… took ${growth.largeMs.toFixed(
        1
      )}ms at ${LARGE_SIZE} characters and ${growth.smallMs.toFixed(
        1
      )}ms at ${SMALL_SIZE}`
    }
  }
  return null
}

const spin = milliseconds => {
  const start = cpuMilliseconds()
  while (cpuMilliseconds() - start < milliseconds);
}

test('the literal fragments of a pattern are its plain runs', t => {
  t.deepEqual(
    literalFragments(
      '^(?=[\\s\\S]*?window\\._pxAppId)(?=[\\s\\S]*?(?:px-captcha|<title\\b[^>]*>\\s*Robot or human\\??\\s*<\\/title>))'
    ),
    ['window._pxAppId', 'px-captcha', '<title', 'Robot or human', '</title>']
  )
  t.deepEqual(literalFragments('ab(cd)ef|gh^ij$kl.mn[\\]x]op|ab'), [
    'ab',
    'cd',
    'ef',
    'gh',
    'ij',
    'kl',
    'mn',
    'op'
  ])
  t.deepEqual(literalFragments('(?<name>ab)(?<=cd)(?<!ef)(?:gh)(?=ij)(?!kl)'), [
    'ab',
    'cd',
    'ef',
    'gh',
    'ij',
    'kl'
  ])
  for (const quantifier of ['*', '+', '?', '{2}', '{2,}', '{2,4}']) {
    t.deepEqual(literalFragments(`abc${quantifier}de`), ['ab', 'de'])
  }
  for (const escape of 'dDsSwWbBnrtfv0123456789kpPux') {
    t.deepEqual(literalFragments(`ab\\${escape}cd`), ['ab', 'cd'])
  }
})

test('every pattern in providers.json is among the compiled ones', t => {
  const compiled = new Set(COMPILED_REGEXES.map(({ source }) => source))
  const declared = providers.flatMap(({ detections }) =>
    detections.flatMap(({ rules }) =>
      rules.flatMap(rule =>
        REGEX_KEYS.filter(key => key in rule).map(
          key => new RegExp(rule[key]).source
        )
      )
    )
  )
  t.true(declared.length > 50)
  t.deepEqual(
    declared.filter(source => !compiled.has(source)),
    []
  )
})

test('one slow run of a fast pattern is noise, not growth', t => {
  let runs = 0
  const regex = {
    test: input => {
      if (runs++ === 0) spin(NOISE_FLOOR_MS * 2)
      else if (input.length >= LARGE_SIZE) spin(1)
    }
  }
  t.is(superlinearGrowth({ name: 'noisy', source: 'ab', regex }), null)
})

test('a slow measurement that does not repeat is noise, not growth', t => {
  let slowRuns = RUNS
  const regex = {
    test: input => {
      if (input.length >= LARGE_SIZE && slowRuns-- > 0) {
        spin(NOISE_FLOOR_MS * 2)
      }
    }
  }
  t.is(superlinearGrowth({ name: 'stalled', source: 'ab', regex }), null)
})

test('an input that runs under the noise floor runs once', t => {
  let runs = 0
  const regex = { test: () => runs++ }
  superlinearGrowth({ name: 'instant', source: 'ab', regex })
  t.is(runs, repeatedInputs('ab').length)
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

test('every compiled provider regex runs in linear time on repeated input', t => {
  t.deepEqual(COMPILED_REGEXES.map(superlinearGrowth).filter(Boolean), [])
})
