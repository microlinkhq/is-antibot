'use strict'

const { setImmediate } = require('node:timers/promises')
const test = require('ava')

const isAntibot = require('../src')
const { providers } = require('../src/providers.json')

const testReportingEachResult = (title, assert) =>
  test.serial(title, async t => {
    await setImmediate()
    assert(t)
  })

const HUGE_SIZE = 20 * 1024 * 1024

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
    `myra (20 MiB of ${shape} does not overflow the challenge regex)`,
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

const HTML_AND_URL_REGEXES = providers.flatMap(({ name, detections }) =>
  detections
    .filter(({ type }) => type === 'html' || type === 'url')
    .flatMap(({ rules }) => rules)
    .filter(({ regex }) => regex)
    .map(({ regex, flags }) => [name, new RegExp(regex, flags ?? 'i')])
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
  ['a style full of <', () => `<body><style>${fill('<a')}`]
]) {
  testReportingEachResult(
    `no html or url regex throws on 20 MiB of ${shape}`,
    t => {
      const html = unfinished()
      for (const [name, regex] of HTML_AND_URL_REGEXES) {
        t.notThrows(() => regex.test(html), name)
      }
    }
  )
}
