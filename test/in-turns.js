'use strict'

const test = require('ava')

const isAntibot = require('../src')

const EVERY_STEP = { sliceMs: 0 }

const largePage = `<html><body>${'<div class="card"><a href="/item">Item</a></div>'.repeat(
  20000
)}</body></html>`

const countTurns = () => {
  let turns = 0
  let isCounting = true
  const count = () => {
    turns++
    if (isCounting) setImmediate(count)
  }
  setImmediate(count)
  return () => {
    isCounting = false
    return turns
  }
}

test.serial('answers the same as the synchronous detector', async t => {
  t.deepEqual(await isAntibot.inTurns(), isAntibot())
  const inputs = [
    undefined,
    { html: largePage },
    { html: `${largePage}<script id="anubis_challenge"></script>` },
    { body: '<script id="anubis_challenge"></script>' },
    { headers: { 'cf-mitigated': 'challenge' } },
    { headers: new Headers({ 'cf-mitigated': 'challenge' }) },
    {
      headers: { 'x-datadome': 'protected', server: 'DataDome' },
      statusCode: 403
    },
    { url: 'https://www.linkedin.com/in/kikobeats/', statusCode: 999 },
    { url: 'https://www.linkedin.com/in/kikobeats/', status: 999 },
    { url: '\uFEFFhttps://www.linkedin.com/in/kikobeats/', statusCode: 999 },
    { asn: 20940 }
  ]
  const detected = []
  for (const input of inputs) {
    const expected = isAntibot(input)
    t.deepEqual(await isAntibot.inTurns(input, EVERY_STEP), expected)
    detected.push(expected.detected)
  }
  t.true(detected.includes(true))
  t.true(detected.includes(false))
})

const turnsDuring = async run => {
  const stop = countTurns()
  let turns
  try {
    await run()
  } finally {
    turns = stop()
  }
  return turns
}

test.serial('lets the event loop turn between rules', async t => {
  t.true(
    (await turnsDuring(() =>
      isAntibot.inTurns({ html: largePage }, EVERY_STEP)
    )) > 10
  )
})

test.serial(
  'does not wait for a turn while its slice is not spent',
  async t => {
    t.is(
      await turnsDuring(() =>
        isAntibot.inTurns({ html: largePage }, { sliceMs: Infinity })
      ),
      0
    )
  }
)

const turnsWithClockStep = async (t, stepMs) => {
  const { now } = performance
  t.teardown(() => {
    performance.now = now
  })
  let clock = 0
  performance.now = () => (clock += stepMs)
  try {
    return await turnsDuring(() => isAntibot.inTurns({ html: largePage }))
  } finally {
    performance.now = now
  }
}

test.serial('waits for a turn by default once 20ms are spent', async t => {
  const everyRule = await turnsDuring(() =>
    isAntibot.inTurns({ html: largePage }, EVERY_STEP)
  )
  t.is(await turnsWithClockStep(t, 20), everyRule)
  t.true((await turnsWithClockStep(t, 19)) < everyRule)
})

test.serial('a slice starts again after each turn', async t => {
  const everyRule = await turnsWithClockStep(t, 20)
  const everyOtherRule = await turnsWithClockStep(t, 10)
  t.true(everyOtherRule < everyRule * 0.75)
})
