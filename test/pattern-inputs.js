'use strict'

const { RegExpParser } = require('@eslint-community/regexpp')

const MAX_ATOMS_PER_WINDOW = 16
const ANCHOR = /[a-z_]{4,}/i
const ENDS_IN_ANCHOR = /[a-z_]{4,}$/i
const MAX_REPEATS_TO_SATURATE = 64
const CLASS_REPRESENTATIVES = [
  'a',
  '1',
  ' ',
  '<',
  '>',
  '"',
  "'",
  '/',
  '.',
  '\n',
  '*'
]
const NOISE = [
  '<',
  '>',
  ' ',
  '\n',
  'a',
  '1',
  '"',
  "'",
  '""',
  '=',
  '="',
  '/',
  '.',
  '-',
  '*',
  '//',
  '/*',
  '*/',
  '<!--',
  '-->',
  '<a ',
  '<title ',
  '&#32;'
]

const SHAPES = [true, false].flatMap(withOptional =>
  ['a', ' '].map(preferred => ({ withOptional, preferred }))
)

const parser = new RegExpParser()

const parse = (source, flags) =>
  parser.parsePattern(source, 0, source.length, {
    unicode: flags.includes('u')
  })

const representative = (node, source, preferred) => {
  const set = new RegExp(`^(?:${source.slice(node.start, node.end)})$`, 'i')
  return (
    [preferred, ...CLASS_REPRESENTATIVES].find(candidate =>
      set.test(candidate)
    ) ?? ''
  )
}

const atomsOf = (node, source, choose, shape) => {
  const inside = child => atomsOf(child, source, choose, shape)
  switch (node.type) {
    case 'Pattern':
    case 'Group':
    case 'CapturingGroup':
      return inside(node.alternatives[choose(node)])
    case 'Alternative':
      return node.elements.flatMap(inside)
    case 'Quantifier': {
      if (node.min === 0 && !shape.withOptional) return []
      const atoms = inside(node.element)
      return node.min > 1
        ? [atoms.join('').repeat(Math.min(node.min, MAX_REPEATS_TO_SATURATE))]
        : atoms
    }
    case 'Assertion':
      return node.alternatives && !node.negate
        ? inside(node.alternatives[choose(node)])
        : []
    case 'Character':
      return [String.fromCodePoint(node.value)]
    case 'CharacterSet':
    case 'CharacterClass':
      return [representative(node, source, shape.preferred)]
    default:
      return []
  }
}

const childrenOf = node => [
  ...(node.alternatives ?? []),
  ...(node.elements ?? []),
  ...(node.element ? [node.element] : [])
]

const nodesOf = node => [node, ...childrenOf(node).flatMap(nodesOf)]

const variantsOf = (pattern, source, shape) => {
  const branching = nodesOf(pattern).filter(
    node => node.type !== 'Alternative' && node.alternatives?.length > 1
  )
  const variants = [atomsOf(pattern, source, () => 0, shape)]
  for (const chosen of branching) {
    for (let index = 1; index < chosen.alternatives.length; index++) {
      const choose = node => (node === chosen ? index : 0)
      const reachingChosen = node =>
        node.alternatives.findIndex(alternative =>
          nodesOf(alternative).includes(chosen)
        )
      const towardsChosen = node => {
        const towards = reachingChosen(node)
        return towards === -1 ? choose(node) : towards
      }
      variants.push(atomsOf(pattern, source, towardsChosen, shape))
    }
  }
  return variants
}

const wordsOf = atoms =>
  atoms
    .filter(Boolean)
    .reduce(
      (words, atom) =>
        /^[a-z_]$/i.test(atom) && /^[a-z_]+$/i.test(words.at(-1) ?? '')
          ? [...words.slice(0, -1), words.at(-1) + atom]
          : [...words, atom],
      []
    )

const windowsOf = words => {
  const windows = []
  for (let from = 0; from < words.length; from++) {
    const to = Math.min(words.length, from + MAX_ATOMS_PER_WINDOW)
    for (let until = from + 1; until <= to; until++) {
      windows.push(words.slice(from, until).join(''))
    }
  }
  return windows
}

const structureOf = (source, flags) => {
  const pattern = parse(source, flags)
  const variants = SHAPES.flatMap(shape =>
    variantsOf(pattern, source, shape)
  ).map(wordsOf)
  const quantified = nodesOf(pattern)
    .filter(node => node.type === 'Quantifier' && node.max > 1)
    .map(node => ({
      unit: atomsOf(node.element, source, () => 0, SHAPES[0]).join(''),
      max: node.max
    }))
    .filter(({ unit }) => unit)
  const openings = [
    ...new Set(
      variants.flatMap(words =>
        [1, 2, 3].map(length => words.slice(0, length).join(''))
      )
    )
  ].filter(Boolean)
  return { variants, quantified, openings }
}

const fillTo = (unit, size) =>
  unit.repeat(Math.ceil(size / unit.length)).slice(0, size)

const COMMENTS_PER_LEVEL = 20
const REPEATS_BEFORE_ANCHOR = 50
const FILL_AFTER_ANCHOR = 700
const FILLERS = [',', ' ', 'a', '/']

const nestedInComments = word => {
  const lines = `//${word}\n`.repeat(COMMENTS_PER_LEVEL)
  const block = `/*${word}\n${lines}// */\n`
  return `${word}\n${block.repeat(COMMENTS_PER_LEVEL)}.`
}

const unique = values => [...new Set(values)].filter(Boolean)

const inputsFor = (source, flags = '') => {
  const { variants, quantified, openings } = structureOf(source, flags)
  const windows = unique([...variants.flatMap(windowsOf), ...NOISE])
  const units = unique(windows.flatMap(unit => [unit, `${unit} `]))
  const anchored = units.filter(unit => ANCHOR.test(unit))
  const tags = openings.filter(opening => opening.startsWith('<'))
  const heads = unique([...tags, ...openings.slice(0, 3)])
  const delimiters = unique(['""', '" "', '>', '/**/'])

  const repeated = units.map(unit => ({ unit }))
  const afterMarker = heads.flatMap(head =>
    units.map(unit => ({ once: variants[0].join(''), head, unit }))
  )
  const saturated = heads.flatMap(head =>
    delimiters.flatMap(delimiter =>
      anchored.map(unit => ({ head, delimiter, unit }))
    )
  )
  const pumped = unique(quantified.map(({ unit }) => unit)).flatMap(unit =>
    heads.map(head => ({ once: head, head, unit }))
  )

  const cutShort = unique(
    variants.flatMap(words =>
      words.map((_, until) => words.slice(0, until + 1).join(''))
    )
  )
  const atoms = unique([...variants.flat(), ...NOISE])
  const stoppedMidway = cutShort.flatMap(prefix =>
    atoms.map(unit => ({ once: prefix, head: prefix, unit }))
  )

  const nested = openings.map(word => ({ unit: nestedInComments(word) }))

  const reachingAnAnchor = anchored.filter(unit => ENDS_IN_ANCHOR.test(unit))
  const attributes = unique(
    variants.flatMap(words =>
      words.flatMap((word, index) =>
        ANCHOR.test(word) ? [word, word + (words[index + 1] ?? '')] : []
      )
    )
  )
  const sandwiched = heads.flatMap(head =>
    attributes.flatMap(attribute =>
      reachingAnAnchor.flatMap(nearMiss =>
        FILLERS.map(filler => ({
          unit:
            head +
            ` ${attribute}`.repeat(REPEATS_BEFORE_ANCHOR) +
            nearMiss +
            filler.repeat(FILL_AFTER_ANCHOR)
        }))
      )
    )
  )

  const hiddenStarts = tags.flatMap(head =>
    windows.map(inner => ({
      unit: `${head} ${inner}</${head.replace(/[^a-z]/gi, '')}>`
    }))
  )

  return [
    ...hiddenStarts,
    ...sandwiched,
    ...repeated,
    ...afterMarker,
    ...saturated,
    ...pumped,
    ...stoppedMidway,
    ...nested
  ]
}

const RUNS_OF_OPENINGS = 11

const build = ({ once = '', head, delimiter, unit }, size) => {
  if (delimiter === undefined) {
    const prefix = head === undefined ? '' : once
    return prefix + fillTo(unit, Math.max(0, size - prefix.length))
  }
  const run = fillTo(head, Math.floor(size / 2 / RUNS_OF_OPENINGS)) + delimiter
  const opening = run.repeat(RUNS_OF_OPENINGS).slice(0, size)
  return opening + fillTo(unit, size - opening.length)
}

module.exports = { inputsFor, build }
