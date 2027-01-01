'use strict'

const { splitSetCookieString } = require('cookie-es')
const { parseUrl } = require('@metascraper/helpers')
const { setImmediate: nextTurn } = require('timers/promises')
const debug = require('debug-logfmt')('is-antibot')

const hasImmediateRefresh = require('./meta-refresh')
const hasInlineScript = require('./inline-script')
const createLoadsScript = require('./script-path')
const providersData = require('./providers.json')

const DETECTION = {
  headers: 'headers',
  cookies: 'cookies',
  html: 'html',
  url: 'url',
  status_code: 'statusCode',
  asn: 'asn'
}

const OPEN_GRAPH = 'openGraph'
const META_REFRESH = 'metaRefresh'
const INLINE_SCRIPT = 'inlineScript'
const SCRIPT_PATH = 'scriptPath'
const LEADING_BYTE_ORDER_MARK = /^\uFEFF/
const META_ATTRIBUTE =
  /([^\s"'<>/=]+)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|["'][\s\S]*|([^\t\n\f\r >]+)))?/g
const OPEN_GRAPH_KEYS = new Set(['og:title', 'og:image'])
const ABSOLUTE_HTTP_URL = /^https?:\/\/[^\s/?#]/i
const SHELL_OG_TITLES = new Map([
  ['instagram', /^(?:login\s*[•·]\s*)?instagram$/i]
])
const META_TAG_UP_TO_FIRST_ANGLE = /<meta\b[^>]*>/gi
const META_TAG_OPENING = /<meta\b/gi
const META_TAG_SEGMENT = /[^<>=]+|=\s*(?:"[^"]*"|'[^']*')|=(?!\s*["'])/y
const MAX_META_TAG_SEGMENTS = 1000
const SEGMENTS_PER_REMEMBERED_POSITION = 32
const NEVER_CLOSES = { segments: Infinity }

const createFindClose = markup => {
  const closeByPosition = new Map()
  return from => {
    const remembered = []
    let position = from
    let walked = 0
    let close
    while (!(close = closeByPosition.get(position))) {
      if (markup[position] === '>') {
        close = { segments: 0, end: position + 1 }
        break
      }
      META_TAG_SEGMENT.lastIndex = position
      if (!META_TAG_SEGMENT.test(markup)) {
        close = NEVER_CLOSES
        break
      }
      if (walked && walked % SEGMENTS_PER_REMEMBERED_POSITION === 0) {
        remembered.push({ position, walked })
      }
      position = META_TAG_SEGMENT.lastIndex
      walked++
    }
    const segments = walked + close.segments
    for (const step of remembered) {
      closeByPosition.set(step.position, {
        segments: segments - step.walked,
        end: close.end
      })
    }
    return { segments, end: close.end }
  }
}

function * metaTagsPastQuotedAngles (markup) {
  const findClose = createFindClose(markup)
  let consumed = 0
  for (const { 0: opening, index } of markup.matchAll(META_TAG_OPENING)) {
    if (index < consumed) continue
    const { segments, end } = findClose(index + opening.length)
    if (segments > MAX_META_TAG_SEGMENTS) continue
    consumed = end
    yield markup.slice(index, end)
  }
}

function * metaTagsUpToFirstAngle (markup) {
  for (const [tag] of markup.matchAll(META_TAG_UP_TO_FIRST_ANGLE)) yield tag
}

const META_TAG_READERS = [metaTagsUpToFirstAngle, metaTagsPastQuotedAngles]

const metaAttributes = tag => {
  const attributes = new Map()
  for (const [, name, doubleQuoted, singleQuoted, unquoted] of tag.matchAll(
    META_ATTRIBUTE
  )) {
    const lowerName = name.toLowerCase()
    if (attributes.has(lowerName)) continue
    attributes.set(lowerName, doubleQuoted ?? singleQuoted ?? unquoted ?? '')
  }
  return attributes
}

const openGraphKey = attributes =>
  ['property', 'name']
    .map(name => attributes.get(name)?.toLowerCase())
    .find(value => OPEN_GRAPH_KEYS.has(value))

const isHttpUrl = value => ABSOLUTE_HTTP_URL.test(value) && URL.canParse(value)

const isPostTitle = (title, shellTitle) =>
  Boolean(title) && !shellTitle?.test(title.replace(/\s+/g, ' '))

/**
 * A logged-out Instagram document can keep `<title>Instagram</title>` while
 * `og:title` and `og:image` already describe the post. That document is the
 * metadata; a shell has the tab title and no post image.
 */
const hasPostOpenGraph = (html, shellTitle) => {
  let hasTitle = false
  let hasImage = false
  const closedMarkup = html.slice(0, html.lastIndexOf('>') + 1)
  for (const readMetaTags of META_TAG_READERS) {
    for (const tag of readMetaTags(closedMarkup)) {
      const attributes = metaAttributes(tag)
      const key = openGraphKey(attributes)
      if (!key) continue
      const content = (attributes.get('content') ?? '').trim()
      if (key === 'og:image') hasImage ||= isHttpUrl(content)
      else hasTitle ||= isPostTitle(content, shellTitle)
    }
  }
  return hasTitle && hasImage
}

const createGetHeader = headers => {
  if (typeof headers.get === 'function') return name => headers.get(name)
  const byName = new Map()
  for (const name of Object.keys(headers)) {
    byName.set(name.toLowerCase(), headers[name])
  }
  return name => byName.get(name.toLowerCase())
}

const createTestPattern = value => {
  if (!value) return () => false
  const lowerValue = value.toLowerCase()
  return pattern => {
    if (pattern instanceof RegExp) {
      try {
        return pattern.test(value)
      } catch {
        return false
      }
    }
    if (pattern && pattern.type === 'contains') {
      return lowerValue.indexOf(pattern.value) !== -1
    }
    return lowerValue.indexOf(pattern.toLowerCase()) !== -1
  }
}

const createCompiledTestPattern = (value, anyLiteral) => {
  if (!value) return () => false
  const lowerValue = value.toLowerCase()
  let hasAnyLiteral
  const containsLiteral = literal => {
    if (hasAnyLiteral === undefined) {
      hasAnyLiteral = !anyLiteral || anyLiteral.test(lowerValue)
    }
    return hasAnyLiteral && lowerValue.indexOf(literal) !== -1
  }
  return pattern => {
    if (pattern?.type === META_REFRESH) {
      return hasImmediateRefresh(value, pattern.pattern)
    }
    if (pattern?.type === SCRIPT_PATH) return pattern.loadsScript(value)
    if (pattern?.type === INLINE_SCRIPT) {
      return hasInlineScript(value, pattern.contains, pattern.pattern)
    }
    const inner =
      pattern && pattern.type === OPEN_GRAPH ? pattern.pattern : pattern
    let matched = false
    if (inner instanceof RegExp) {
      matched = inner.test(value)
    } else if (inner && inner.type === 'contains') {
      matched = containsLiteral(inner.value)
    } else if (inner) {
      matched = lowerValue.indexOf(String(inner).toLowerCase()) !== -1
    }
    if (!matched) return false
    if (
      pattern &&
      pattern.type === OPEN_GRAPH &&
      hasPostOpenGraph(value, pattern.shellTitle)
    ) {
      return false
    }
    return true
  }
}

const createResult = (
  detected,
  provider,
  detection = null,
  technique = null
) => {
  debug({ detected, provider, detection, technique })
  return { detected, provider, detection, technique }
}

const compileCookieMatcher = patternList => {
  const patterns = Array.isArray(patternList) ? patternList : [patternList]
  if (patterns.length === 1) {
    return { patterns, singlePattern: patterns[0] }
  }

  const patternsByFirstChar = new Map()

  for (const pattern of patterns) {
    const firstChar = pattern[0] || ''
    let bucket = patternsByFirstChar.get(firstChar)
    if (!bucket) {
      bucket = []
      patternsByFirstChar.set(firstChar, bucket)
    }
    bucket.push(pattern)
  }

  return { patterns, patternsByFirstChar }
}

const toCookieMatcher = patternList =>
  patternList &&
  Array.isArray(patternList.patterns) &&
  (patternList.patternsByFirstChar || patternList.singlePattern !== undefined)
    ? patternList
    : compileCookieMatcher(patternList)

const createHasCookie = (headers, getHeader = createGetHeader(headers)) => {
  let setCookieHeader
  let cookies

  const getSetCookieHeader = () => {
    if (setCookieHeader === undefined) {
      setCookieHeader = getHeader('set-cookie')
    }
    return setCookieHeader
  }

  const getCookies = () => {
    if (cookies === undefined) {
      cookies = splitSetCookieString(getSetCookieHeader())
    }
    return cookies
  }

  const hasAnyCookie = (cookieList, matcher) => {
    if (matcher.singlePattern !== undefined) {
      for (const cookie of cookieList) {
        if (cookie.startsWith(matcher.singlePattern)) return true
      }
      return false
    }

    const wildcardPatterns = matcher.patternsByFirstChar.get('')
    for (const cookie of cookieList) {
      const cookiePatterns = matcher.patternsByFirstChar.get(cookie[0])
      if (cookiePatterns) {
        for (const pattern of cookiePatterns) {
          if (cookie.startsWith(pattern)) return true
        }
      }
      if (!wildcardPatterns) continue
      for (const pattern of wildcardPatterns) {
        if (cookie.startsWith(pattern)) return true
      }
    }
    return false
  }

  return patternList => {
    const matcher = toCookieMatcher(patternList)
    const rawSetCookie = getSetCookieHeader()

    if (
      !rawSetCookie ||
      (Array.isArray(rawSetCookie) && rawSetCookie.length === 0)
    ) {
      return false
    }

    if (typeof rawSetCookie === 'string') {
      if (
        matcher.singlePattern !== undefined &&
        !rawSetCookie.includes(matcher.singlePattern)
      ) {
        return false
      }

      let hasCandidate = false
      for (const pattern of matcher.patterns) {
        if (rawSetCookie.includes(pattern)) {
          hasCandidate = true
          break
        }
      }
      if (!hasCandidate) return false
    }

    const parsedCookies = getCookies()
    return hasAnyCookie(parsedCookies, matcher)
  }
}

const getHeaderNames = headers => {
  let value
  return () => {
    if (value === undefined) {
      value =
        typeof headers.keys === 'function'
          ? Array.from(headers.keys())
          : Object.keys(headers)
    }
    return value
  }
}

const createRegExp = (pattern, flags = '') => new RegExp(pattern, flags)

const createCompiledDetection = (detection, matches) => ({
  type: detection.type,
  technique: detection.technique ?? null,
  domain: detection.domain,
  domainWithoutSuffix: detection.domainWithoutSuffix,
  matches
})

const compileHeaderRule = rule => {
  if (rule.equals !== undefined) {
    return ({ getHeader }) => getHeader(rule.header) === rule.equals
  }

  if (rule.startsWith !== undefined) {
    return ({ getHeader }) =>
      getHeader(rule.header)?.startsWith(rule.startsWith)
  }

  if (rule.exists && rule.except !== undefined) {
    const except = rule.except.toLowerCase()
    return ({ getHeader }) => {
      const value = getHeader(rule.header)
      return Boolean(value) && String(value).toLowerCase() !== except
    }
  }

  if (rule.exists) {
    return ({ getHeader }) => Boolean(getHeader(rule.header))
  }

  if (rule.oneOf !== undefined) {
    const oneOf = new Set(rule.oneOf)
    return ({ getHeader }) => {
      const value = getHeader(rule.header)
      return Array.isArray(value)
        ? value.some(item => oneOf.has(item))
        : oneOf.has(value)
    }
  }

  if (typeof rule.regex === 'string') {
    const regex = createRegExp(rule.regex, rule.flags ?? '')
    const matches = value => {
      if (typeof value !== 'string') return false
      regex.lastIndex = 0
      return regex.test(value)
    }
    return ({ getHeader }) => {
      const value = getHeader(rule.header)
      return Array.isArray(value) ? value.some(matches) : matches(value)
    }
  }

  if (typeof rule.headerNamePattern === 'string') {
    const regex = createRegExp(rule.headerNamePattern, rule.flags ?? '')
    return ({ headerNames }) => headerNames().some(name => regex.test(name))
  }

  throw new TypeError('Invalid header rule shape')
}

const compileAsnRule = rule => {
  if (!Number.isInteger(rule.asn)) throw new TypeError('Invalid asn rule shape')
  return rule.asn
}

const compileTextPattern = (rule, shellTitle) => {
  if (rule.scriptPath !== undefined) {
    return {
      type: SCRIPT_PATH,
      loadsScript: createLoadsScript(rule.scriptPath)
    }
  }
  const pattern =
    rule.contains !== undefined
      ? { type: 'contains', value: rule.contains.toLowerCase() }
      : createRegExp(rule.regex, rule.flags ?? 'i')
  if (rule.metaRefresh) {
    if (rule.inlineScriptContains !== undefined) {
      throw new TypeError('A metaRefresh rule cannot set inlineScriptContains')
    }
    if (rule.unlessOpenGraph) {
      throw new TypeError('A metaRefresh rule cannot set unlessOpenGraph')
    }
    return { type: META_REFRESH, pattern }
  }
  if (rule.inlineScriptContains !== undefined) {
    if (rule.unlessOpenGraph) {
      throw new TypeError(
        'An inlineScriptContains rule cannot set unlessOpenGraph'
      )
    }
    return {
      type: INLINE_SCRIPT,
      contains: rule.inlineScriptContains,
      pattern
    }
  }
  if (!rule.unlessOpenGraph) return pattern
  return { type: OPEN_GRAPH, pattern, shellTitle }
}

const compileTextDetection = (detection, getPatternTester, shellTitle) => {
  const patterns = detection.rules.map(rule =>
    compileTextPattern(rule, shellTitle)
  )
  return createCompiledDetection(detection, context => {
    const testPattern = getPatternTester(context)
    for (const pattern of patterns) {
      if (testPattern(pattern)) return true
    }
    return false
  })
}

const DETECTION_COMPILERS = {
  cookies: detection => {
    const cookiePatterns = detection.rules.map(rule => rule.cookie)
    const cookieMatcher = compileCookieMatcher(cookiePatterns)
    return createCompiledDetection(detection, ({ hasCookie }) =>
      hasCookie(cookieMatcher)
    )
  },
  html: (detection, shellTitle) =>
    compileTextDetection(detection, ({ htmlHas }) => htmlHas, shellTitle),
  url: (detection, shellTitle) =>
    compileTextDetection(detection, ({ urlHas }) => urlHas, shellTitle),
  headers: detection => {
    const headerRules = detection.rules.map(compileHeaderRule)
    return createCompiledDetection(detection, context => {
      for (const test of headerRules) {
        if (test(context)) return true
      }
      return false
    })
  },
  status_code: detection => {
    const statusCodes = detection.rules.map(rule => rule.status)
    return createCompiledDetection(detection, ({ statusCode }) =>
      statusCodes.includes(statusCode)
    )
  },
  asn: detection => {
    const networks = new Set(detection.rules.map(compileAsnRule))
    return createCompiledDetection(
      detection,
      ({ asn, statusCode }) => statusCode == null && networks.has(asn)
    )
  }
}

const compileDetection = (detection, shellTitle) => {
  const statusCodes = detection.statusCodes
  if (detection.type === 'asn' && statusCodes !== undefined) {
    throw new TypeError('An asn detection cannot be gated by statusCodes')
  }
  const compiled = DETECTION_COMPILERS[detection.type](detection, shellTitle)
  return gateByVeto(
    gateByVeto(
      gateByVeto(
        gateByStatusCodes(compiled, statusCodes),
        detection.requiredHeaders,
        lacksHeader
      ),
      detection.unlessHeaders?.map(compileHeaderVeto),
      matchesVeto
    ),
    detection.unlessHtml,
    htmlIncludes
  )
}

const gateByStatusCodes = (compiled, statusCodes) => {
  if (!Array.isArray(statusCodes) || statusCodes.length === 0) return compiled
  const allowed = new Set(statusCodes)
  const innerMatches = compiled.matches
  return {
    ...compiled,
    matches: context => allowed.has(context.statusCode) && innerMatches(context)
  }
}

const hasHeader = ({ getHeader }, name) => getHeader(name) != null

const compileHeaderVeto = veto =>
  typeof veto === 'string'
    ? context => hasHeader(context, veto)
    : compileHeaderRule(veto)

const matchesVeto = (context, isVetoed) => isVetoed(context)

const lacksHeader = (context, name) => !hasHeader(context, name)

const htmlIncludes = ({ html }, text) => html.includes(text)

const gateByVeto = (compiled, values, isVeto) => {
  if (!Array.isArray(values) || values.length === 0) return compiled
  const innerMatches = compiled.matches
  const isVetoed = context => values.some(value => isVeto(context, value))
  return {
    ...compiled,
    matches: context => innerMatches(context) && !isVetoed(context)
  }
}

const escapeRegExp = value => value.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')

const compileAnyLiteral = (providers, type) =>
  new RegExp(
    providers
      .flatMap(provider => provider.detections)
      .filter(detection => detection.type === type)
      .flatMap(detection => detection.rules)
      .filter(rule => rule.contains !== undefined)
      .map(rule => escapeRegExp(rule.contains.toLowerCase()))
      .join('|')
  )

const compileProviders = ({ providers = [] } = {}) => {
  const entries = providers.flatMap(provider =>
    provider.detections.map(detection => ({
      provider: provider.name,
      fallback: detection.fallback === true,
      detection: compileDetection(detection, SHELL_OG_TITLES.get(provider.name))
    }))
  )
  return {
    detections: [
      ...entries.filter(entry => !entry.fallback),
      ...entries.filter(entry => entry.fallback)
    ],
    anyHtmlLiteral: compileAnyLiteral(providers, 'html')
  }
}

const SLICE_MS = 20

const createDetectSession = (
  { detections, anyHtmlLiteral },
  { headers = {}, html = '', url = '', statusCode, asn } = {}
) => {
  const getHeader = createGetHeader(headers)
  let hasCookieImpl
  const hasCookie = patterns => {
    if (hasCookieImpl === undefined) {
      hasCookieImpl = createHasCookie(headers, getHeader)
    }
    return hasCookieImpl(patterns)
  }
  const htmlHas = createCompiledTestPattern(html, anyHtmlLiteral)
  const urlHas = createCompiledTestPattern(url)
  const headerNames = getHeaderNames(headers)
  const hasUrl = Boolean(url)

  let parsedUrl
  const getParsedUrl = () => {
    if (!hasUrl) return null
    if (!parsedUrl) parsedUrl = parseUrl(url)
    return parsedUrl
  }

  return {
    detections,
    getParsedUrl,
    context: {
      html,
      getHeader,
      headerNames,
      hasCookie,
      htmlHas,
      urlHas,
      statusCode,
      asn
    }
  }
}

const detectionMatches = (detection, context, getParsedUrl) => {
  if (detection.domain || detection.domainWithoutSuffix) {
    const parsed = getParsedUrl()
    if (!parsed) return false
    if (detection.domain && detection.domain !== parsed.domain) return false
    if (
      detection.domainWithoutSuffix &&
      detection.domainWithoutSuffix !== parsed.domainWithoutSuffix
    ) {
      return false
    }
  }
  return detection.matches(context)
}

const resultFor = (provider, detection) =>
  createResult(
    true,
    provider,
    DETECTION[detection.type] || detection.type,
    detection.technique
  )

const detectWithProviders = (providers, input) => {
  const { detections, context, getParsedUrl } = createDetectSession(
    providers,
    input
  )
  for (const { provider, detection } of detections) {
    if (!detectionMatches(detection, context, getParsedUrl)) continue
    return resultFor(provider, detection)
  }
  return createResult(false, null, null)
}

function * detectInSteps (providers, input) {
  const { detections, context, getParsedUrl } = createDetectSession(
    providers,
    input
  )
  for (const { provider, detection } of detections) {
    yield
    if (!detectionMatches(detection, context, getParsedUrl)) continue
    return resultFor(provider, detection)
  }
  return createResult(false, null, null)
}

const detectInTurns = async (providers, input, { sliceMs = SLICE_MS } = {}) => {
  const steps = detectInSteps(providers, input)
  let sliceStart = performance.now()
  let step = steps.next()
  while (!step.done) {
    if (performance.now() - sliceStart >= sliceMs) {
      await nextTurn()
      sliceStart = performance.now()
    }
    step = steps.next()
  }
  return step.value
}

const COMPILED_PROVIDERS = compileProviders(providersData)

const toAsn = asn => {
  const body = String(asn).trim().replace(/^AS/i, '')
  if (body === '') return undefined
  return Number(body)
}

const asString = value => (typeof value === 'string' ? value : undefined)

const withoutByteOrderMark = value =>
  asString(value)?.replace(LEADING_BYTE_ORDER_MARK, '')

const normalizeInput = input => {
  const { headers, html, body, url, statusCode, status, asn } = input || {}
  return {
    headers,
    html: asString(html) || asString(body),
    url: withoutByteOrderMark(url),
    statusCode: statusCode ?? status,
    asn: toAsn(asn)
  }
}

const createDetector = providers => {
  const compiledProviders = compileProviders(providers)
  return input => detectWithProviders(compiledProviders, normalizeInput(input))
}

const isAntibot = (input = {}) =>
  detectWithProviders(COMPILED_PROVIDERS, normalizeInput(input))

const inTurns = (input = {}, opts) =>
  detectInTurns(COMPILED_PROVIDERS, normalizeInput(input), opts)

module.exports = isAntibot
module.exports.inTurns = inTurns
module.exports.debug = debug
module.exports.createTestPattern = createTestPattern
module.exports.createHasCookie = createHasCookie
module.exports.createDetector = createDetector
