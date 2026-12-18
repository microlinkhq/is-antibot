'use strict'

const { splitSetCookieString } = require('cookie-es')
const { parseUrl } = require('@metascraper/helpers')
const debug = require('debug-logfmt')('is-antibot')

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
const OUTSIDE_COMMENTS = 'outsideComments'
const BYTE_ORDER_MARK = '\uFEFF'
const COMMENT_OPEN = '<!--'
const COMMENT_CLOSE = '-->'
const META_KEY = /\b(?:property|name)\s*=\s*(?:"([^"]*)"|'([^']*)')/i
const META_CONTENT = /\bcontent\s*=\s*(?:"([^"]*)"|'([^']*)')/i
const SHELL_OG_TITLE = /^(?:login\s*[•·]\s*)?instagram$/i

const metaAttr = (tag, pattern) => {
  const match = pattern.exec(tag)
  return match ? match[1] ?? match[2] ?? '' : ''
}

/**
 * A logged-out Instagram document can keep `<title>Instagram</title>` while
 * `og:title` and `og:image` already describe the post. That document is the
 * metadata; a shell has the tab title and no post image.
 */
const hasPostOpenGraph = html => {
  let title = ''
  let image = ''
  for (const tag of html.matchAll(/<meta\b[^>]*>/gi)) {
    const key = metaAttr(tag[0], META_KEY).toLowerCase()
    if (key !== 'og:title' && key !== 'og:image') continue
    const content = metaAttr(tag[0], META_CONTENT).trim()
    if (key === 'og:title') title = content
    else if (/^https?:\/\//i.test(content)) image = content
  }
  return (
    Boolean(image) &&
    Boolean(title) &&
    !SHELL_OG_TITLE.test(title.replace(/\s+/g, ' '))
  )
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

const NAME_START = /[a-z]/i
const NAME_CHAR = /[a-z0-9:-]/i
const HTML_SPACE = /[\t\n\f\r ]/
const DOCTYPE_OPEN = '<!doctype'
const CDATA_OPEN = '<![CDATA['
const SCRIPT_NAME = 'script'
const RAW_TEXT_NAMES = new Set([
  'iframe',
  'noembed',
  'noframes',
  'noscript',
  'plaintext',
  'script',
  'style',
  'textarea',
  'title',
  'xmp'
])
const HTML_BREAKOUT = new Set([
  'b',
  'big',
  'blockquote',
  'body',
  'br',
  'center',
  'code',
  'dd',
  'div',
  'dl',
  'dt',
  'em',
  'embed',
  'h1',
  'h2',
  'h3',
  'h4',
  'h5',
  'h6',
  'head',
  'hr',
  'i',
  'img',
  'li',
  'listing',
  'menu',
  'meta',
  'nobr',
  'ol',
  'p',
  'pre',
  'ruby',
  's',
  'small',
  'span',
  'strong',
  'strike',
  'sub',
  'sup',
  'table',
  'tt',
  'u',
  'ul',
  'var'
])
const SVG_INTEGRATION = new Set(['desc', 'foreignobject', 'title'])

const isHtmlSpace = char =>
  char === ' ' ||
  char === '\n' ||
  char === '\t' ||
  char === '\r' ||
  char === '\f'

const isDelimiter = char => char === '>' || char === '/' || isHtmlSpace(char)

const nameAt = (html, index, name) => {
  if (index < 0 || index + name.length > html.length) return false
  for (let offset = 0; offset < name.length; offset++) {
    let code = html.charCodeAt(index + offset)
    if (code >= 65 && code <= 90) code += 32
    if (code !== name.charCodeAt(offset)) return false
  }
  return true
}

const endOfTagFrom = (html, index) => {
  let quote = ''
  for (let cursor = index; cursor < html.length; cursor++) {
    const char = html[cursor]
    if (quote) {
      if (char === quote) quote = ''
      continue
    }
    if (char === '"' || char === "'") {
      quote = char
      continue
    }
    if (char === '>') return cursor + 1
  }
  return -1
}

const readElementName = (html, index) => {
  let cursor = index + 1
  const endTag = html[cursor] === '/'
  if (endTag) cursor++
  if (!NAME_START.test(html[cursor] || '')) return null
  const start = cursor
  while (cursor < html.length && NAME_CHAR.test(html[cursor])) cursor++
  if (!isDelimiter(html[cursor])) return null
  return { name: html.slice(start, cursor).toLowerCase(), endTag }
}

const isTagOpen = (html, index) => {
  const next = html[index + 1]
  return next === '/' || next === '!' || NAME_START.test(next || '')
}

const rawCloseAt = (html, from, name) => {
  const closer = new RegExp(`</${name}`, 'gi')
  closer.lastIndex = from
  let match = closer.exec(html)
  while (match) {
    const after = match.index + match[0].length
    if (isDelimiter(html[after])) return endOfTagFrom(html, after)
    match = closer.exec(html)
  }
  return -1
}

const scriptEndAt = (html, from) => {
  let cursor = from
  let state = 'data'
  while (cursor < html.length) {
    const mark = html.indexOf('<', cursor)
    if (state !== 'data') {
      const dash = html.indexOf('-->', cursor)
      if (dash !== -1 && (mark === -1 || dash < mark)) {
        cursor = dash + 3
        state = 'data'
        continue
      }
    }
    if (mark === -1) return -1
    const closing = html[mark + 1] === '/'
    const opened = mark + 1 + SCRIPT_NAME.length
    const closed = mark + 2 + SCRIPT_NAME.length
    if (
      state !== 'double' &&
      closing &&
      nameAt(html, mark + 2, SCRIPT_NAME) &&
      isDelimiter(html[closed])
    ) {
      return endOfTagFrom(html, closed)
    }
    if (
      state === 'escaped' &&
      !closing &&
      nameAt(html, mark + 1, SCRIPT_NAME) &&
      isDelimiter(html[opened])
    ) {
      state = 'double'
      cursor = opened + 1
      continue
    }
    if (
      state === 'double' &&
      closing &&
      nameAt(html, mark + 2, SCRIPT_NAME) &&
      isDelimiter(html[closed])
    ) {
      state = 'escaped'
      cursor = closed + 1
      continue
    }
    if (state === 'data' && html.startsWith(COMMENT_OPEN, mark)) {
      let after = mark + COMMENT_OPEN.length
      while (html[after] === '-') after++
      if (html[after] === '>') {
        cursor = after + 1
        continue
      }
      state = 'escaped'
      cursor = after
      continue
    }
    cursor = mark + 1
  }
  return -1
}

const htmlRules = stack => {
  const parent = stack[stack.length - 1]
  return parent.ns === 'html' || parent.integration
}

const pushForeign = (stack, name) => {
  const parent = stack[stack.length - 1]
  if (parent.ns === 'html' || parent.integration) {
    if (name === 'svg' || name === 'math') {
      stack.push({ name, ns: name, integration: false })
    }
    return
  }
  stack.push({
    name,
    ns: parent.ns,
    integration: parent.ns === 'svg' && SVG_INTEGRATION.has(name)
  })
}

const popForeign = (stack, name) => {
  for (let index = stack.length - 1; index > 0; index--) {
    if (stack[index].name !== name) continue
    stack.length = index
    return
  }
}

const popToHtmlBoundary = stack => {
  while (stack.length > 1) {
    const top = stack[stack.length - 1]
    if (top.ns === 'html' || top.integration) return
    stack.pop()
  }
}

const breaksOut = pending =>
  pending.endTag
    ? pending.name === 'br' || pending.name === 'p'
    : HTML_BREAKOUT.has(pending.name)

const isDoctype = (html, index) =>
  html.slice(index, index + DOCTYPE_OPEN.length).toLowerCase() === DOCTYPE_OPEN

const cachedIndex = (html, from, needle, slot) => {
  if (slot.index === undefined || (slot.index >= 0 && slot.index < from)) {
    slot.index = html.indexOf(needle, from)
  }
  return slot.index
}

const commentEnd = (html, from, normalSlot, bangSlot) => {
  const normal = cachedIndex(html, from, COMMENT_CLOSE, normalSlot)
  const bang = cachedIndex(html, from, '--!>', bangSlot)
  if (normal === -1) return bang === -1 ? -1 : bang + 4
  if (bang === -1 || normal <= bang) return normal + COMMENT_CLOSE.length
  return bang + 4
}

const htmlOutsideComments = html => {
  if (!html.includes('<!')) return html
  const parts = []
  let mark = 0
  let cursor = 0
  let state = 'text'
  let quote = ''
  let raw = ''
  let pending = null
  let afterEquals = false
  let tagEnd = -1
  const stack = [{ name: '#document', ns: 'html', integration: false }]
  const endOfTag = () => {
    if (tagEnd < cursor) tagEnd = html.indexOf('>', cursor)
    return tagEnd
  }
  const normalCloser = {}
  const bangCloser = {}
  while (cursor < html.length) {
    if (state === 'raw') {
      if (raw === 'plaintext') break
      const close =
        raw === SCRIPT_NAME
          ? scriptEndAt(html, cursor)
          : rawCloseAt(html, cursor, raw)
      if (close === -1) break
      cursor = close
      raw = ''
      state = 'text'
      continue
    }
    if (state === 'comment') {
      const end = commentEnd(html, cursor, normalCloser, bangCloser)
      if (end === -1) return parts.join('')
      parts.push(' ')
      mark = end
      cursor = end
      state = 'text'
      continue
    }
    if (state === 'quote') {
      const end = html.indexOf(quote, cursor)
      if (end === -1) break
      cursor = end + 1
      state = 'tag'
      afterEquals = false
      continue
    }
    if (state === 'tag') {
      if (afterEquals) {
        const char = html[cursor]
        if (char === '"' || char === "'") {
          quote = char
          state = 'quote'
          afterEquals = false
          cursor++
          continue
        }
        if (isHtmlSpace(char)) {
          cursor++
          continue
        }
        if (!char) break
        endOfTag()
        const gap = html.slice(cursor, tagEnd === -1 ? html.length : tagEnd)
        const space = gap.search(HTML_SPACE)
        const stop = space === -1 ? tagEnd : cursor + space
        if (stop === -1) break
        cursor = stop
        afterEquals = false
        if (html[cursor] !== '>') continue
      }
      endOfTag()
      if (tagEnd === -1) break
      const eq = html.slice(cursor, tagEnd).indexOf('=')
      if (eq !== -1) {
        cursor += eq + 1
        afterEquals = true
        continue
      }
      cursor = tagEnd + 1
      if (pending && pending.endTag) popForeign(stack, pending.name)
      else if (pending && html[tagEnd - 1] !== '/') { pushForeign(stack, pending.name) }
      state = raw ? 'raw' : 'text'
      pending = null
      afterEquals = false
      continue
    }
    const open = html.indexOf('<', cursor)
    if (open === -1) break
    cursor = open
    if (html.startsWith(COMMENT_OPEN, cursor)) {
      parts.push(html.slice(mark, cursor))
      if (html[cursor + COMMENT_OPEN.length] === '>') {
        parts.push(' ')
        cursor += COMMENT_OPEN.length + 1
        mark = cursor
        continue
      }
      if (html.startsWith('->', cursor + COMMENT_OPEN.length)) {
        parts.push(' ')
        cursor += COMMENT_OPEN.length + 2
        mark = cursor
        continue
      }
      state = 'comment'
      cursor += COMMENT_OPEN.length
      if (cursor >= html.length) return parts.join('')
      continue
    }
    if (html[cursor + 1] === '!' && !isDoctype(html, cursor)) {
      if (
        stack[stack.length - 1].ns !== 'html' &&
        html.startsWith(CDATA_OPEN, cursor)
      ) {
        const end = html.indexOf(']]>', cursor + CDATA_OPEN.length)
        cursor = end === -1 ? html.length : end + 3
        continue
      }
      const end = html.indexOf('>', cursor + 2)
      parts.push(html.slice(mark, cursor))
      parts.push(' ')
      if (end === -1) return parts.join('')
      mark = end + 1
      cursor = mark
      continue
    }
    if (isTagOpen(html, cursor)) {
      pending = readElementName(html, cursor)
      if (pending && !htmlRules(stack) && breaksOut(pending)) {
        popToHtmlBoundary(stack)
      }
      raw =
        pending &&
        !pending.endTag &&
        htmlRules(stack) &&
        RAW_TEXT_NAMES.has(pending.name)
          ? pending.name
          : ''
      state = 'tag'
      afterEquals = false
    }
    cursor++
  }
  parts.push(html.slice(mark))
  return parts.join('')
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
    let inner = pattern
    let source = value
    if (inner && inner.type === OPEN_GRAPH) inner = inner.pattern
    if (inner && inner.type === OUTSIDE_COMMENTS) {
      source = htmlOutsideComments(source)
      inner = inner.pattern
    }
    let matched = false
    if (inner instanceof RegExp) {
      matched = inner.test(source)
    } else if (inner && inner.type === 'contains') {
      matched = containsLiteral(inner.value)
    } else if (inner) {
      matched = lowerValue.indexOf(String(inner).toLowerCase()) !== -1
    }
    if (!matched) return false
    if (pattern && pattern.type === OPEN_GRAPH && hasPostOpenGraph(value)) {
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

const compileTextPattern = rule => {
  let pattern =
    rule.contains !== undefined
      ? { type: 'contains', value: rule.contains.toLowerCase() }
      : createRegExp(rule.regex, rule.flags ?? 'i')
  if (rule.outsideComments) pattern = { type: OUTSIDE_COMMENTS, pattern }
  if (!rule.unlessOpenGraph) return pattern
  return { type: OPEN_GRAPH, pattern }
}

const compileTextDetection = (detection, getPatternTester) => {
  const patterns = detection.rules.map(compileTextPattern)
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
  html: detection => compileTextDetection(detection, ({ htmlHas }) => htmlHas),
  url: detection => compileTextDetection(detection, ({ urlHas }) => urlHas),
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

const compileDetection = detection => {
  const statusCodes = detection.statusCodes
  if (detection.type === 'asn' && statusCodes !== undefined) {
    throw new TypeError('An asn detection cannot be gated by statusCodes')
  }
  const compiled = DETECTION_COMPILERS[detection.type](detection)
  return gateByHeaders(
    gateByStatusCodes(compiled, statusCodes),
    detection.unlessHeaders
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

const gateByHeaders = (compiled, unlessHeaders) => {
  if (!Array.isArray(unlessHeaders) || unlessHeaders.length === 0) {
    return compiled
  }
  const innerMatches = compiled.matches
  const isVetoed = ({ getHeader }) =>
    unlessHeaders.some(name => getHeader(name) != null)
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
      detection: compileDetection(detection)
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

const detectWithProviders = (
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

  const context = {
    getHeader,
    headerNames,
    hasCookie,
    htmlHas,
    urlHas,
    statusCode,
    asn
  }

  for (const { provider, detection } of detections) {
    if (detection.domain || detection.domainWithoutSuffix) {
      const parsed = getParsedUrl()
      if (!parsed) continue
      if (detection.domain && detection.domain !== parsed.domain) continue
      if (
        detection.domainWithoutSuffix &&
        detection.domainWithoutSuffix !== parsed.domainWithoutSuffix
      ) {
        continue
      }
    }
    if (!detection.matches(context)) continue
    return createResult(
      true,
      provider,
      DETECTION[detection.type] || detection.type,
      detection.technique
    )
  }

  return createResult(false, null, null)
}

const COMPILED_PROVIDERS = compileProviders(providersData)

const toAsn = asn => {
  const body = String(asn).trim().replace(/^AS/i, '')
  if (body === '') return undefined
  return Number(body)
}

const asString = value => (typeof value === 'string' ? value : undefined)

const withoutByteOrderMark = value => {
  if (typeof value !== 'string') return undefined
  return value.startsWith(BYTE_ORDER_MARK)
    ? value.slice(BYTE_ORDER_MARK.length)
    : value
}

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

module.exports = isAntibot
module.exports.debug = debug
module.exports.createTestPattern = createTestPattern
module.exports.createHasCookie = createHasCookie
module.exports.createDetector = createDetector
