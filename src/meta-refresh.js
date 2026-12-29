'use strict'

const MARKUP_OPENING = /<(?:(!--)|([!?])|(\/?)([a-z][^\s/>]*))/gi
const ATTRIBUTE =
  /[\s/]*([^\s/>][^\s/=>]*)(?:\s*=\s*(?:"([^"]*)"|'([^']*)'|["'][\s\S]*|([^\s>]+)))?/y
const COMMENT_END = /--!?>/g
const ABRUPT_COMMENT_END = /-?>/y
const IMMEDIATE_REFRESH =
  /^\s*0(?:\.[\d.]*)?(?:\s*[;,]\s*|\s+)(?:url\s*=\s*)?["']?/i
const REFRESH_HINT = /http-equiv/i

const RAW_TEXT_CLOSINGS = new Map(
  [
    'script',
    'style',
    'textarea',
    'title',
    'xmp',
    'iframe',
    'noembed',
    'noframes'
  ].map(name => [name, new RegExp(`</${name}(?=[\\s/>])`, 'gi')])
)

const endOf = (pattern, html, from) => {
  pattern.lastIndex = from
  return pattern.test(html) ? pattern.lastIndex : html.length
}

const commentEnd = (html, from) => {
  ABRUPT_COMMENT_END.lastIndex = from
  return ABRUPT_COMMENT_END.test(html)
    ? ABRUPT_COMMENT_END.lastIndex
    : endOf(COMMENT_END, html, from)
}

const readAttributes = (html, from) => {
  const attributes = new Map()
  let end = from
  let match
  ATTRIBUTE.lastIndex = from
  while ((match = ATTRIBUTE.exec(html))) {
    const [, name, doubleQuoted, singleQuoted, unquoted] = match
    const lowerName = name.toLowerCase()
    if (!attributes.has(lowerName)) {
      attributes.set(lowerName, doubleQuoted ?? singleQuoted ?? unquoted ?? '')
    }
    end = ATTRIBUTE.lastIndex
  }
  return { attributes, end: endOf(/>/g, html, end) }
}

const refreshTarget = attributes => {
  if (attributes.get('http-equiv')?.toLowerCase() !== 'refresh') return
  const content = attributes.get('content') ?? ''
  const prefix = IMMEDIATE_REFRESH.exec(content)
  if (prefix) return content.slice(prefix[0].length).replaceAll('&amp;', '&')
}

function * liveTags (html) {
  let templateDepth = 0
  let position = 0
  let match
  while (true) {
    MARKUP_OPENING.lastIndex = position
    if (!(match = MARKUP_OPENING.exec(html))) return
    const [, comment, declaration, slash, rawName] = match
    position = MARKUP_OPENING.lastIndex
    if (comment) {
      position = commentEnd(html, position)
    } else if (declaration) {
      position = endOf(/>/g, html, position)
    } else {
      const name = rawName.toLowerCase()
      const { attributes, end } = readAttributes(html, position)
      position = end
      if (name === 'template') {
        templateDepth = Math.max(0, templateDepth + (slash ? -1 : 1))
      } else if (!slash) {
        if (name === 'plaintext') return
        if (templateDepth === 0) yield { name, attributes }
        const closing = RAW_TEXT_CLOSINGS.get(name)
        if (closing) {
          closing.lastIndex = position
          position = closing.exec(html)?.index ?? html.length
        }
      }
    }
  }
}

const hasImmediateRefresh = (html, target) => {
  if (!REFRESH_HINT.test(html)) return false
  for (const { name, attributes } of liveTags(html)) {
    if (name !== 'meta') continue
    const url = refreshTarget(attributes)
    if (url !== undefined && target.test(url)) return true
  }
  return false
}

module.exports = hasImmediateRefresh
