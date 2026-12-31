'use strict'

const liveTags = require('./live-tags')

const { SCRIPTING_CLOSINGS } = liveTags

const isPlainScript = ({ name, attributes }) =>
  name === 'script' &&
  (attributes.size === 0 ||
    (attributes.size === 1 && attributes.get('type') === 'module'))

const hasInlineScript = (html, text, pattern) => {
  if (!html.includes(text)) return false
  for (const tag of liveTags(html, SCRIPTING_CLOSINGS)) {
    if (!isPlainScript(tag)) continue
    const { start, end } = tag
    const openingEnd = html.indexOf('>', start)
    if (openingEnd === -1) continue
    const body = html.slice(openingEnd + 1, end)
    if (body.includes(text) && pattern.test(body)) return true
  }
  return false
}

module.exports = hasInlineScript
