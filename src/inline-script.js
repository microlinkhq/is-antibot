'use strict'

const liveTags = require('./live-tags')

const { SCRIPTING_CLOSINGS } = liveTags

const hasInlineScript = (html, text, pattern) => {
  if (!html.includes(text)) return false
  for (const { name, attributes, start, end } of liveTags(
    html,
    SCRIPTING_CLOSINGS
  )) {
    if (name !== 'script' || attributes.size > 0) continue
    const openingEnd = html.indexOf('>', start)
    if (openingEnd === -1) continue
    const body = html.slice(openingEnd + 1, end)
    if (body.includes(text) && pattern.test(body)) return true
  }
  return false
}

module.exports = hasInlineScript
