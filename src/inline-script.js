'use strict'

const liveTags = require('./live-tags')

const { SCRIPTING_CLOSINGS } = liveTags

const RUNNABLE_TYPE =
  /^(?:|[\t\n\f\r ]*(?:module|(?:text|application)\/(?:x-)?(?:java|ecma)script|text\/(?:javascript1\.[0-5]|jscript|livescript))[\t\n\f\r ]*)$/i

const isPlainScript = ({ name, attributes }) =>
  name === 'script' &&
  (attributes.size === 0 ||
    (attributes.size === 1 && RUNNABLE_TYPE.test(attributes.get('type'))))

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
