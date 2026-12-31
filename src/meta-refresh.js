'use strict'

const liveTags = require('./live-tags')

const IMMEDIATE_REFRESH =
  /^\s*(?:0+(?:\.[\d.]*)?|\.[\d.]*)(?:\s*[;,]\s*|\s+)(?:url\s*=\s*)?["']?/i
const REFRESH_HINT = /http-equiv/i

const refreshTarget = attributes => {
  if (attributes.get('http-equiv')?.toLowerCase() !== 'refresh') return
  const content = attributes.get('content') ?? ''
  const prefix = IMMEDIATE_REFRESH.exec(content)
  if (prefix) return content.slice(prefix[0].length).replaceAll('&amp;', '&')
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
