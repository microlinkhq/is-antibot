'use strict'

const liveTags = require('./live-tags')

const ANY_SITE = 'https://site.invalid'

const pathOf = src => {
  if (!URL.canParse(src, ANY_SITE)) return
  const { protocol, pathname } = new URL(src, ANY_SITE)
  if (protocol === 'https:' || protocol === 'http:') return pathname
}

const createLoadsScript = path => {
  const fileName = path.slice(path.lastIndexOf('/') + 1)
  return html => {
    if (!html.includes(fileName)) return false
    for (const { name, attributes } of liveTags(html)) {
      if (name !== 'script') continue
      const src = attributes.get('src')
      if (src !== undefined && pathOf(src) === path) return true
    }
    return false
  }
}

module.exports = createLoadsScript
