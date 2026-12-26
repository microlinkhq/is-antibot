'use strict'

const { default: got } = require('got')

const isAntibot = require('../src')

const url = 'https://www.linkedin.com/in/kikobeats/'
const headers = { 'user-agent': 'curl/7.81.0' }

const report = (client, status, { detected, provider }) =>
  console.log(`\n[ ${client} version ]

  status: ${status}
detected: ${detected}
provider: ${provider}`)

got(url, { headers, throwHttpErrors: false }).then(response =>
  report('got', response.statusCode, isAntibot(response))
)

fetch(url, { headers }).then(async response => {
  const result = isAntibot({
    headers: response.headers,
    statusCode: response.status,
    html: await response.text(),
    url: response.url
  })

  report('fetch', response.status, result)
})
