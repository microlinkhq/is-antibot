'use strict'

const { default: got } = require('got')

const isAntibot = require('../src')

const url = 'https://www.linkedin.com/in/kikobeats/'
const headers = { 'user-agent': 'curl/7.81.0' }

got(url, { headers, throwHttpErrors: false }).then(response => {
  const result = isAntibot(response)

  console.log(`\n[ got version ]

  status: ${response.statusCode}
detected: ${result.detected}
provider: ${result.provider}`)
})

fetch(url, { headers }).then(async response => {
  const result = isAntibot({
    headers: response.headers,
    statusCode: response.status,
    html: await response.text(),
    url: response.url
  })

  console.log(`\n[ fetch version ]

  status: ${response.status}
detected: ${result.detected}
provider: ${result.provider}`)
})
