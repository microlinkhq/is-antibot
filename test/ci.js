'use strict'

const test = require('ava')
const path = require('path')
const fs = require('fs')
const { execFileSync } = require('child_process')

const { engines } = require('../package.json')

const WORKFLOWS_PATH = path.join(__dirname, '../.github/workflows')

const readWorkflows = () =>
  fs
    .readdirSync(WORKFLOWS_PATH)
    .map(file => fs.readFileSync(path.join(WORKFLOWS_PATH, file), 'utf8'))

test('a workflow that runs the tests runs them on the oldest Node.js too', t => {
  const [oldest] = engines.node.match(/\d+\.\d+/)
  const testingWorkflows = readWorkflows().filter(yaml =>
    yaml.includes('pnpm test\n')
  )
  t.true(testingWorkflows.length > 0)
  for (const yaml of testingWorkflows) {
    t.true(yaml.includes(`node-version: ${oldest}.0\n`))
    t.true(yaml.includes('run: npm run test:oldest\n'))
  }
})

test('the benchmark can load the test helpers without ava', t => {
  t.notThrows(() =>
    execFileSync(process.execPath, ['-e', "require('./util')"], {
      cwd: __dirname,
      stdio: 'ignore'
    })
  )
})
