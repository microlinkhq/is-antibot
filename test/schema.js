'use strict'

const fs = require('fs')
const path = require('path')
const test = require('ava')

const schema = require('../src/schema.json')
const providers = require('../src/providers.json')

const resolveRef = (root, ref) => {
  if (!ref.startsWith('#/')) {
    throw new Error(`Unsupported ref: ${ref}`)
  }
  return ref
    .slice(2)
    .split('/')
    .reduce((acc, key) => acc[key], root)
}

const validate = (value, definition, root, path = '$') => {
  if (definition.$ref) {
    return validate(value, resolveRef(root, definition.$ref), root, path)
  }

  if (definition.oneOf) {
    const matches = definition.oneOf.filter(
      option => validate(value, option, root, path).length === 0
    )
    return matches.length === 1
      ? []
      : [`${path} should match exactly one schema in oneOf`]
  }

  const errors = []

  if (
    definition.if &&
    validate(value, definition.if, root, path).length === 0
  ) {
    errors.push(...validate(value, definition.then, root, path))
  }

  if (
    definition.not &&
    validate(value, definition.not, root, path).length === 0
  ) {
    errors.push(`${path} should not match the forbidden shape`)
  }

  if (definition.type === 'object') {
    if (typeof value !== 'object' || value === null || Array.isArray(value)) {
      return [`${path} should be an object`]
    }
    for (const required of definition.required || []) {
      if (!(required in value)) {
        errors.push(`${path} is missing required property "${required}"`)
      }
    }
    if (definition.additionalProperties === false) {
      const allowed = new Set(Object.keys(definition.properties || {}))
      for (const key of Object.keys(value)) {
        if (!allowed.has(key)) {
          errors.push(`${path}.${key} is not allowed`)
        }
      }
    }
    for (const [key, propertySchema] of Object.entries(
      definition.properties || {}
    )) {
      if (key in value) {
        errors.push(
          ...validate(value[key], propertySchema, root, `${path}.${key}`)
        )
      }
    }
    return errors
  }

  if (definition.type === 'array') {
    if (!Array.isArray(value)) {
      return [`${path} should be an array`]
    }
    if (
      definition.minItems !== undefined &&
      value.length < definition.minItems
    ) {
      errors.push(
        `${path} should contain at least ${definition.minItems} items`
      )
    }
    if (definition.items) {
      value.forEach((item, index) => {
        errors.push(
          ...validate(item, definition.items, root, `${path}[${index}]`)
        )
      })
    }
    return errors
  }

  if (definition.type === 'string') {
    if (typeof value !== 'string') {
      return [`${path} should be a string`]
    }
    if (definition.pattern && !new RegExp(definition.pattern).test(value)) {
      errors.push(`${path} does not match pattern ${definition.pattern}`)
    }
    if (
      definition.minLength !== undefined &&
      value.length < definition.minLength
    ) {
      errors.push(
        `${path} should be at least ${definition.minLength} characters`
      )
    }
    if (definition.format === 'regex') {
      try {
        // eslint-disable-next-line no-new
        new RegExp(value)
      } catch {
        errors.push(`${path} should contain a valid regex pattern`)
      }
    }
  }

  if (definition.type === 'integer') {
    if (!Number.isInteger(value)) {
      errors.push(`${path} should be an integer`)
    }
  }

  if (definition.enum && !definition.enum.includes(value)) {
    errors.push(`${path} should be one of: ${definition.enum.join(', ')}`)
  }

  if (definition.const !== undefined && value !== definition.const) {
    errors.push(`${path} should be exactly ${definition.const}`)
  }

  return errors
}

test('typescript ProviderName matches the catalog', t => {
  const dts = fs.readFileSync(path.join(__dirname, '../src/index.d.ts'), 'utf8')
  const block = dts.match(/type ProviderName =([\s\S]*?)interface Input/)
  t.truthy(block, 'ProviderName union is present')
  const names = [...block[1].matchAll(/'([^']+)'/g)].map(([, name]) => name)
  t.deepEqual(
    names,
    providers.providers.map(({ name }) => name)
  )
})

test('typescript DetectorDetection matches the schema detection keys', t => {
  const dts = fs.readFileSync(path.join(__dirname, '../src/index.d.ts'), 'utf8')
  const [, body] = dts.match(/interface DetectorDetection \{([\s\S]*?)\n {2}\}/)
  const keys = [...body.matchAll(/^ {4}(\w+)\??:/gm)].map(([, key]) => key)
  t.deepEqual(
    keys.sort(),
    Object.keys(schema.$defs.detection.properties).sort()
  )
})

test('typescript HeaderVeto matches the schema', t => {
  const dts = fs.readFileSync(path.join(__dirname, '../src/index.d.ts'), 'utf8')
  const [, union] = dts.match(/type HeaderVeto =((?:\n {4}\| .+)+)/)
  const members = [...union.matchAll(/\| (.+)/g)].map(([, member]) => member)

  const { oneOf } = schema.$defs.detection.properties.unlessHeaders.items
  const expected = oneOf.map(option => {
    if (!option.$ref) return option.type
    const { properties, required } = resolveRef(schema, option.$ref)
    const fields = Object.entries(properties).map(
      ([key, { type }]) => `${key}${required.includes(key) ? '' : '?'}: ${type}`
    )
    return `{ ${fields.join('; ')} }`
  })

  t.deepEqual(members, expected)
  t.regex(dts, /unlessHeaders\?: HeaderVeto\[\]/)
})

test('providers json conforms to providers schema', t => {
  const errors = validate(providers, schema, schema)
  t.deepEqual(errors, [])
})

const validateProvider = provider =>
  validate(provider, schema.$defs.provider, schema)

test('provider requires label and category', t => {
  const detections = [
    {
      type: 'html',
      technique: 'javascript',
      rules: [{ contains: 'challenge' }]
    }
  ]

  t.deepEqual(validateProvider({ name: 'acme', detections }), [
    '$ is missing required property "label"',
    '$ is missing required property "category"'
  ])

  t.deepEqual(
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'waf',
      detections
    }),
    ['$.category should be one of: antibot, captcha, platform']
  )

  t.deepEqual(
    validateProvider({
      name: 'acme',
      label: '',
      category: 'antibot',
      detections
    }),
    ['$.label should be at least 1 characters']
  )

  t.deepEqual(
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections
    }),
    []
  )
})

test('detection requires technique', t => {
  t.deepEqual(
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [{ type: 'html', rules: [{ contains: 'challenge' }] }]
    }),
    ['$.detections[0] is missing required property "technique"']
  )

  t.deepEqual(
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [
        { type: 'html', technique: 'browser', rules: [{ contains: 'x' }] }
      ]
    }),
    [
      '$.detections[0].technique should be one of: javascript, captcha, waf, cookie'
    ]
  )
})

test('asn detection takes integer asn rules and no statusCodes', t => {
  const provider = detection =>
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [{ type: 'asn', technique: 'waf', ...detection }]
    })

  t.deepEqual(provider({ rules: [{ asn: 64500 }] }), [])
  t.deepEqual(provider({ rules: [{ asn: 64500 }], fallback: true }), [])
  t.deepEqual(provider({ rules: [{ asn: 64500 }], fallback: false }), [
    '$.detections[0].fallback should be exactly true'
  ])
  t.deepEqual(provider({ rules: [{ asn: 64500 }], statusCodes: [403] }), [
    '$.detections[0] should not match the forbidden shape'
  ])
  t.deepEqual(provider({ rules: [{ asn: '64500' }] }), [
    '$.detections[0].rules[0].asn should be an integer',
    '$.detections[0].rules[0] should match exactly one schema in oneOf'
  ])
  t.deepEqual(provider({ rules: [{ contains: 'x' }] }), [
    '$.detections[0].rules[0] is missing required property "asn"',
    '$.detections[0].rules[0].contains is not allowed'
  ])
})

for (const [key, header, emptyNameError] of [
  ['requiredHeaders', 'cf-ray', 'should be at least 1 characters'],
  [
    'unlessHeaders',
    'x-failure-reason',
    'should match exactly one schema in oneOf'
  ]
]) {
  test(`${key} lists at least one non-empty header name`, t => {
    const provider = detection =>
      validateProvider({
        name: 'acme',
        label: 'Acme',
        category: 'antibot',
        detections: [
          {
            type: 'headers',
            technique: 'waf',
            rules: [{ header: 'server', equals: 'edge' }],
            ...detection
          }
        ]
      })

    t.deepEqual(provider({ [key]: [header] }), [])
    t.deepEqual(provider({ [key]: [] }), [
      `$.detections[0].${key} should contain at least 1 items`
    ])
    t.deepEqual(provider({ [key]: [''] }), [
      `$.detections[0].${key}[0] ${emptyNameError}`
    ])
  })
}

test('unlessHeaders takes a header name or a rule on its value', t => {
  const provider = unlessHeaders =>
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [
        {
          type: 'headers',
          technique: 'waf',
          rules: [{ header: 'server', equals: 'edge' }],
          unlessHeaders
        }
      ]
    })

  t.deepEqual(provider([{ header: 'content-length', equals: '0' }]), [])
  t.deepEqual(provider([{ header: 'content-type', regex: '^text/plain' }]), [])
  t.not(provider([{ contains: 'x' }]).length, 0)
  t.not(provider([{ header: 'content-length' }]).length, 0)
})

test('unlessHtml lists at least one non-empty text', t => {
  const provider = detection =>
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [
        {
          type: 'html',
          technique: 'waf',
          rules: [{ contains: '<title>Shell</title>' }],
          ...detection
        }
      ]
    })

  t.deepEqual(provider({ unlessHtml: ['"status":"ERROR"'] }), [])
  t.deepEqual(provider({ unlessHtml: [] }), [
    '$.detections[0].unlessHtml should contain at least 1 items'
  ])
  t.deepEqual(provider({ unlessHtml: [''] }), [
    '$.detections[0].unlessHtml[0] should be at least 1 characters'
  ])
})

test('regex rule sets metaRefresh or unlessOpenGraph, not both', t => {
  const provider = options =>
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [
        {
          type: 'html',
          technique: 'waf',
          rules: [{ regex: 'wall', ...options }]
        }
      ]
    })

  t.deepEqual(provider({ metaRefresh: true }), [])
  t.deepEqual(provider({ unlessOpenGraph: true }), [])
  t.deepEqual(provider({ metaRefresh: true, unlessOpenGraph: true }), [
    '$.detections[0].rules[0] should match exactly one schema in oneOf'
  ])
})

test('inlineScriptContains names a text and excludes the other readers', t => {
  const provider = options =>
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [
        {
          type: 'html',
          technique: 'javascript',
          rules: [{ regex: 'wall', ...options }]
        }
      ]
    })
  const rejected = [
    '$.detections[0].rules[0] should match exactly one schema in oneOf'
  ]

  t.deepEqual(provider({ inlineScriptContains: 'solve' }), [])
  for (const invalid of [
    { inlineScriptContains: '' },
    { inlineScriptContains: 'solve', flags: 'g' },
    { inlineScriptContains: 'solve', metaRefresh: true },
    { inlineScriptContains: 'solve', unlessOpenGraph: true }
  ]) {
    t.deepEqual(provider(invalid), rejected, JSON.stringify(invalid))
  }
})

test('scriptPath rule is an absolute path that names a file', t => {
  const provider = scriptPath =>
    validateProvider({
      name: 'acme',
      label: 'Acme',
      category: 'antibot',
      detections: [
        { type: 'html', technique: 'javascript', rules: [{ scriptPath }] }
      ]
    })

  t.deepEqual(provider('/cdn/challenge'), [])
  for (const invalid of ['cdn/challenge', '/cdn/', '/', '']) {
    t.deepEqual(
      provider(invalid),
      ['$.detections[0].rules[0] should match exactly one schema in oneOf'],
      invalid
    )
  }
})
