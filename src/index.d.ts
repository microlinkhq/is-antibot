type HeadersLike =
  | { get(name: string): string | null | undefined }
  | Record<string, string | string[] | undefined>

declare namespace isAntibot {
  type Detection =
    | 'headers'
    | 'cookies'
    | 'html'
    | 'url'
    | 'statusCode'
    | 'asn'
  type Technique = 'javascript' | 'captcha' | 'waf' | 'cookie'
  type ProviderName =
    | 'cloudflare'
    | 'kinsta'
    | 'vercel'
    | 'akamai'
    | 'datadome'
    | 'perimeterx'
    | 'shapesecurity'
    | 'kasada'
    | 'imperva'
    | 'reblaze'
    | 'cdnfly'
    | 'cheq'
    | 'sucuri'
    | 'threatmetrix'
    | 'meetrics'
    | 'ocule'
    | 'litespeed'
    | 'imunify360'
    | 'myra'
    | 'ddos-guard'
    | 'f5'
    | 'edgeone'
    | 'oneshield'
    | 'recaptcha'
    | 'hcaptcha'
    | 'funcaptcha'
    | 'geetest'
    | 'cloudflare-turnstile'
    | 'friendly-captcha'
    | 'captcha-eu'
    | 'qcloud-captcha'
    | 'aliexpress-captcha'
    | 'houzz'
    | 'reddit'
    | 'google'
    | 'linkedin'
    | 'instagram'
    | 'facebook'
    | 'youtube'
    | 'amazon'
    | 'ncbi'
    | 'newgrounds'
    | 'ozon'
    | 'anubis'
    | 'fullstory-challenge'
    | 'aws-waf'
    | 'weibo'
    | 'dribbble'
    | 'douban'
    | 'automattic'
    | 'yewtu'
    | 'elsevier'
    | 'cloudfront'
    | 'hostinger'
    | 'siteground'
    | 'tiktok'
    | 'baidu'
    | 'zhihu'
    | 'azure-waf'
    | 'wangsu'
    | 'knownsec'
    | 'alibaba-waf'

  interface Input {
    headers?: HeadersLike
    html?: string
    body?: string
    url?: string
    statusCode?: number
    status?: number
    asn?: number | string
  }

  interface Result {
    detected: boolean
    provider: ProviderName | string | null
    detection: Detection | null
    technique: Technique | null
  }

  type DetectionRule =
    | { header: string; equals: string }
    | { header: string; startsWith: string }
    | { header: string; exists: true; except?: string }
    | { header: string; oneOf: string[] }
    | { header: string; regex: string; flags?: string }
    | { headerNamePattern: string; flags?: string }
    | { cookie: string }
    | { contains: string }
    | { regex: string; flags?: string; metaRefresh?: true }
    | { regex: string; flags?: string; inlineScriptContains: string }
    | { scriptPath: string }
    | { status: number }
    | { asn: number }

  type HeaderVeto =
    | string
    | { header: string; equals: string }
    | { header: string; regex: string; flags?: string }

  interface DetectorDetection {
    type: 'headers' | 'cookies' | 'html' | 'url' | 'status_code' | 'asn'
    technique?: Technique
    domain?: string
    domainWithoutSuffix?: string
    fallback?: true
    statusCodes?: number[]
    requiredHeaders?: string[]
    unlessHeaders?: HeaderVeto[]
    unlessHtml?: string[]
    rules: DetectionRule[]
  }

  interface DetectorProvider {
    name: string
    detections: DetectorDetection[]
  }

  function inTurns(input?: Input, opts?: { sliceMs?: number }): Promise<Result>

  function createDetector(config?: {
    providers?: DetectorProvider[]
  }): (input?: Input) => Result

  function createHasCookie(
    headers: HeadersLike,
    getHeader?: (name: string) => string | string[] | null | undefined
  ): (patternList: string | readonly string[]) => boolean

  function createTestPattern(
    value?: string | null
  ): (
    pattern: string | RegExp | { type: 'contains'; value: string }
  ) => boolean

  const debug: {
    (...args: unknown[]): void
    [level: string]: (...args: unknown[]) => void
  }
}

declare function isAntibot(input?: isAntibot.Input): isAntibot.Result

export = isAntibot
