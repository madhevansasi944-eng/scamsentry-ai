export type Result = { score: number; label: 'Safe' | 'Suspicious' | 'Dangerous'; reasons: string[] }

const BAD_TLDS = ['.xyz', '.top', '.click', '.work', '.zip', '.icu', '.tk', '.gq', '.cf']
const SHORTENERS = ['bit.ly', 'tinyurl.com', 't.co', 'goo.gl', 'is.gd', 'cutt.ly', 'rb.gy']
const BRANDS = ['paypal', 'amazon', 'google', 'microsoft', 'apple', 'netflix', 'sbi', 'hdfc', 'icici', 'paytm', 'phonepe', 'facebook']
const WORDS: [RegExp, number, string][] = [
  [/\b(urgent|immediately|act now|within 24 hours|last warning)\b/i, 15, 'Uses urgent wording to rush you'],
  [/\b(otp|one[- ]time password|cvv|pin|password)\b/i, 25, 'Asks for a password, PIN or OTP'],
  [/\b(winner|won|prize|lottery|reward|gift card)\b/i, 20, 'Promises a prize or reward'],
  [/\b(account (is )?(blocked|suspended|locked)|kyc|verify your account)\b/i, 20, 'Claims a problem with your account'],
  [/\b(send money|wire transfer|bitcoin|crypto|upi)\b/i, 15, 'Asks for a payment or transfer'],
]

function checkUrl(raw: string, reasons: string[]): number {
  let score = 0
  let url: URL
  try { url = new URL(raw.startsWith('http') ? raw : 'https://' + raw) } catch { reasons.push('Malformed link: the address looks broken or disguised'); return 30 }
  const host = url.hostname.toLowerCase()
  if (/^\d{1,3}(\.\d{1,3}){3}$/.test(host)) { score += 35; reasons.push('Uses a raw IP address instead of a name') }
  if (url.protocol === 'http:') { score += 10; reasons.push('Not using secure HTTPS') }
  if (BAD_TLDS.some(t => host.endsWith(t))) { score += 20; reasons.push('Uses a domain ending often seen in scams') }
  if (SHORTENERS.includes(host)) { score += 20; reasons.push('Shortened link hides the real destination') }
  if (host.includes('xn--')) { score += 25; reasons.push('Look-alike characters in the domain') }
  if (/(login|signin|verify|secure|account|update|wallet)/i.test(url.pathname + url.search)) { score += 10; reasons.push('Link looks like a login or account page') }
  if (url.port && !['80', '443'].includes(url.port)) { score += 10; reasons.push('Uses an unusual port number') }
  if (host.split('.').length > 4) { score += 10; reasons.push('Unusually many subdomains') }
  if (host.includes('@') || url.username) { score += 25; reasons.push('Contains a hidden login part before the real site') }
  const brand = BRANDS.find(b => host.includes(b) && !host.endsWith(b + '.com'))
  if (brand) { score += 25; reasons.push(`Mentions "${brand}" but may not be the real site`) }
  if (host.includes('-') && host.split('-').length > 3) { score += 10; reasons.push('Many hyphens in the domain') }
  return score
}

export function analyze(input: string): Result {
  const text = input.trim()
  const reasons: string[] = []
  let score = 0
  const urls = text.match(/(https?:\/\/[^\s]+|\b[\w-]+(\.[\w-]+)+\.[a-z]{2,}(\/[^\s]*)?)/gi) ?? []
  for (const u of urls.slice(0, 5)) score += checkUrl(u, reasons)
  for (const [re, pts, why] of WORDS) if (re.test(text)) { score += pts; reasons.push(why) }
  score = Math.min(100, score)
  const label = score >= 60 ? 'Dangerous' : score >= 30 ? 'Suspicious' : 'Safe'
  if (reasons.length === 0) reasons.push('No common scam signs found. Still be careful.')
  return { score, label, reasons: [...new Set(reasons)] }
}


