export type Kind = 'receipt' | 'qr' | 'message' | 'shopping'
export type Risk = 'Low Risk' | 'Suspicious' | 'High Risk' | 'Insufficient Information'
export interface Finding { phrase: string; title: string; why: string; weight: number }
export interface Result { id: string; kind: Kind; score: number; risk: Risk; findings: Finding[]; extracted: Record<string,string>; explanation: string; actions: string[]; timestamp: string; input: string }
type Rule = [RegExp, string, string, number]
const messageRules: Rule[] = [
  [/\b(?:kyc|know your customer)\b|केवाईसी|கேஒய்சி|కెవైసి/i,'KYC pressure','Unexpected KYC requests can lead to credential theft.',20],
  [/\b(?:otp|one.time password|verification code)\b|ओटीपी|கடவுச்சொல்|ఓటీపీ/i,'OTP request','Never share an OTP or verification code, even with someone claiming to be your bank.',35],
  [/\b(?:lottery|prize|reward|won|winner)\b|लॉटरी|பரிசு|బహుమతి/i,'Prize or reward claim','Unexpected prizes are often used as bait.',22],
  [/\b(?:job offer|work from home|earn per day|easy income)\b/i,'Job offer bait','Unsolicited high-return job offers can demand deposits or personal information.',20],
  [/\b(?:urgent|immediately|within \d+ (?:hours?|minutes?)|act now)\b|तुरंत|உடனே|వెంటనే/i,'Urgency','Pressure to act quickly can prevent careful verification.',18],
  [/https?:\/\/[^\s]+|\b(?:bit\.ly|tinyurl\.com)\/\S+/i,'Link in message','A link can lead to an impersonation or credential-harvesting page.',18],
  [/\b(?:customer (?:care|support)|helpline|support team)\b/i,'Unsolicited support','Verify support contact details through the official app or website.',15],
  [/\b(?:suspend(?:ed|ion)?|block(?:ed)?|deactivat(?:ed|ion))\b|बंद|முடக்கப்படும்|బ్లాక్/i,'Account threat','Threats of blocking are commonly used to create panic.',22],
  [/\b(?:refund|cashback|reverse payment)\b/i,'Refund claim','You do not need to enter a UPI PIN to receive money.',18],
  [/\b(?:bank official|rbi|police officer|income tax department)\b/i,'Authority claim','Independently verify claims of official authority.',15],
  [/\b(?:pay|payment|transfer|deposit|upi pin)\b/i,'Payment request','Verify the request and recipient before paying.',12],
]
const shoppingRules: Rule[] = [
  [/\b(?:hurry|act now|ends? (?:soon|today)|limited time|last chance)\b/i,'Urgency pressure','A time limit may pressure you into buying without comparing.',20],
  [/\b\d{1,2}:\d{2}(?::\d{2})?\b|countdown|timer/i,'Countdown timer','A visible timer may reset or be used to rush a decision.',15],
  [/\b(?:handling fee|convenience fee|hidden (?:fee|charge)|additional charges?)\b/i,'Extra charges','Review the final price, including fees, before paying.',25],
  [/\b(?:auto(?:matic)?(?:ally)? renew|recurring|subscription|free trial)\b/i,'Subscription or auto-renewal','Check renewal terms, future charges and cancellation steps.',25],
  [/\b(?:must (?:sign up|register|subscribe)|required to continue|mandatory signup)\b/i,'Forced action','An unnecessary action may be required before you can continue.',20],
  [/\b(?:\d{2,3}% off|was ₹?\s*\d+|original price)\b/i,'Discount claim','Compare the current price with independent sellers; a discount alone is not proof of deception.',10],
  [/\b(?:no thanks,? i (?:hate|don.t (?:like|want) saving)|no,? i (?:hate|don.t want))\b/i,'Confirmshaming','A negative opt-out label may manipulate your choice.',25],
  [/\b(?:only \d+ left|last \d+|selling fast|limited stock)\b/i,'Scarcity claim','Stock claims can pressure a purchase and may be unverifiable.',20],
  [/\b(?:pre.selected|added to (?:your )?cart|add.on|add-on|protection plan)\b/i,'Unexpected add-on','Check the cart for items or services you did not choose.',25],
]
function matches(text: string, rules: Rule[]): Finding[] { return rules.flatMap(([pattern,title,why,weight]) => { const match = text.match(pattern); return match ? [{phrase:match[0],title,why,weight}] : [] }) }
function add(findings: Finding[], title: string, why: string, weight: number, phrase = title) { findings.push({title,why,weight,phrase}) }
export function analyze(kind: Kind, raw: string): Result {
 const text = raw.trim(); let findings: Finding[] = []; const extracted: Record<string,string> = {}; let adequate = text.length >= 12
 if (kind === 'message') findings = matches(text,messageRules)
 if (kind === 'shopping') findings = matches(text,shoppingRules)
 if (kind === 'receipt') {
   const amount = text.match(/(?:₹|\brs\.?\s*|\binr\s*)\s*([\d,]+(?:\.\d{1,2})?)/i)?.[0]
   const upi = text.match(/\b[\w.-]+@[\w.-]+\b/)?.[0]
   const ref = text.match(/(?:transaction\s*(?:id|ref(?:erence)?)|utr|reference(?:\s*(?:id|no))?)\s*[:#-]?\s*([a-z\d-]{6,})/i)?.[1]
   const status = text.match(/\b(?:successful|success|completed|paid|pending|failed|cancelled|declined)\b/i)?.[0]
   if(amount) extracted.Amount = amount; if(upi) extracted['UPI ID'] = upi; if(ref) extracted.Reference = ref; if(status) extracted.Status = status
   adequate = text.length >= 15 && Object.keys(extracted).length >= 2
   if (!ref) add(findings,'Missing transaction reference','A missing reference makes the receipt harder to verify.',15)
   if (!amount) add(findings,'Amount not found','The amount was not visible or could not be read.',15)
   if (!status) add(findings,'Payment status not found','A status was not visible or could not be read.',15)
   if (/\b(?:success(?:ful)?|completed|paid)\b/i.test(text) && /\b(?:pending|failed|cancelled|declined)\b/i.test(text)) add(findings,'Conflicting payment statuses','The receipt contains both successful and incomplete or failed status words.',45)
   if (/\b(?:edited|sample|fake|photoshop)\b/i.test(text)) add(findings,'Unusual wording','The visible text contains wording that warrants additional scrutiny.',20)
 }
 if (kind === 'qr') {
   adequate = text.length > 0; extracted['Decoded content'] = text
   try { const url = new URL(text); if (url.protocol.toLowerCase() === 'upi:' && url.hostname.toLowerCase() === 'pay') {
     const p = url.searchParams; const pa=p.get('pa'); const pn=p.get('pn'); const am=p.get('am');
     extracted['Payment URI'] = text; if(pa) extracted['UPI ID']=pa; if(pn) extracted.Payee=pn; if(am) extracted.Amount=`${am} ${p.get('cu') || 'INR'}`
     if(!pa || !/^[\w.-]+@[\w.-]+$/.test(pa)) add(findings,'Missing or malformed UPI ID','The payment address is missing or does not look like a UPI ID.',40)
     if(am && (!/^\d+(?:\.\d{1,2})?$/.test(am) || Number(am)<=0)) add(findings,'Invalid amount','The payment amount is malformed or not positive.',35)
     if(p.get('cu') && p.get('cu')?.toUpperCase() !== 'INR') add(findings,'Unexpected currency','UPI requests normally use INR. Verify this request independently.',25)
     if(p.getAll('pa').length > 1 || p.getAll('am').length > 1) add(findings,'Duplicate payment parameters','Conflicting payment parameters may be misleading.',35)
     if(p.has('url')) add(findings,'External URL included','The payment URI includes an external URL. Do not follow it without verification.',25)
     if(/\b(?:receive|refund|cashback|reward|kyc)\b/i.test(`${pn || ''} ${p.get('tn') || ''}`)) add(findings,'Potentially misleading request','A UPI payment request can debit you even if its note promises a refund or reward.',35)
   } else if (['http:','https:'].includes(url.protocol)) { extracted.URL = url.href; add(findings,'Website link, not a UPI payment','This QR opens a website rather than a direct UPI payment. Verify the destination.',35); if(url.protocol === 'http:') add(findings,'Unencrypted link','The link uses HTTP instead of HTTPS.',15) }
   else add(findings,'Unexpected QR destination','This is not a standard UPI payment URI. Verify before opening.',30)
   } catch { add(findings,'Unrecognised QR content','The decoded content is not a valid UPI URI or website URL.',30) }
 }
 const score = Math.min(100, findings.reduce((n,f)=>n+f.weight,0)); const risk: Risk = !adequate ? 'Insufficient Information' : score >= 60 ? 'High Risk' : score >= 30 ? 'Suspicious' : 'Low Risk'
 const explanation = !adequate ? 'There is not enough readable information to make a useful assessment.' : findings.length ? 'These visible signals deserve a closer look. The score is a heuristic indicator, not a fraud probability.' : 'No listed warning signs were found. This does not guarantee the content is safe.'
 const actions = kind === 'receipt' ? ['Verify the transaction in your own bank or UPI app.', 'Never rely on a screenshot as proof that money arrived.'] : kind === 'qr' ? ['Confirm the payee and amount in your trusted UPI app before paying.', 'Never enter your UPI PIN to receive money.'] : kind === 'shopping' ? ['Review the final cart, recurring charges and cancellation terms.', 'Compare prices and take your time before purchasing.'] : ['Do not share OTPs, PINs or passwords.', 'Contact the organisation using its official app or published number.']
 return { id: globalThis.crypto?.randomUUID?.() || `${Date.now()}-${Math.random()}`,kind,score,risk,findings,extracted,explanation,actions,timestamp:new Date().toISOString(),input:text }
}
export const demos: {label:string; kind:Kind; text:string}[] = [
 {label:'Suspicious payment receipt',kind:'receipt',text:'Payment successful ₹5,000\nTransaction failed\nUPI: shop@bank\nReference: TXN12345678'},
 {label:'Normal-looking receipt',kind:'receipt',text:'Payment successful\nAmount ₹250.00\nPaid to merchant@upi\nTransaction ID: TXN123456789'},
 {label:'Suspicious QR request',kind:'qr',text:'upi://pay?pa=reward@upi&pn=Refund%20Support&am=4999&tn=Pay%20to%20receive%20cashback&url=https%3A%2F%2Fexample.com'},
 {label:'Fake KYC message',kind:'message',text:'URGENT: Your bank account will be blocked today! Update your KYC immediately at https://example.com/kyc'},
 {label:'OTP phishing message',kind:'message',text:'Hello, this is bank customer support. Share your OTP immediately to prevent your account being suspended.'},
 {label:'Shopping dark pattern',kind:'shopping',text:'Hurry! Only 2 left. Offer ends soon 09:59. Free trial subscription will automatically renew. A handling fee is added to your cart.'},
]

