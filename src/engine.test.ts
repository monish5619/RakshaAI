import { strict as assert } from 'node:assert'
import { analyze, demos } from './engine.ts'
assert.equal(analyze('message', demos[3].text).risk, 'High Risk')
assert.equal(analyze('message', 'hi').risk, 'Insufficient Information')
assert.equal(analyze('receipt', demos[1].text).risk, 'Low Risk')
assert.equal(analyze('receipt', demos[0].text).risk, 'Suspicious')
assert.equal(analyze('qr', demos[2].text).risk, 'High Risk')
assert.equal(analyze('qr','upi://pay?pa=shop@upi&pn=Shop&am=25').extracted['UPI ID'], 'shop@upi')
assert.equal(analyze('shopping', demos[5].text).risk, 'High Risk')
assert.ok(demos.every(d => analyze(d.kind,d.text).score <= 100))
console.log('Engine tests passed: demos, thresholds, extraction and insufficient evidence.')
