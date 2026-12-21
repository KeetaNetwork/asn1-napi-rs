import { expect, test } from 'vitest';


import * as lib from '..'

import { encode } from './helpers.js';;

const TEST_STRINGS: { in: lib.ASN1String; out?: string }[] = [
	{ in: { type: 'string', value: 'Test', kind: 'printable' }, out: 'Test' },
	{ in: { type: 'string', value: 'Test', kind: 'ia5' }},
	{ in: { type: 'string', value: 'Test_', kind: 'ia5' }, out: 'Test_' },
	{ in: { type: 'string', value: 'Test', kind: 'utf8' }},
	{ in: { type: 'string', value: 'Tes\u1133', kind: 'utf8' }, out: 'Tes\u1133' },
	{ in: { type: 'string', value: 'Hi', kind: 'bmp' }},
	{ in: { type: 'string', value: '\u00e9\u20ac', kind: 'bmp' }},
	{ in: { type: 'string', value: '', kind: 'bmp' }}
]

const TEST_STRINGS_ASN1 = [
	new Uint8Array([0x13, 0x4, 0x54, 0x65, 0x73, 0x74]).buffer,
	new Uint8Array([0x16, 0x4, 0x54, 0x65, 0x73, 0x74]).buffer,
	new Uint8Array([0x16, 0x5, 0x54, 0x65, 0x73, 0x74, 0x5f]).buffer,
	new Uint8Array([0xc, 0x4, 0x54, 0x65, 0x73, 0x74]).buffer,
	new Uint8Array([0xc, 0x6, 0x54, 0x65, 0x73, 0xe1, 0x84, 0xb3]).buffer,
	new Uint8Array([0x1e, 0x4, 0x00, 0x48, 0x00, 0x69]).buffer,
	new Uint8Array([0x1e, 0x4, 0x00, 0xe9, 0x20, 0xac]).buffer,
	new Uint8Array([0x1e, 0x0]).buffer
]

test('JS ASN1String to ASN1 conversion', function() {
	TEST_STRINGS.forEach((v, i) => {
		expect(encode(v.in).toBER()).toStrictEqual(TEST_STRINGS_ASN1[i])
	})
})

test('ASN1 to Js ASN1String conversion from byte code', function() {
	TEST_STRINGS_ASN1.forEach((v, i) => {
		const obj = new lib.ASN1Decoder(v)
		expect(obj.intoString()).toStrictEqual(TEST_STRINGS[i].out ?? TEST_STRINGS[i].in.value)
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_STRINGS[i].out ?? TEST_STRINGS[i].in)
	})
})

test('ASN1 to ASN1String conversion from base64', function() {
	const obj = lib.ASN1Decoder.fromBase64(
		'DAZUZXPhhLM='
	)

	expect(obj.intoString()).toStrictEqual('Tes\u1133')
})

test('ASN1 to Js ANS1String conversion round trip', function() {
	TEST_STRINGS_ASN1.forEach((v, i) => {
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_STRINGS_ASN1[i])
	})
})

test('BMPString holds UCS-2 only', function() {
	const notDer = /not valid DER/
	for (const hex of [
		// Odd length
		'1e03004100',
		// A lone surrogate, and a surrogate pair (outside the BMP)
		'1e02d800',
		'1e04d83dde00'
	]) {
		const data = new Uint8Array(Buffer.from(hex, 'hex')).buffer
		expect(() => lib.ASN1toJS(data), hex).toThrow(notDer)
	}

	// Neither a character outside the Basic Multilingual Plane nor a lone surrogate can be written
	for (const value of ['\u{1F600}', '\ud800', 'a\udc00b']) {
		expect(() => encode({ type: 'string', value, kind: 'bmp' }), JSON.stringify(value)).toThrow(/Invalid string/)
	}
})

test('A BMPString name attribute decodes and re-encodes', function() {
	const hex = '310d300b06035504031e0400480069'
	const data = new Uint8Array(Buffer.from(hex, 'hex')).buffer
	const value = lib.ASN1toJS(data)

	expect(value).toStrictEqual({
		type: 'set',
		name: { type: 'oid', oid: 'commonName' },
		value: { type: 'string', kind: 'bmp', value: 'Hi' }
	})
	expect(Buffer.from(encode(value).toBER()).toString('hex')).toBe(hex)
})
