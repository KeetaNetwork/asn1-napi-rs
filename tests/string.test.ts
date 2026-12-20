import { expect, test } from 'vitest';

import * as lib from '..'

import { encode } from './helpers.js';

const TEST_STRINGS = ['test', 'This is a Test String!\uD83D\uDE03']

const TEST_STRINGS_ASN1 = [
	new Uint8Array([0x13, 0x4, 0x74, 0x65, 0x73, 0x74]).buffer,
	new Uint8Array([
		0x0c, 0x1a, 0x54, 0x68, 0x69, 0x73, 0x20, 0x69, 0x73, 0x20, 0x61, 0x20,
		0x54, 0x65, 0x73, 0x74, 0x20, 0x53, 0x74, 0x72, 0x69, 0x6e, 0x67, 0x21,
		0xf0, 0x9f, 0x98, 0x83
	]).buffer
]

test('JS string to ASN1 conversion', function() {
	TEST_STRINGS.forEach((v, i) => {
		expect(encode(v).toBER()).toStrictEqual(TEST_STRINGS_ASN1[i])
	})
})

test('ASN1 to Js string conversion from byte code', function() {
	TEST_STRINGS_ASN1.forEach((v, i) => {
		const obj = new lib.ASN1Decoder(v)

		expect(obj.intoString()).toStrictEqual(TEST_STRINGS[i])
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_STRINGS[i])
	})
})

test('ASN1 to Js string conversion from base64', function() {
	const obj = lib.ASN1Decoder.fromBase64('EwR0ZXN0')

	expect(obj.intoString()).toStrictEqual('test')
})

test('ASN1 to Js string conversion round trip', function() {
	TEST_STRINGS_ASN1.forEach((v, i) => {
		const data = new Uint8Array(v)
		const js = new lib.ASN1Decoder(Array.from(data))

		expect(js.intoString()).toStrictEqual(TEST_STRINGS[i])
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_STRINGS_ASN1[i])
	})
})
