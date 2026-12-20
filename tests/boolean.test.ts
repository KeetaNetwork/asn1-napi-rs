import { expect, test } from 'vitest';

import * as lib from '..'

import { encode } from './helpers.js';

const TEST_BOOLEAN = [true, false]

const TEST_BOOLEAN_ASN1 = [
	new Uint8Array([0x1, 0x1, 0xff]).buffer,
	new Uint8Array([0x1, 0x1, 0x0]).buffer
]

test('JS boolean to ASN1 conversion', function() {
	TEST_BOOLEAN.forEach((v, i) => {
		expect(encode(v).toBER()).toStrictEqual(TEST_BOOLEAN_ASN1[i])
	})
})

test('ASN1 to Js boolean conversion from byte code', function() {
	TEST_BOOLEAN_ASN1.forEach((v, i) => {
		const obj = new lib.ASN1Decoder(v)

		expect(obj.intoBool()).toStrictEqual(TEST_BOOLEAN[i])
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_BOOLEAN[i])
	})
})

test('ASN1 to JS boolean conversion from base64', function() {
	const obj_true = lib.ASN1Decoder.fromBase64('AQH/')
	const obj_false = lib.ASN1Decoder.fromBase64('AQEA')

	expect(obj_true.intoBool()).toStrictEqual(true)
	expect(obj_false.intoBool()).toStrictEqual(false)
})

test('ASN1 to Js boolean conversion round trip', function() {
	TEST_BOOLEAN_ASN1.forEach((v, i) => {
		const data = new Uint8Array(v)
		const js = new lib.ASN1Decoder(Array.from(data))

		expect(js.intoBool()).toStrictEqual(TEST_BOOLEAN[i])
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_BOOLEAN_ASN1[i])
	})
})
