import { expect, test } from 'vitest';

import * as lib from '..'

import { encode } from './helpers.js';

const TEST_BUFFERS = [Buffer.from(new Uint8Array([1, 2, 3, 4, 5]))]

const TEST_BUFFERS_ASN1 = [
	new Uint8Array([0x04, 0x05, 0x01, 0x02, 0x03, 0x04, 0x05]).buffer
]

test('JS Buffer to ASN1 conversion', function() {
	TEST_BUFFERS.forEach((v, i) => {
		expect(encode(v).toBER()).toStrictEqual(TEST_BUFFERS_ASN1[i])
	})
})

test('ASN1 to Js Buffer conversion from byte code', function() {
	TEST_BUFFERS_ASN1.forEach((v, i) => {
		const data = new Uint8Array(v)
		const obj = new lib.ASN1Decoder(Array.from(data))

		expect(obj.intoBuffer()).toStrictEqual(TEST_BUFFERS[i])
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_BUFFERS[i])
	})
})

test('ASN1 to Js Buffer conversion from base64', function() {
	const obj = lib.ASN1Decoder.fromBase64('BAUBAgMEBQ==')

	expect(obj.intoBuffer()).toStrictEqual(Buffer.from(new Uint8Array([1, 2, 3, 4, 5])))
})

test('ASN1 to Js Buffer conversion round trip', function() {
	TEST_BUFFERS_ASN1.forEach((v, i) => {
		const js = new lib.ASN1Decoder(v)

		expect(js.intoBuffer()).toStrictEqual(TEST_BUFFERS[i])
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_BUFFERS_ASN1[i])
	})
})
