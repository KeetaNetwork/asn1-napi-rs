import { expect, test } from 'vitest';


import * as lib from '..'

import { encode } from './helpers.js';;

// Each case pairs a JS Date with its expected DER encoding.
// `out` overrides the expected decode result when encoding is lossy (e.g. ms truncation).
// RFC 5280 §4.1.2.5.1: UTCTime (0x17) for years < 2050, GeneralizedTime (0x18) for >= 2050.
const TEST_CASES: { in: Date; out?: Date; der: ArrayBuffer }[] = [
	{
		in: new Date(0),
		der: new Uint8Array([0x17, 0x0d, 0x37, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a]).buffer
	},
	{
		in: new Date('2022-09-26T10:00:00.000+00:00'),
		der: new Uint8Array([0x17, 0x0d, 0x32, 0x32, 0x30, 0x39, 0x32, 0x36, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a]).buffer
	},
	{
		in: new Date('2022-09-26T10:10:32.420+00:00'),
		out: new Date('2022-09-26T10:10:32.000+00:00'),
		der: new Uint8Array([0x17, 0x0d, 0x32, 0x32, 0x30, 0x39, 0x32, 0x36, 0x31, 0x30, 0x31, 0x30, 0x33, 0x32, 0x5a]).buffer
	},
	{
		in: new Date('2052-09-26T10:10:32.420+00:00'),
		der: new Uint8Array([0x18, 0x13, 0x32, 0x30, 0x35, 0x32, 0x30, 0x39, 0x32, 0x36, 0x31, 0x30, 0x31, 0x30, 0x33, 0x32, 0x2e, 0x34, 0x32, 0x30, 0x5a]).buffer
	},
	// RFC 5280 pivot: UTCTime 2-digit year >= 50 → 19xx, < 50 → 20xx
	{
		in: new Date('1950-06-01T12:00:00Z'),
		der: new Uint8Array([0x17, 0x0d, 0x35, 0x30, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30, 0x30, 0x30, 0x30, 0x5a]).buffer
	},
	{
		in: new Date('1969-01-01T00:00:00Z'),
		der: new Uint8Array([0x17, 0x0d, 0x36, 0x39, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x30, 0x30, 0x30, 0x5a]).buffer
	},
	{
		in: new Date('2049-06-01T12:00:00Z'),
		der: new Uint8Array([0x17, 0x0d, 0x34, 0x39, 0x30, 0x36, 0x30, 0x31, 0x31, 0x32, 0x30, 0x30, 0x30, 0x30, 0x5a]).buffer
	}
]

test('JS Date to ASN1 conversion', function() {
	TEST_CASES.forEach((v) => {
		expect(encode(v.in).toBER()).toStrictEqual(v.der)
	})
})

test('ASN1 to Js Date conversion from byte code', function() {
	TEST_CASES.forEach((v) => {
		const expected = v.out ?? v.in
		expect(new lib.ASN1Decoder(v.der).intoDate()).toStrictEqual(expected)
		expect(lib.ASN1toJS(v.der)).toStrictEqual(expected)
	})
})

test('ASN1 to Js Date conversion from base64', function() {
	const obj = lib.ASN1Decoder.fromBase64('GA8yMDIyMDkyNjEwMDAwMFo=')
	const date = obj.intoDate()

	expect(date instanceof Date).toBe(true)
	expect(date).toStrictEqual(new Date('2022-09-26T10:00:00.000+00:00'))
})

test('ASN1 to Js Date conversion round trip', function() {
	TEST_CASES.forEach((v) => {
		const expected = v.out ?? v.in
		expect(new lib.ASN1Decoder(v.der).intoDate()).toStrictEqual(expected)
		expect(encode(lib.ASN1toJS(v.der)).toBER()).toStrictEqual(v.der)
	})
})
