import { expect, test } from 'vitest';

import { encode, expectThrows } from './helpers.js';

import * as lib from '..'

const notDer = { message: /not valid DER/ }
const unsupported = { message: /not supported/ }

function decode(hex: string): unknown {
	return(lib.ASN1toJS(Buffer.from(hex, 'hex')));
}

test('Refuses encodings that are valid BER but not DER', function() {
	const inputs = [
		// Lengths: long form for a short length, leading zero, indefinite
		'028101ff',
		'02820001ff',
		'3080020101' + '0000',
		// Bytes after the element
		'02010100',
		// INTEGER with a redundant leading byte, and with no content
		'02020001',
		'0202ff80',
		'0200',
		// BOOLEAN other than 00 or FF, and not one byte
		'010101',
		'0102ffff',
		// NULL with content
		'050100',
		// BIT STRING: unused bits over 7, missing count, non-zero unused bits
		'03020800',
		'03020a00',
		'0300',
		'03020101',
		// OBJECT IDENTIFIER: empty, padded arc, unfinished arc
		'0600',
		'06032b8001',
		'06022b86',
		// Constructed forms of primitive types
		'24030401ff',
		'2c030c0141',
		// Strings outside their character sets
		'1302c3a9',
		'130140',
		'1602c3a9',
		'0c01ff',
		// Times: missing seconds, fractions other than three digits, .000
		'170b323230393236313030305a',
		'181232303232303932363130303030302e31305a',
		'181032303232303932363130303030302e5a',
		'181432303232303932363130303030302e313233345a',
		'181332303232303932363130303030302e3030305a',
		'181132303232303932363130303030302e355a',
		// Leap seconds
		'180f32303236303130313030303036305a',
		'170d3236303130313030303036305a',
		// Explicit tags must hold exactly one element
		'a000',
		'a006020101020101',
		// A child that runs past its parent
		'3008a302050405000500',
		// Empty input
		''
	]

	for (const hex of inputs) {
		expectThrows(() => decode(hex), notDer, hex)
	}
})

test('Accepts DER, including three-digit fractions of a second with trailing zeros', function() {
	const millis = new Date('2022-09-26T10:00:00.120Z')
	const encoded = Buffer.from(encode({ type: 'date', kind: 'general', date: millis }).toBER())

	expect(encoded.toString('hex')).toBe('181332303232303932363130303030302e3132305a')
	expect(decode(encoded.toString('hex'))).toStrictEqual({ type: 'date', kind: 'general', date: millis })
	expect(decode('020100')).toBe(0n)
	expect(decode('0202ff7f')).toBe(-129n)
	expect(decode('0101ff')).toBe(true)
	expect(decode('03020780')).toStrictEqual({ type: 'bitstring', value: Buffer.from([0x80]), unusedBits: 7 })
})

test('Refuses types the decoder does not support', function() {
	const inputs = [
		// ENUMERATED, REAL, a high tag number
		'0a0101',
		'090100',
		'1f2100',
		// APPLICATION and PRIVATE classes
		'400141',
		'c00141',
		'7003020101',
		// UniversalString, VisibleString, NumericString, GeneralString
		'1c0400000041',
		'1a0141',
		'120131',
		'1b0141'
	]

	for (const hex of inputs) {
		expectThrows(() => decode(hex), unsupported, hex)
	}
})

test('Returns a plain string only when re-encoding gives the same type', function() {
	expect(decode('1303616263')).toBe('abc')
	expect(decode('160140')).toBe('@')
	expect(decode('0c03e184b3')).toBe('\u1133')
	expect(decode('1603616263')).toStrictEqual({ type: 'string', kind: 'ia5', value: 'abc' })
	expect(decode('0c0140')).toStrictEqual({ type: 'string', kind: 'utf8', value: '@' })
	expect(decode('0c03616263')).toStrictEqual({ type: 'string', kind: 'utf8', value: 'abc' })
})

test('Prefers base64 to hex only when the base64 bytes are DER', function() {
	/* "02010a" is valid as base64 too, but those bytes are not DER */
	expect(lib.ASN1toJS('02010a')).toBe(10n)
	expect(lib.ASN1toJS(Buffer.from('02010a', 'hex').toString('base64'))).toBe(10n)
})

test('UTCTime only encodes the years 1950 to 2049', function() {
	const invalidUtc = { message: 'Invalid UTC time' }

	expectThrows(() => encode(new Date('1949-12-31T23:59:59Z')), invalidUtc)
	expectThrows(() => encode({ type: 'date', kind: 'utc', date: new Date('1949-12-31T23:59:59Z') }), invalidUtc)
	expectThrows(() => encode({ type: 'date', kind: 'utc', date: new Date('2050-01-01T00:00:00Z') }), invalidUtc)
	expectThrows(() => encode(new Date(NaN)), { message: /unknown format/ })

	const general = new Date('1949-12-31T23:59:59Z')
	expect(Buffer.from(encode({ type: 'date', kind: 'general', date: general }).toBER()).toString('hex').slice(0, 4)).toBe('180f')

	const oldest = new Date('1950-01-01T00:00:00Z')
	expect(decode(Buffer.from(encode(oldest).toBER()).toString('hex'))).toStrictEqual(oldest)
	const beforeEpoch = new Date('1969-12-31T23:59:59.500Z')
	expect(Buffer.from(encode({ type: 'date', kind: 'general', date: beforeEpoch }).toBER()).toString('hex')).toBe(Buffer.from('19691231235959.500Z').toString('hex').replace(/^/, '1813'))
})
