import { expect, test } from 'vitest';

import * as lib from '..'

import { encode } from './helpers.js';

const TEST_SETS: lib.ASN1Set[] = [
	{ type: 'set', name: { type: 'oid', oid: 'commonName' }, value: 'test' }
]

const TEST_SETS_ASN1 = [
	new Uint8Array([
		0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04, 0x03, 0x13, 0x04, 0x74,
		0x65, 0x73, 0x74
	]).buffer
]

test('JS ASN1Set to ASN1 conversion', function() {
	TEST_SETS.forEach((v, i) => {
		expect(encode(v).toBER()).toStrictEqual(TEST_SETS_ASN1[i])
	})
})

test('ASN1 to Js ASN1Set conversion from byte code', function() {
	TEST_SETS_ASN1.forEach((v, i) => {
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_SETS[i])
	})
})

test('ASN1 to Js ASN1Set conversion from base64', function() {
	const oid: lib.ASN1OID = { type: 'oid', oid: 'commonName' }
	const set: lib.ASN1Set = { type: 'set', name: oid, value: 'test' }

	const input = Buffer.from('MQ0wCwYDVQQDEwR0ZXN0=', 'base64');
	const obj = lib.ASN1toJS(input);


	expect(obj).toStrictEqual(set)
})

test('ASN1 to Js ASN1Set conversion round trip', function() {
	TEST_SETS_ASN1.forEach((v, i) => {
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_SETS_ASN1[i])
	})
})
