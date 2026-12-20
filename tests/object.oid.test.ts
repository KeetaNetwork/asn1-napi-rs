import { expect, test } from 'vitest';

import * as lib from '..'

import { encode } from './helpers.js';

const TEST_OIDS: lib.ASN1OID[] = [
	{ type: 'oid', oid: 'sha256' },
	{ type: 'oid', oid: 'commonName' },
	{ type: 'oid', oid: '1.2.3.4' }
]

const TEST_OIDS_ASN1 = [
	new Uint8Array([
		0x06, 0x09, 0x60, 0x86, 0x48, 0x01, 0x65, 0x03, 0x04, 0x02, 0x01
	]).buffer,
	new Uint8Array([0x06, 0x03, 0x55, 0x04, 0x03]).buffer,
	new Uint8Array([0x06, 0x03, 0x2a, 0x03, 0x04]).buffer
]

test('JS ASN1OID to ASN1 conversion', function() {
	TEST_OIDS.forEach((v, i) => {
		expect(encode(v).toBER()).toStrictEqual(TEST_OIDS_ASN1[i])
	})
})

test('ASN1 to Js ASN1OID conversion from byte code', function() {
	TEST_OIDS_ASN1.forEach((v, i) => {
		const data = new Uint8Array(v)
		const obj = new lib.ASN1Decoder(Array.from(data))

		expect(obj.intoOid()).toStrictEqual(TEST_OIDS[i])
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_OIDS[i])
	})
})

test('ASN1 to Js ASN1OID conversion from base64', function() {
	const oid: lib.ASN1OID = { type: 'oid', oid: 'sha256' }
	const obj = lib.ASN1Decoder.fromBase64('BglghkgBZQMEAgE=')

	expect(obj.intoOid()).toStrictEqual(oid)
})

test('ASN1 to Js ASN1OID conversion round trip', function() {
	TEST_OIDS_ASN1.forEach((v, i) => {
		const js = new lib.ASN1Decoder(v)

		expect(js.intoOid()).toStrictEqual(TEST_OIDS[i])
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_OIDS_ASN1[i])
	})
})
