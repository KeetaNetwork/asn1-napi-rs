import { expect, test } from 'vitest';

import { encode, expectThrows } from './helpers.js';

import * as lib from '..'

const TEST_SEQUENCES: lib.ASN1AnyJS[] = [
	[1n, 2n, 3n, 4n, 5n],
	[
		1n,
		'test',
		{ type: 'oid', oid: 'commonName' },
		{ type: 'set', name: { type: 'oid', oid: 'commonName' }, value: 'test' },
		532434n
	]
]

const TEST_SEQUENCES_ASN1 = [
	new Uint8Array([
		0x30, 0x0f, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0x02,
		0x01, 0x04, 0x02, 0x01, 0x05
	]).buffer,
	new Uint8Array([
		0x30, 0x22, 0x02, 0x01, 0x01, 0x13, 0x04, 0x74, 0x65, 0x73, 0x74, 0x06,
		0x03, 0x55, 0x04, 0x03, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04,
		0x03, 0x13, 0x04, 0x74, 0x65, 0x73, 0x74, 0x02, 0x03, 0x08, 0x1f, 0xd2
	]).buffer
]

test('JS ASN1Set to ASN1 conversion', function() {
	TEST_SEQUENCES.forEach((v, i) => {
		expect(encode(v).toBER()).toStrictEqual(TEST_SEQUENCES_ASN1[i])
	})
})

test('ASN1 to Js ASN1Set conversion from byte code', function() {
	TEST_SEQUENCES_ASN1.forEach((v, i) => {
		const data = new Uint8Array(v)
		const obj = new lib.ASN1Decoder(Array.from(data))

		expect(obj.intoArray()).toStrictEqual(TEST_SEQUENCES[i])
		expect(lib.ASN1toJS(v)).toStrictEqual(TEST_SEQUENCES[i])
	})
})

test('ASN1 to Js typed array conversion from base64', function() {
	const input = [1n, 2n, 3n, 4n, 5n]
	const obj = lib.ASN1Decoder.fromBase64('MA8CAQECAQICAQMCAQQCAQU=')

	expect(obj.intoArray()).toStrictEqual(input)
})

test('ASN1 to Js mixed array conversion from base64', function() {
	const oid: lib.ASN1OID = { type: 'oid', oid: 'commonName' }
	const set: lib.ASN1Set = { type: 'set', name: oid, value: 'test' }
	const input = [1n, 'test', oid, set, 532434n]
	const obj = lib.ASN1Decoder.fromBase64(
		'MCICAQETBHRlc3QGA1UEAzENMAsGA1UEAxMEdGVzdAIDCB/S'
	)

	expect(obj.intoArray()).toStrictEqual(input)
})

test('ASN1 to Js mixed array conversion round trip', function() {
	TEST_SEQUENCES_ASN1.forEach((v, i) => {
		const js = new lib.ASN1Decoder(v)

		expect(js.intoArray()).toStrictEqual(TEST_SEQUENCES[i])
		expect(encode(lib.ASN1toJS(v)).toBER()).toStrictEqual(TEST_SEQUENCES_ASN1[i])
	})
})

test('ASN1 to Js conversion throws for any element that cannot be decoded or converted', function() {
	const unknownFormat = { message: /unknown format/ }
	const malformed = { message: /malformed/ }
	const notDer = { message: /not valid DER/ }
	const unsupported = { message: /not supported/ }

	/*
	 * A SET naming a BMPString value cannot be converted, placed at each
	 * position of a sequence and under a context tag
	 */
	const unconvertible = '310b300906035504031e020041'
	const inputs: [string, { message: RegExp }][] = [
		['300d' + unconvertible, unknownFormat],
		['3010' + unconvertible + '020101', unknownFormat],
		['3013020101' + unconvertible + '020101', unknownFormat],
		['3010020101' + unconvertible, unknownFormat],
		['3012' + unconvertible + 'a003020102', unknownFormat],
		['300fa00d' + unconvertible, unknownFormat],
		// Elements that cannot be converted or are not DER, followed by another element
		['30070c02c328020101', notDer],
		['30050600020101', notDer],
		['3006410100020101', unsupported],
		['3006c10100020101', unsupported],
		// Truncated elements and an indefinite outer length are not DER
		['30050201010405', notDer],
		['3006020101300402', notDer],
		['308002010104050000', notDer]
	]

	for (const [hex, expected] of inputs) {
		const data = new Uint8Array(Buffer.from(hex, 'hex')).buffer

		expectThrows(() => lib.ASN1toJS(data), expected, hex)
		expectThrows(() => { new lib.ASN1Decoder(data).intoArray(); }, expected, hex)
	}

	// intoArray on a value that is not a sequence
	for (const hex of ['020101', '3103020101']) {
		const data = new Uint8Array(Buffer.from(hex, 'hex')).buffer

		expectThrows(() => { new lib.ASN1Decoder(data).intoArray(); }, malformed, hex)
	}

	/*
	 * With two failing elements, intoArray returns the first one's error.
	 * ASN1toJS decodes the whole tree before converting it, so it may
	 * report the second element's error instead
	 */
	const twoFailures = new Uint8Array(
		Buffer.from('3010' + unconvertible + '0a0101', 'hex')
	).buffer
	expectThrows(() => { new lib.ASN1Decoder(twoFailures).intoArray(); }, unknownFormat)
	expectThrows(() => lib.ASN1toJS(twoFailures))
})
