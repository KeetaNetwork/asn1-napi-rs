import test from 'ava'

import * as lib from '..'

const TEST_SEQUENCES: any[] = [
	[1n, 2n, 3n, 4n, 5n],
	[
		1n,
		'test',
		{ type: 'oid', oid: 'commonName' },
		{ type: 'set', name: { type: 'oid', oid: 'commonName' }, value: 'test' },
		532434n,
	],
]

const TEST_SEQUENCES_ASN1 = [
	new Uint8Array([
		0x30, 0x0f, 0x02, 0x01, 0x01, 0x02, 0x01, 0x02, 0x02, 0x01, 0x03, 0x02,
		0x01, 0x04, 0x02, 0x01, 0x05,
	]).buffer,
	new Uint8Array([
		0x30, 0x22, 0x02, 0x01, 0x01, 0x13, 0x04, 0x74, 0x65, 0x73, 0x74, 0x06,
		0x03, 0x55, 0x04, 0x03, 0x31, 0x0d, 0x30, 0x0b, 0x06, 0x03, 0x55, 0x04,
		0x03, 0x13, 0x04, 0x74, 0x65, 0x73, 0x74, 0x02, 0x03, 0x08, 0x1f, 0xd2,
	]).buffer,
]

test('JS ASN1Set to ASN1 conversion', (t) => {
	TEST_SEQUENCES.forEach((v, i) => {
		t.deepEqual(lib.JStoASN1(v).toBER(), TEST_SEQUENCES_ASN1[i])
	})
})

test('ASN1 to Js ASN1Set conversion from byte code', (t) => {
	TEST_SEQUENCES_ASN1.forEach((v, i) => {
		const data = new Uint8Array(v)
		const obj = new lib.ASN1Decoder(Array.from(data))

		t.deepEqual(obj.intoArray(), TEST_SEQUENCES[i])
		t.deepEqual(lib.ASN1toJS(v), TEST_SEQUENCES[i])
	})
})

test('ASN1 to Js typed array conversion from base64', (t) => {
	const input = [1n, 2n, 3n, 4n, 5n]
	const obj = lib.ASN1Decoder.fromBase64('MA8CAQECAQICAQMCAQQCAQU=')

	t.deepEqual(obj.intoArray(), input)
})

test('ASN1 to Js mixed array conversion from base64', (t) => {
	const oid: lib.ASN1OID = { type: 'oid', oid: 'commonName' }
	const set: lib.ASN1Set = { type: 'set', name: oid, value: 'test' }
	const input = [1n, 'test', oid, set, 532434n]
	const obj = lib.ASN1Decoder.fromBase64(
		'MCICAQETBHRlc3QGA1UEAzENMAsGA1UEAxMEdGVzdAIDCB/S',
	)

	t.deepEqual(obj.intoArray(), input)
})

test('ASN1 to Js mixed array conversion round trip', (t) => {
	TEST_SEQUENCES_ASN1.forEach((v, i) => {
		const js = new lib.ASN1Decoder(v)

		t.deepEqual(js.intoArray(), TEST_SEQUENCES[i])
		t.deepEqual(lib.JStoASN1(lib.ASN1toJS(v)).toBER(), TEST_SEQUENCES_ASN1[i])
	})
})

test('ASN1 to Js conversion throws for any element that cannot be decoded or converted', (t) => {
	const unknownFormat = { message: /unknown format/ }
	const malformed = { message: /malformed/ }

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
		// Elements that cannot be converted, followed by another element
		['30070c02c328020101', malformed],
		['3005060002010101', malformed],
		['300641010002010101', malformed],
		['3006c1010002010101', malformed],
		// Truncated elements, with definite and indefinite outer lengths
		['30050201010405', malformed],
		['3006020101300402', malformed],
		['308002010104050000', malformed],
		// A well-formed tag this crate does not support
		['7003020101', malformed],
	]

	for (const [hex, expected] of inputs) {
		const data = new Uint8Array(Buffer.from(hex, 'hex')).buffer

		t.throws(() => lib.ASN1toJS(data), expected, hex)
		t.throws(() => new lib.ASN1Decoder(data).intoArray(), expected, hex)
	}

	// intoArray on a value that is not a sequence
	for (const hex of ['020101', '3103020101']) {
		const data = new Uint8Array(Buffer.from(hex, 'hex')).buffer

		t.throws(() => new lib.ASN1Decoder(data).intoArray(), malformed, hex)
	}

	/*
	 * With two failing elements, intoArray returns the first one's error.
	 * ASN1toJS decodes the whole tree before converting it, so it reports
	 * the decode failure of the second element instead
	 */
	const twoFailures = new Uint8Array(
		Buffer.from('3011' + unconvertible + '0c02c328', 'hex'),
	).buffer
	t.throws(() => new lib.ASN1Decoder(twoFailures).intoArray(), unknownFormat)
	t.throws(() => lib.ASN1toJS(twoFailures))
})
