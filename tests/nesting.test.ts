import { expect, test } from 'vitest';

import { expectThrows } from './helpers.js';

import * as lib from '..'

/* A DER header: the tag, then the length in the shortest form */
function header(tag: number, length: number): Buffer {
	if (length < 0x80) {
		return(Buffer.from([tag, length]));
	}
	const bytes: number[] = []
	for (let rest = length; rest > 0; rest = Math.floor(rest / 0x100)) {
		bytes.unshift(rest % 0x100)
	}
	return(Buffer.from([tag, 0x80 | bytes.length, ...bytes]));
}

/* Wrap an INTEGER in `depth` definite-length SEQUENCEs */
function nestedSequences(depth: number): Buffer {
	let data = Buffer.from([0x02, 0x01, 0x01])
	for (let i = 0; i < depth; i++) {
		data = Buffer.concat([header(0x30, data.length), data])
	}
	return(data);
}

/* An ArrayBuffer holding a copy of `data` */
function arrayBufferOf(data: Buffer): ArrayBuffer {
	return(data.buffer.slice(data.byteOffset, data.byteOffset + data.byteLength));
}

function unwrap(value: unknown, depth: number): unknown {
	for (let i = 0; i < depth; i++) {
		if (!Array.isArray(value)) {
			throw(new Error(`not an array at depth ${i}`));
		}
		value = value[0]
	}
	return(value);
}

test('decodes data nested up to the limit', function() {
	const data = nestedSequences(128)

	expect(unwrap(lib.ASN1toJS(data), 128)).toBe(1n)
	expect(unwrap(lib.ASN1toJS(data.toString('base64')), 128)).toBe(1n)
	expect(unwrap(lib.ASN1toJS([...data]), 128)).toBe(1n)
	expect(unwrap(lib.ASN1toJS(arrayBufferOf(data)), 128)).toBe(1n)
	expect(unwrap(new lib.ASN1Decoder(data).intoArray(), 128)).toBe(1n)
})

test('rejects data nested past the limit', function() {
	const data = nestedSequences(129)
	const expected = { message: 'The provided ASN1 data is nested too deeply' }

	expectThrows(() => lib.ASN1toJS(data), expected)
	expectThrows(() => lib.ASN1toJS(data.toString('base64')), expected)
	expectThrows(() => lib.ASN1toJS(data.toString('hex')), expected)
	expectThrows(() => lib.ASN1toJS([...data]), expected)
	expectThrows(() => lib.ASN1toJS(arrayBufferOf(data)), expected)
	expectThrows(() => new lib.ASN1Decoder(data), expected)
	expectThrows(() => lib.ASN1Decoder.fromBuffer(data), expected)
	expectThrows(() => lib.ASN1Decoder.fromBase64(data.toString('base64')), expected)
	expectThrows(() => lib.ASN1Decoder.fromHex(data.toString('hex')), expected)
})

test('rejects very deeply nested data', function() {
	const data = nestedSequences(100_000)

	expectThrows(() => lib.ASN1toJS(data), {
		message: 'The provided ASN1 data is nested too deeply'
	})
})

test('rejects many constructed elements side by side under an indefinite-length element', function() {
	/*
   * The decoder recurses once per constructed sibling here, so this counts
   * as 200,000 levels even though the tree is two levels deep
   */
	const data = Buffer.concat([
		Buffer.from([0x21, 0x80]),
		Buffer.from('3000'.repeat(200_000), 'hex'),
		Buffer.from([0x00, 0x00])
	])

	expectThrows(() => lib.ASN1toJS(data), {
		message: 'The provided ASN1 data is nested too deeply'
	})
})

test('rejects many constructed parts side by side in a constructed string', function() {
	/*
   * The decoder also recurses once per constructed part of a constructed
   * string, so each of these counts as 60,000 levels
   */
	const parts = Buffer.from('2400'.repeat(60_000), 'hex')
	const partsHeader = Buffer.alloc(6)
	partsHeader[1] = 0x84
	partsHeader.writeUInt32BE(parts.length, 2)
	const expected = { message: 'The provided ASN1 data is nested too deeply' }

	const octetString = Buffer.concat([partsHeader, parts])
	octetString[0] = 0x24
	expectThrows(() => lib.ASN1Decoder.fromBuffer(octetString).intoBuffer(), expected)

	const bitString = Buffer.concat([partsHeader, parts])
	bitString[0] = 0x23
	expectThrows(() => lib.ASN1Decoder.fromBuffer(bitString).intoBitString(), expected)

	/* The same OCTET STRING with every tag in the long form */
	const longParts = Buffer.from('3f0400'.repeat(60_000), 'hex')
	const longHeader = Buffer.from([0x3f, 0x04, 0x84, 0, 0, 0, 0])
	longHeader.writeUInt32BE(longParts.length, 3)
	const longForm = Buffer.concat([longHeader, longParts])
	expectThrows(() => lib.ASN1Decoder.fromBuffer(longForm).intoBuffer(), expected)
})

test('decodes deep siblings', function() {
	/* Three 60-level chains side by side count about 63 levels, not 180 */
	const chains = Buffer.concat([nestedSequences(60), nestedSequences(60), nestedSequences(60)])
	const data = Buffer.concat([header(0x30, chains.length), chains])

	const decoded = lib.ASN1toJS(data)
	if (!Array.isArray(decoded)) {
		throw(new Error('expected an array'))
	}
	expect(decoded.length).toBe(3)
	for (const chain of decoded) {
		expect(unwrap(chain, 60)).toBe(1n)
	}
})
