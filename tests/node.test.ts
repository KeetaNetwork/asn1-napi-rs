import { expect, test } from 'vitest';

import { encode, expectThrows, isContextTag } from './helpers.js';

import * as lib from '..'

test('Complex structure', function() {
	const input = [
		[
			{ type: 'context', kind: 'explicit', value: 0, contains: 2n } satisfies lib.ASN1ContextTag,
			1n,
			[{ type: 'oid', oid: 'sha3-256WithEcDSA' } satisfies lib.ASN1OID],
			[
				{
					type: 'set',
					name: { type: 'oid', oid: 'commonName' },
					value:
						'keeta_aaaervzquo7sam2j4vrnmbwpln6dugaty37qqlduylti6pejpuu3xeohxxbupge'
				} satisfies lib.ASN1Set
			],
			[new Date('2022-09-26T10:10:32.000+00:00')],
			[new Date('2052-09-26T10:10:32.420+00:00')],
			[
				'Test', // kind: printable
				{ type: 'string', kind: 'ia5', value: 'Test' } satisfies lib.ASN1String,
				{ type: 'string', kind: 'utf8', value: 'Test' } satisfies lib.ASN1String,

				'Test_', // kind: ia5
				{ type: 'string', kind: 'utf8', value: 'Test_' } satisfies lib.ASN1String,

				'Test\uD83D\uDE03' // kind: utf8
			],
			[
				{
					type: 'set',
					name: { type: 'oid', oid: 'serialNumber' } satisfies lib.ASN1OID,
					value: '1'
				}
			],
			[
				[
					{ type: 'oid', oid: 'ecdsa' } satisfies lib.ASN1OID,
					{ type: 'oid', oid: 'secp256k1' } satisfies lib.ASN1OID
				],
				{
					type: 'bitstring',
					value: Buffer.from(
						'xbjd90jjB56hh4ZJNd24wupOqpzfBq/ig+21XWs4SbQ=',
						'base64'
					),
					unusedBits: 0
				} satisfies lib.ASN1BitString
			],
			{
				type: 'context',
				kind: 'explicit',
				value: 3,
				contains: [
					{ type: 'oid', oid: 'sha3-256WithEcDSA' } satisfies lib.ASN1OID,
					true,
					Buffer.from('xbjd90jjB56hh4ZJNd24wupOqpzfBq/ig+21XWs4SbQ=', 'base64')
				]
			} satisfies lib.ASN1ContextTag
		],
		[{ type: 'oid', oid: 'sha3-256WithEcDSA' }],
		{
			type: 'bitstring',
			value: Buffer.from(
				'xbjd90jjB56hh4ZJNd24wupOqpzfBq/ig+21XWs4SbQ=',
				'base64'
			),
			unusedBits: 0
		} satisfies lib.ASN1BitString
	]


	// @ts-ignore XXX:TODO: FIX TYPES
	const ber = encode(input).toBER()
	const data = lib.ASN1toJS(ber)

	expect(data).toStrictEqual(input)
})

test('Node ASN1 Tests', function() {
	const integers = [-1, -0x7f, -0x80, -0xffffff, -0x7fffff]
	const checks = [
		-1n,
		-0xffffffn,
		-0x7fffffn,
		0n,
		0x7fn,
		0x80n,
		BigInt(
			'0x8bcbbf49c554d3f1b26e39005546b9f5910a12c5a61dc4cff707367a548264c2'
		),
		{ type: 'oid', oid: '1.2.3.4' } satisfies lib.ASN1OID,
		{ type: 'context', kind: 'explicit', value: 3, contains: 42n } satisfies lib.ASN1ContextTag,
		{
			type: 'bitstring',
			value: Buffer.from(
				'xbjd90jjB56hh4ZJNd24wupOqpzfBq/ig+21XWs4SbQ=',
				'base64'
			),
			unusedBits: 0
		} satisfies lib.ASN1BitString,
		{
			type: 'set',
			name: { type: 'oid', oid: '2.15216.1.999' },
			value: 'Test'
		} satisfies lib.ASN1Set,
		{
			type: 'set',
			name: { type: 'oid', oid: '2.15216.1.999' },
			value: 'Tes_'
		} satisfies lib.ASN1Set,
		{
			type: 'set',
			name: { type: 'oid', oid: '2.15216.1.999' },
			value: 'Tes\u1133'
		} satisfies lib.ASN1Set,
		{
			type: 'set',
			name: { type: 'oid', oid: '2.15216.1.999' },
			value: { type: 'string', kind: 'utf8', value: 'Test' }
		} satisfies lib.ASN1Set,
		Buffer.from('This is a Test String!\uD83D\uDE03'),
		'This is a Test String!',
		'This is a Test String!\uD83D\uDE03',
		new Date(0),
		new Date('2022-09-26T10:10:32.000+00:00'),
		new Date('2052-09-26T10:10:32.420+00:00'),

		// Match tests from node library using ASN1.js
		// new Date(),
		new Date(1729533771000),
		new Date(2524608000001),

		'Test', // kind: printable
		{ type: 'string', kind: 'ia5', value: 'Test' } satisfies lib.ASN1String,
		{ type: 'string', kind: 'utf8', value: 'Test' } satisfies lib.ASN1String,

		'Test_', // kind: ia5
		{ type: 'string', kind: 'utf8', value: 'Test_' } satisfies lib.ASN1String,

		'Test\uD83D\uDE03', // kind: utf8

		true,
		false,
		null,
		{
			type: 'context',
			kind: 'explicit',
			value: 5,
			contains: [
				{
					type: 'set',
					name: { type: 'oid', oid: '2.15216.1.999' },
					value: 'Test'
				},
				100n
			]
		} satisfies lib.ASN1ContextTag,
		{
			type: 'context',
			kind: 'implicit',
			value: 5,
			contains: new Uint8Array([0x54, 0x65, 0x73, 0x74]).buffer
		} satisfies lib.ASN1ContextTag
	];

	const workingDate = new Date(60000);

	const nonCanonicalChecks = [
		{
			in: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: 'Test'
			} satisfies lib.ASN1ContextTag,
			out: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: new Uint8Array([0x54, 0x65, 0x73, 0x74]).buffer
			} satisfies lib.ASN1ContextTag
		},
		{
			in: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: 10
			} satisfies lib.ASN1ContextTag,
			out: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: new Uint8Array([0x0A]).buffer
			} satisfies lib.ASN1ContextTag
		},
		{
			in: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: workingDate
			} satisfies lib.ASN1ContextTag,
			out: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: new Uint8Array([0x37, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x31, 0x30, 0x30, 0x5a]).buffer
			} satisfies lib.ASN1ContextTag
		},
		{
			in: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: new Array(1000).fill(0).map(() => workingDate)
			} satisfies lib.ASN1ContextTag,
			out: {
				type: 'context',
				kind: 'implicit',
				value: 5,
				contains: new Uint8Array(new Array(1000).fill(0).map(() => [0x17, 0x0d, 0x37, 0x30, 0x30, 0x31, 0x30, 0x31, 0x30, 0x30, 0x30, 0x31, 0x30, 0x30, 0x5a]).flat()).buffer
			} satisfies lib.ASN1ContextTag
		}
	];

	checks.forEach((v) => {
		expect(lib.ASN1toJS(encode(v).toBER())).toStrictEqual(v)
	});

	integers.forEach((v) => {
		expect(lib.ASN1toJS(encode(v).toBER())).toStrictEqual(BigInt(v))
	});

	nonCanonicalChecks.forEach((v) => {
		expect(lib.ASN1toJS(encode(v.in).toBER())).toStrictEqual(v.out)
	});

	const asn1 = encode(checks)
	const js = new lib.ASN1Decoder(asn1.toBER())

	expect(js.intoArray()).toStrictEqual(checks)
	expect(lib.ASN1toJS(asn1.toBER())).toStrictEqual(checks)

	/**
	 * JStoASN1 with undefined should throw an error
	 */
	expectThrows(function() {
		lib.JStoASN1(undefined);
	});

	/**
	 * ... unless "allowUndefined" is set to true
	 */
	expect(lib.JStoASN1(undefined, true)).toBe(undefined);

	/**
	 * An array with an element containing undefined should be elided
	 */
	const arrayCheck = lib.ASN1toJS(encode(['Test', undefined]).toBER());
	expect(arrayCheck).toStrictEqual(['Test']);
})

test('ASN1 decode validation - both structures should decode', function() {
	const structures = [
		{
			name: 'Structure 1',
			description: 'was failing to parse ASN to JS without the extra sequence wrapper that structure 2 contains, but the structure is correct according to spec and should decode successfully',
			base64: 'oH+gfTB7ME0BAf8CAQGAIgACqqY3rHQVJU8ztMyoC1rUvjhnyir3tZHxBMTHaZ00WmuBIQMQZlP/LBTNGUXwU4iOZ43fmu+2I582shGN5JE0CHg+WzAqAQH/AgECgCIAAia5KORyatb7eREpY0qRPvg9tTTguftKtZP+wsAVoKS1'
		},
		{
			name: 'Structure 2',
			description: 'contains an extra sequence wrapper around the context tag that worked but sequence wrapper does not match required spec',
			base64: 'oIGBMH+gfTB7ME0BAf8CAQGAIgADDcXIesg69n0DAL+I5LnmpAb7ek941lgqipm8vXgAoKCBIQP5uzF9uVj5NKJI28UxxteSVSTYHIKWRqLTRVGzeCbhNDAqAQH/AgECgCIAAyTi1nt3zM+y6pGKe+2Lw8a+wUb+v0R7ru5/4EGfcQpw'
		}
	]

	const contexts: lib.ASN1ContextTag[] = []

	// Test that both structures decode successfully
	for (const structure of structures) {
		const buffer = Buffer.from(structure.base64, 'base64')
		const result = lib.ASN1toJS(buffer)
		expect(result, `${structure.name} should decode with ASN1toJS`).toBeTruthy()
		if (!isContextTag(result)) {
			throw(new Error(`${structure.name} should be a context tag`))
		}

		const ctx = result
		expect(ctx.kind, `${structure.name} should use an explicit context tag`).toBe('explicit')
		expect(typeof ctx.value === 'number' || typeof ctx.value === 'bigint', `${structure.name} context tag should have a numeric tag value`).toBe(true)
		expect(ctx.contains, `${structure.name} context tag should contain a decoded value`).toBeTruthy()

		contexts.push(ctx)
	}

	// Both structures should represent the same context tag and payload
	expect(contexts[0].value, 'Both structures should use the same context tag number').toBe(contexts[1].value)
	expect(typeof contexts[0].contains, 'Both structures should decode to the same kind of contained value').toBe(typeof contexts[1].contains)
})
