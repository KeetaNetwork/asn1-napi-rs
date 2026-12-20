import * as lib from '..';

/**
 * Encode a value with `JStoASN1`, which is typed to return `any` because it
 * may also return `undefined`
 */
export function encode(value: Readonly<lib.ASN1AnyJS>): lib.ASN1Encoder {
	const encoder: unknown = lib.JStoASN1(value);
	if (!(encoder instanceof lib.ASN1Encoder)) {
		throw(new Error('JStoASN1 did not return an ASN1Encoder'));
	}

	return(encoder);
}
