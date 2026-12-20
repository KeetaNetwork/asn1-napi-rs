import { expect } from 'vitest';
import type * as lib from '..';

export { encode } from '../utils/encode.js';

/**
 * Expect a function to throw an Error. With `expected`, a string message
 * must match exactly and a RegExp must match.
 */
export function expectThrows(fn: () => unknown, expected?: { message: string | RegExp }, label?: string): void {
	let thrown: unknown;
	let threw = false;
	try {
		fn();
	} catch (error) {
		threw = true;
		thrown = error;
	}

	expect(threw, label).toBe(true);
	expect(thrown, label).toBeInstanceOf(Error);

	if (expected === undefined || !(thrown instanceof Error)) {
		return;
	}

	if (typeof expected.message === 'string') {
		expect(thrown.message, label).toBe(expected.message);
	} else {
		expect(thrown.message, label).toMatch(expected.message);
	}
}


/** Whether a decoded value is a context tag */
export function isContextTag(value: lib.ASN1AnyJS): value is lib.ASN1ContextTag {
	return(typeof value === 'object' && value !== null && !Array.isArray(value) && !(value instanceof Date) && !Buffer.isBuffer(value) && value.type === 'context');
}
