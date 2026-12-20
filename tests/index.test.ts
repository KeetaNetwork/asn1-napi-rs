import { test } from 'vitest';

import { expectThrows } from './helpers.js';

import * as lib from '..'

test('Error handling', function() {
	expectThrows(() => new lib.ASN1Decoder(Buffer.from('Never gonna give you up')))
})
