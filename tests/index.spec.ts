import test from 'ava'

import * as lib from '..'

test('Error handling', (t) => {
	t.throws(() => new lib.ASN1Decoder(Buffer.from('Never gonna give you up')))
})
