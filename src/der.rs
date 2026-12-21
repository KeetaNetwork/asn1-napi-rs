//! The DER check that every decode entry from JS runs before decoding.
//!
//! The decoder underneath reads BER, which allows several encodings of the
//! same value. Signatures and hashes over ASN.1 data depend on there being
//! one encoding, so input that is not DER is refused here instead of being
//! read into a value that encodes back to different bytes.
//!
//! GeneralizedTime is the one place where the check follows the encoders
//! instead of DER. The encoders write no fraction when the milliseconds are
//! zero, and otherwise exactly three digits that keep trailing zeros
//! (`.120Z`), and data signed with that form exists. The check accepts those
//! two forms only, so each millisecond still has one encoding. Times have
//! no leap seconds, since chrono reads `:60` as the next second.

use anyhow::{bail, Result};

use crate::{constants::ASN1_MAX_NESTING_DEPTH, ASN1NAPIError};

/// Universal tag numbers that the check handles.
mod universal {
	pub(super) const END_OF_CONTENTS: u32 = 0;
	pub(super) const BOOLEAN: u32 = 1;
	pub(super) const INTEGER: u32 = 2;
	pub(super) const BIT_STRING: u32 = 3;
	pub(super) const NULL: u32 = 5;
	pub(super) const OBJECT_IDENTIFIER: u32 = 6;
	pub(super) const ENUMERATED: u32 = 10;
	pub(super) const UTF8_STRING: u32 = 12;
	pub(super) const RELATIVE_OID: u32 = 13;
	pub(super) const SEQUENCE: u32 = 16;
	pub(super) const SET: u32 = 17;
	pub(super) const NUMERIC_STRING: u32 = 18;
	pub(super) const PRINTABLE_STRING: u32 = 19;
	pub(super) const IA5_STRING: u32 = 22;
	pub(super) const UTC_TIME: u32 = 23;
	pub(super) const GENERALIZED_TIME: u32 = 24;
	pub(super) const VISIBLE_STRING: u32 = 26;
	pub(super) const UNIVERSAL_STRING: u32 = 28;
	pub(super) const BMP_STRING: u32 = 30;
}

const CLASS_UNIVERSAL: u8 = 0;
const CLASS_CONTEXT: u8 = 2;

fn not_der(reason: &'static str) -> anyhow::Error {
	ASN1NAPIError::NotDer(reason).into()
}

/// Refuse `data` unless it is exactly one DER element.
pub(crate) fn check_der(data: &[u8]) -> Result<()> {
	let end = check_element(data, 0, 0)?;
	if end != data.len() {
		bail!(not_der("bytes after the top-level element"));
	}

	Ok(())
}

/// Check the element at `pos`, which must end within `data`, and return the
/// offset after it.
fn check_element(data: &[u8], pos: usize, depth: usize) -> Result<usize> {
	if depth > ASN1_MAX_NESTING_DEPTH {
		bail!(ASN1NAPIError::NestingTooDeep);
	}

	let first = *data.get(pos).ok_or_else(|| not_der("missing tag"))?;
	let class = first >> 6;
	let constructed = first & 0x20 != 0;
	let mut pos = pos + 1;

	let mut number = u32::from(first & 0x1F);
	if number == 0x1F {
		let lead = *data.get(pos).ok_or_else(|| not_der("truncated tag"))?;
		if lead == 0x80 {
			bail!(not_der("tag number is not minimal"));
		}

		number = 0;
		loop {
			let byte = *data.get(pos).ok_or_else(|| not_der("truncated tag"))?;
			pos += 1;
			number = number
				.checked_mul(0x80)
				.and_then(|number| number.checked_add(u32::from(byte & 0x7F)))
				.ok_or_else(|| not_der("tag number too large"))?;
			if byte & 0x80 == 0 {
				break;
			}
		}

		if number < 0x1F {
			bail!(not_der("tag number is not minimal"));
		}
	}

	let length_byte = *data.get(pos).ok_or_else(|| not_der("missing length"))?;
	pos += 1;
	let length = match length_byte {
		0x00..=0x7F => usize::from(length_byte),
		0x80 => bail!(not_der("indefinite length")),
		0xFF => bail!(not_der("reserved length form")),
		_ => {
			let count = usize::from(length_byte & 0x7F);
			if count > std::mem::size_of::<usize>() {
				bail!(not_der("length too large"));
			}

			let bytes = data
				.get(pos..pos + count)
				.ok_or_else(|| not_der("truncated length"))?;
			if bytes[0] == 0 {
				bail!(not_der("length is not minimal"));
			}

			let length = bytes
				.iter()
				.fold(0usize, |length, &byte| (length << 8) | usize::from(byte));
			if length < 0x80 {
				bail!(not_der("length is not minimal"));
			}

			pos += count;
			length
		}
	};

	let end = pos
		.checked_add(length)
		.filter(|&end| end <= data.len())
		.ok_or_else(|| not_der("length runs past the data"))?;

	if class == CLASS_UNIVERSAL {
		match number {
			universal::END_OF_CONTENTS => {
				bail!(not_der("end-of-contents outside an indefinite length"))
			}
			universal::SEQUENCE | universal::SET if !constructed => {
				bail!(not_der("SEQUENCE or SET in primitive form"))
			}
			universal::SEQUENCE | universal::SET => {}
			_ if constructed => bail!(not_der("constructed form of a primitive type")),
			_ => check_universal_contents(number, &data[pos..end])?,
		}
	}

	if constructed {
		let contents = &data[..end];
		let mut children = 0;
		let mut child = pos;
		while child < end {
			child = check_element(contents, child, depth + 1)?;
			children += 1;
		}

		/*
		 * A constructed context-specific element is an explicit tag, which
		 * holds exactly one element. The encoders write an implicit tag in
		 * primitive form.
		 */
		if class == CLASS_CONTEXT && children != 1 {
			bail!(not_der("explicit tag must hold exactly one element"));
		}
	}

	Ok(end)
}

fn check_universal_contents(number: u32, contents: &[u8]) -> Result<()> {
	match number {
		universal::BOOLEAN => {
			if contents != [0x00] && contents != [0xFF] {
				bail!(not_der("BOOLEAN must be one byte of 00 or FF"));
			}
		}
		universal::INTEGER | universal::ENUMERATED => match contents {
			[] => bail!(not_der("empty INTEGER")),
			[0x00, next, ..] if next & 0x80 == 0 => bail!(not_der("INTEGER is not minimal")),
			[0xFF, next, ..] if next & 0x80 != 0 => bail!(not_der("INTEGER is not minimal")),
			_ => {}
		},
		universal::BIT_STRING => match contents {
			[] => bail!(not_der("BIT STRING without the unused-bits byte")),
			[unused, ..] if *unused > 7 => {
				bail!(not_der("BIT STRING with more than 7 unused bits"))
			}
			[unused] if *unused != 0 => bail!(not_der("empty BIT STRING with unused bits")),
			[unused, .., last] if last & ((1u8 << unused) - 1) != 0 => {
				bail!(not_der("BIT STRING unused bits are not zero"))
			}
			_ => {}
		},
		universal::NULL => {
			if !contents.is_empty() {
				bail!(not_der("NULL with contents"));
			}
		}
		universal::OBJECT_IDENTIFIER | universal::RELATIVE_OID => check_oid(contents)?,
		universal::UTF8_STRING => {
			if std::str::from_utf8(contents).is_err() {
				bail!(not_der("UTF8String is not valid UTF-8"));
			}
		}
		universal::NUMERIC_STRING => {
			if !contents
				.iter()
				.all(|&byte| byte.is_ascii_digit() || byte == b' ')
			{
				bail!(not_der("NumericString with a character outside its set"));
			}
		}
		universal::PRINTABLE_STRING => {
			if !contents.iter().all(|&byte| is_printable_byte(byte)) {
				bail!(not_der("PrintableString with a character outside its set"));
			}
		}
		universal::IA5_STRING => {
			if !contents.is_ascii() {
				bail!(not_der("IA5String with a byte above 7F"));
			}
		}
		universal::VISIBLE_STRING => {
			if !contents.iter().all(|&byte| (0x20..=0x7E).contains(&byte)) {
				bail!(not_der("VisibleString with a character outside its set"));
			}
		}
		universal::UNIVERSAL_STRING => {
			if contents.len() % 4 != 0 {
				bail!(not_der("UniversalString length is not a multiple of 4"));
			}
		}
		universal::BMP_STRING => {
			if contents.len() % 2 != 0 {
				bail!(not_der("BMPString length is not a multiple of 2"));
			}
			// BMPString holds UCS-2 code units, so surrogates are not characters
			if contents
				.chunks_exact(2)
				.any(|unit| (0xD8..=0xDF).contains(&unit[0]))
			{
				bail!(not_der("BMPString with a surrogate code unit"));
			}
		}
		universal::UTC_TIME => check_utc_time(contents)?,
		universal::GENERALIZED_TIME => check_generalized_time(contents)?,
		_ => {}
	}

	Ok(())
}

/// Whether a byte is in the PrintableString character set.
pub(crate) fn is_printable_byte(byte: u8) -> bool {
	matches!(byte,
		b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b' ' |
		b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' |
		b'/' | b':' | b'=' | b'?'
	)
}

fn check_oid(contents: &[u8]) -> Result<()> {
	if contents.is_empty() {
		bail!(not_der("empty OBJECT IDENTIFIER"));
	}

	let mut starts_arc = true;
	for &byte in contents {
		if starts_arc && byte == 0x80 {
			bail!(not_der("OBJECT IDENTIFIER arc is not minimal"));
		}
		starts_arc = byte & 0x80 == 0;
	}

	if !starts_arc {
		bail!(not_der("OBJECT IDENTIFIER ends inside an arc"));
	}

	Ok(())
}

/// Parse two ASCII digits.
fn two_digits(digits: &[u8]) -> Option<u8> {
	match digits {
		[high @ b'0'..=b'9', low @ b'0'..=b'9'] => Some((high - b'0') * 10 + (low - b'0')),
		_ => None,
	}
}

/// Check `MMDDHHMMSS`: each field in range, and no leap second, so that one
/// instant has one encoding.
fn check_month_to_second(digits: &[u8]) -> bool {
	let field = |index: usize| two_digits(&digits[index * 2..index * 2 + 2]);
	digits.len() == 10
		&& matches!(field(0), Some(1..=12))
		&& matches!(field(1), Some(1..=31))
		&& matches!(field(2), Some(0..=23))
		&& matches!(field(3), Some(0..=59))
		&& matches!(field(4), Some(0..=59))
}

/// UTCTime in DER is `YYMMDDHHMMSSZ`.
fn check_utc_time(contents: &[u8]) -> Result<()> {
	match contents.split_last() {
		Some((b'Z', year))
			if year.len() == 12
				&& two_digits(&year[..2]).is_some()
				&& check_month_to_second(&year[2..]) =>
		{
			Ok(())
		}
		_ => bail!(not_der("UTCTime must be YYMMDDHHMMSSZ")),
	}
}

/// GeneralizedTime is `YYYYMMDDHHMMSS`, then either no fraction or a fraction
/// of exactly three digits that is not `000`, then `Z`. See the module
/// documentation for why.
fn check_generalized_time(contents: &[u8]) -> Result<()> {
	let refuse = || not_der("GeneralizedTime must be YYYYMMDDHHMMSS[.fff]Z");
	let text = match contents.split_last() {
		Some((b'Z', text)) if text.len() >= 14 => text,
		_ => return Err(refuse()),
	};

	let (whole, fraction) = text.split_at(14);
	if !whole[..4].iter().all(u8::is_ascii_digit) || !check_month_to_second(&whole[4..]) {
		return Err(refuse());
	}

	match fraction {
		[] => Ok(()),
		[b'.', digits @ ..]
			if digits.len() == 3 && digits.iter().all(u8::is_ascii_digit) && digits != b"000" =>
		{
			Ok(())
		}
		_ => Err(refuse()),
	}
}

#[cfg(test)]
mod test {
	use super::check_der;

	fn hex(text: &str) -> Vec<u8> {
		hex::decode(text.replace(' ', "")).unwrap()
	}

	fn assert_der(text: &str) {
		assert!(check_der(&hex(text)).is_ok(), "{text} should be accepted");
	}

	fn assert_not_der(text: &str) {
		let error = check_der(&hex(text)).expect_err(&format!("{text} should be refused"));
		assert!(
			error.to_string().contains("not valid DER"),
			"{text}: {error}"
		);
	}

	#[test]
	fn test_accepts_der() {
		for text in [
			"02 01 00",
			"02 01 7F",
			"02 02 00 80",
			"02 01 FF",
			"02 02 FF 7F",
			"01 01 00",
			"01 01 FF",
			"05 00",
			"30 00",
			"30 03 02 01 01",
			"31 05 30 03 02 01 01",
			"A0 03 02 01 01",
			"A0 02 05 00",
			"80 01 AA",
			"80 00",
			"03 01 00",
			"03 02 07 80",
			"03 03 00 FF FF",
			"04 00",
			"06 03 2B 06 01",
			"06 03 2A 86 48",
			"0C 02 C3 A9",
			"13 03 61 3D 3F",
			"16 03 61 2A 62",
			"17 0D 32 32 30 39 32 36 31 30 30 30 30 30 5A",
			"18 0F 32 30 32 32 30 39 32 36 31 30 30 30 30 30 5A",
			"18 13 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 31 32 30 5A",
			"BF 1F 03 02 01 01",
		] {
			assert_der(text);
		}

		let mut long = vec![0x04, 0x81, 0x80];
		long.extend([0u8; 0x80]);
		assert!(check_der(&long).is_ok());
		let mut longer = vec![0x04, 0x82, 0x01, 0x00];
		longer.extend([0u8; 0x100]);
		assert!(check_der(&longer).is_ok());
	}

	#[test]
	fn test_refuses_non_minimal_integers() {
		for text in [
			"02 00",
			"02 02 00 01",
			"02 02 FF FF",
			"02 03 00 00 80",
			"0A 02 00 01",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_non_minimal_lengths() {
		for text in [
			"02 81 01 01",
			"02 84 00 00 00 01 01",
			"30 81 03 02 01 01",
			"04 82 00 80",
			"02 FF 01 01",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_booleans_other_than_00_and_ff() {
		for text in ["01 01 01", "01 01 02", "01 00", "01 02 00 FF"] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_trailing_bytes() {
		for text in [
			"02 01 01 FF",
			"02 01 01 02 01 02",
			"30 03 02 01 01 DE AD BE EF",
			"30 04 02 01 01 FF",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_indefinite_length() {
		for text in [
			"30 80 02 01 01 00 00",
			"A0 80 02 01 01 00 00",
			"30 07 30 80 02 01 01 00 00",
			"00 00",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_explicit_tags_without_exactly_one_element() {
		for text in [
			"A0 06 02 01 01 02 01 02",
			"A0 08 30 03 02 01 01 04 01 AB",
			"A0 04 02 01 01 FF",
			"A0 00",
			"A3 00",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_null_with_contents() {
		for text in ["05 01 00", "05 02 AB CD"] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_constructed_primitive_types() {
		for text in [
			"24 06 04 01 AA 04 01 BB",
			"2C 06 0C 01 61 0C 01 62",
			"23 03 03 01 00",
			"22 03 02 01 01",
			"10 00",
			"11 00",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_bad_bit_strings() {
		for text in [
			"03 00",
			"03 01 01",
			"03 02 08 00",
			"03 02 01 01",
			"03 02 04 0F",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_bad_object_identifiers() {
		for text in [
			"06 00",
			"06 04 2B 80 06 01",
			"06 02 2B 86",
			"06 03 80 01 01",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_strings_outside_their_set() {
		for text in [
			"13 03 61 2A 62",
			"13 01 01",
			"13 02 C3 A9",
			"16 02 C3 A9",
			"0C 02 FF FE",
			"12 01 41",
			"1A 01 7F",
			"1E 01 00",
			"1C 02 00 00",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_times_outside_der() {
		for text in [
			// UTCTime without seconds, with an offset, without Z
			"17 0B 32 32 30 39 32 36 31 30 30 30 5A",
			"17 11 32 32 30 39 32 36 31 30 30 30 30 30 2B 30 31 30 30",
			"17 0C 32 32 30 39 32 36 31 30 30 30 30 30",
			// GeneralizedTime with a short fraction, an empty fraction, a comma, no Z
			"18 11 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 30 5A",
			"18 12 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 31 30 5A",
			"18 10 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 5A",
			"18 11 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2C 35 5A",
			"18 0E 32 30 32 32 30 39 32 36 31 30 30 30 30 30",
			// GeneralizedTime fractions other than three digits, and .000
			"18 11 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 35 5A",
			"18 14 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 31 32 33 34 5A",
			"18 13 32 30 32 32 30 39 32 36 31 30 30 30 30 30 2E 30 30 30 5A",
			// Leap seconds, and fields out of range
			"18 0F 32 30 32 36 30 31 30 31 30 30 30 30 36 30 5A",
			"17 0D 32 36 30 31 30 31 30 30 30 30 36 30 5A",
			"18 0F 32 30 32 36 31 33 30 31 30 30 30 30 30 30 5A",
			"18 0F 32 30 32 36 30 31 30 30 30 30 30 30 30 30 5A",
			"17 0D 32 36 30 31 30 31 32 34 30 30 30 30 5A",
			"17 0D 32 36 30 31 30 31 30 30 36 30 30 30 5A",
		] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_non_minimal_tags() {
		for text in ["9F 01 01 00", "BF 80 1F 03 02 01 01"] {
			assert_not_der(text);
		}
	}

	#[test]
	fn test_refuses_truncated_input() {
		for text in ["", "30", "30 05 02 01", "02 82 01", "04 84 FF FF FF FF"] {
			assert_not_der(text);
		}
	}
}
