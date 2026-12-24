use std::str::FromStr;

use anyhow::{bail, Result};
use chrono::{DateTime, Datelike, FixedOffset, NaiveDateTime, TimeZone, Utc};
use napi::{
	bindgen_prelude::FromNapiValue, Env, JsArrayBuffer, JsBoolean, JsBuffer, JsDate, JsNumber,
	JsString, JsUnknown, ValueType,
};
use num_bigint::{BigInt, Sign};
use rasn::{ber::de::DecoderOptions, types::Utf8String, Decode, Tag};

use crate::{
	constants::{ASN1_DATE_TIME_GENERAL_FORMAT_WITH_MS, ASN1_DATE_TIME_UTC_FORMAT},
	der::is_printable_byte,
	get_js_obj_from_asn_string,
	types::{ASN1Data, JsValue},
	ASN1NAPIError,
};

/// Get utf16 bytes from a string.
pub(crate) fn get_utf16_from_string<T: AsRef<str>>(value: T) -> Vec<u16> {
	value.as_ref().encode_utf16().collect::<Vec<u16>>()
}

/// Get a Vec<u32> of the numbers in an OID string.
pub(crate) fn get_oid_elements_from_string<T: AsRef<str>>(value: T) -> Result<Vec<u32>> {
	value
		.as_ref()
		.split('.')
		.map(str::parse::<u32>)
		.map(|r| Ok(r?))
		.collect()
}

/// Get a string representation of the OID.
pub(crate) fn get_string_from_oid_elements<T: AsRef<[u32]>>(value: T) -> Result<String> {
	Ok(value
		.as_ref()
		.iter()
		.map(|v| v.to_string())
		.collect::<Vec<String>>()
		.join("."))
}

/// Get a sign as a bool and a Vec<u64> of words from a BigInt.
pub(crate) fn get_words_from_big_int(data: BigInt) -> (bool, Vec<u64>) {
	let (sign, words) = data.to_u64_digits();
	(sign == Sign::Minus, words)
}

/// Helper for handling date/times with milliseconds
/// TODO rasn library does not properly handle dates with milliseconds.
#[allow(deprecated)]
pub(crate) fn get_utc_date_time_from_asn1_milli<T: AsRef<[u8]>>(data: T) -> Result<DateTime<Utc>> {
	let mut decoder = rasn::ber::de::Decoder::new(data.as_ref(), DecoderOptions::ber());
	let (decoded, format, is_utc_time) = match data.as_ref().first().unwrap_or(&0) {
		0x17 => (
			Utf8String::decode_with_tag(&mut decoder, Tag::UTC_TIME),
			ASN1_DATE_TIME_UTC_FORMAT,
			true,
		),
		0x18 => (
			Utf8String::decode_with_tag(&mut decoder, Tag::GENERALIZED_TIME),
			ASN1_DATE_TIME_GENERAL_FORMAT_WITH_MS,
			false,
		),
		_ => bail!(ASN1NAPIError::MalformedData),
	};

	if let Ok(decoded) = decoded {
		if let Some(offset) = FixedOffset::east_opt(0) {
			let mut naive = NaiveDateTime::parse_from_str(&decoded, format)?;

			// RFC 5280 §4.1.2.5.1: UTCTime pivots at 50 (>= 50 → 19xx),
			// but chrono's %y pivots at 70. Correct the 50-69 range.
			// See `<https://github.com/chronotope/chrono/issues/1152>`
			if is_utc_time && naive.year() >= 2050 {
				naive = naive
					.with_year(naive.year() - 100)
					.ok_or(ASN1NAPIError::MalformedData)?;
			}

			Ok(DateTime::<FixedOffset>::from_utc(naive, offset).with_timezone(&Utc))
		} else {
			bail!(ASN1NAPIError::MalformedData)
		}
	} else {
		bail!(ASN1NAPIError::MalformedData)
	}
}

/// Get an chrono datetime from a JsUnknown.
/// JavaScript Date objects are described in
/// [Section 20.3](https://tc39.github.io/ecma262/#sec-date-objects)
/// of the ECMAScript Language Specification.
#[allow(deprecated)]
pub(crate) fn get_fixed_date_from_js(data: JsUnknown) -> Result<DateTime<FixedOffset>> {
	let js_date = JsDate::try_from(data)?;
	let value = js_date.value_of()?;

	// An invalid Date has a NaN time value
	if !value.is_finite() {
		bail!(ASN1NAPIError::UnknownDateFormat)
	}

	let timestamp = value as i64;
	let ts_secs = timestamp.div_euclid(1000);
	let ts_ns = (timestamp.rem_euclid(1000) * 1_000_000) as u32;

	if let (Some(datetime), Some(offset)) = (
		NaiveDateTime::from_timestamp_opt(ts_secs, ts_ns),
		FixedOffset::east_opt(0),
	) {
		Ok(DateTime::<FixedOffset>::from_utc(datetime, offset))
	} else {
		bail!(ASN1NAPIError::MalformedData)
	}
}

/// Get an ASN1 boolean from a JsUnknown.
pub(crate) fn get_boolean_from_js(data: JsUnknown) -> Result<bool> {
	Ok(JsBoolean::from_unknown(data)?.get_value()?)
}

/// Get a string from a JsUnknown.
pub(crate) fn get_string_from_js(data: JsUnknown) -> Result<String> {
	Ok(JsString::from_unknown(data)?.into_utf8()?.into_owned()?)
}

/// Get an i64 integer from a JsUnknown. N-API drops the fraction, turns NaN
/// and infinities into 0 and clamps larger values, so refuse those numbers.
pub(crate) fn get_integer_from_js(data: JsUnknown) -> Result<i64> {
	let value = JsNumber::from_unknown(data)?.get_double()?;

	// Both bounds are exact as f64, unlike i64::MAX
	const LIMIT: f64 = 9_223_372_036_854_775_808.0;
	if value.fract() != 0.0 || !(-LIMIT..LIMIT).contains(&value) {
		bail!(ASN1NAPIError::InvalidInteger)
	}

	Ok(value as i64)
}

/// Get an i128 integer from a JsUnknown.
pub(crate) fn get_big_int_from_js(data: JsUnknown) -> Result<BigInt> {
	Ok(BigInt::from_str(
		data.coerce_to_string()?.into_utf8()?.as_str()?,
	)?)
}

/// Get a Vec<u8> via a JsBuffer from a JsUnknown.
pub(crate) fn get_buffer_from_js(data: JsUnknown) -> Result<Vec<u8>> {
	Ok(JsBuffer::from_unknown(data)?.into_value()?.to_vec())
}

/// Get a Vec<u8> via a JsArrayBuffer from a JsUnknown.
pub(crate) fn get_array_buffer_from_js(data: JsUnknown) -> Result<Vec<u8>> {
	Ok(JsArrayBuffer::from_unknown(data)?.into_value()?.to_vec())
}

/// Get a Vec<u8> from a JsUnknown.
pub(crate) fn get_vec_from_js(data: JsUnknown) -> Result<Vec<u8>> {
	Ok(Vec::<u8>::from_unknown(data)?)
}

/// Get a Vec<ASN1Data> from a JsUnknown.
pub(crate) fn get_array_from_js(data: JsUnknown) -> Result<Vec<ASN1Data>> {
	let obj = data.coerce_to_object()?;
	let len = obj.get_array_length()?;
	let mut result = Vec::new();

	for i in 0..len {
		result.push(ASN1Data::try_from(obj.get_element::<JsUnknown>(i)?)?);
	}

	Ok(result)
}

/// Get a Vec<u8> from a JsUnknown.
pub(crate) fn get_vec_from_js_unknown(data: JsUnknown) -> Result<Vec<u8>> {
	Ok(match data.get_type()? {
		ValueType::Object if data.is_array()? => get_vec_from_js(data)?,
		ValueType::Object if data.is_buffer()? => get_buffer_from_js(data)?,
		// There is no check for is_array_buffer in NAPI
		// TODO create a pull request for them
		_ => get_array_buffer_from_js(data)?,
	})
}

/// Get an ASN1Data String from a JsUnknown.
pub(crate) fn get_asn_string_type_from_js_unknown(data: JsUnknown) -> Result<ASN1Data> {
	let data = get_string_from_js(data)?;
	if is_printable_string(&data) {
		Ok(ASN1Data::PrintableString(data.into()))
	} else if is_ia5_string(&data) {
		Ok(ASN1Data::Ia5String(data.into()))
	} else {
		Ok(ASN1Data::Utf8String(data.into()))
	}
}

/// Whether a string can be written as a BMPString: every character is in
/// the Basic Multilingual Plane, so it is one UCS-2 code unit.
pub(crate) fn is_bmp_string(data: &str) -> bool {
	data.chars().all(|c| (c as u32) <= 0xFFFF)
}

/// Decode BMPString contents: UCS-2, big-endian. The DER check has
/// already refused an odd length and surrogate code units.
pub(crate) fn get_string_from_bmp_bytes(data: &[u8]) -> Result<String> {
	if data.len() % 2 != 0 {
		bail!(ASN1NAPIError::NotDer(
			"BMPString length is not a multiple of 2"
		));
	}

	let units = data
		.chunks_exact(2)
		.map(|unit| u16::from_be_bytes([unit[0], unit[1]]));
	let mut value = String::with_capacity(data.len() / 2);
	for unit in char::decode_utf16(units) {
		match unit {
			Ok(c) if (c as u32) <= 0xFFFF => value.push(c),
			_ => bail!(ASN1NAPIError::NotDer(
				"BMPString with a surrogate code unit"
			)),
		}
	}

	Ok(value)
}

/// Whether a JS string holds any UTF-16 surrogate code unit, paired or not.
pub(crate) fn has_utf16_surrogate(data: JsUnknown) -> Result<bool> {
	let units = JsString::from_unknown(data)?.into_utf16()?;
	Ok(units
		.as_slice()
		.iter()
		.any(|unit| (0xD800..=0xDFFF).contains(unit)))
}

/// Encode a string as BMPString contents (UCS-2, big-endian).
pub(crate) fn get_bmp_bytes_from_string(data: &str) -> Option<Vec<u8>> {
	let mut bytes = Vec::with_capacity(data.len() * 2);
	for c in data.chars() {
		let code = u16::try_from(c as u32).ok()?;
		bytes.extend_from_slice(&code.to_be_bytes());
	}
	Some(bytes)
}

/// UTCTime holds a two-digit year, which stands for 1950 to 2049.
pub(crate) fn check_utc_time_year<Tz: TimeZone>(date: &DateTime<Tz>) -> Result<()> {
	if (1950..2050).contains(&date.with_timezone(&Utc).year()) {
		Ok(())
	} else {
		bail!(ASN1NAPIError::InvalidUtcTime)
	}
}

/// Get an ASN1Data Date from a JsUnknown.
pub(crate) fn get_asn_date_type_from_js_unknown(data: JsUnknown) -> Result<ASN1Data> {
	let date = get_fixed_date_from_js(data)?;
	if date.year() < 2050 {
		check_utc_time_year(&date)?;
		Ok(ASN1Data::UtcTime(date.to_utc()))
	} else {
		Ok(ASN1Data::GeneralizedTime(date))
	}
}

/// Get an JsValue String from an ASN1Data.
pub(crate) fn get_js_value_from_asn1_data(env: Env, kind: &str, value: &str) -> Result<JsValue> {
	Ok(match kind {
		"PrintableString" => {
			JsValue::String(env.create_string_utf16(get_utf16_from_string(value).as_ref())?)
		}
		"Ia5String" => {
			if is_printable_string(value) {
				JsValue::Object(get_js_obj_from_asn_string(
					env,
					value.to_string(),
					"ia5".to_string(),
				)?)
			} else {
				JsValue::String(env.create_string_utf16(get_utf16_from_string(value).as_ref())?)
			}
		}
		"Utf8String" => {
			if is_printable_string(value) || is_ia5_string(value) {
				JsValue::Object(get_js_obj_from_asn_string(
					env,
					value.to_string(),
					"utf8".to_string(),
				)?)
			} else {
				JsValue::String(env.create_string_utf16(get_utf16_from_string(value).as_ref())?)
			}
		}
		_ => bail!(ASN1NAPIError::UnknownStringFormat),
	})
}

/// Check if a string is a printable string.
pub(crate) fn is_printable_string(data: &str) -> bool {
	data.bytes().all(is_printable_byte)
}

/// Check if a string is an IA5 string.
pub(crate) fn is_ia5_string(data: &str) -> bool {
	data.chars().all(|c| c.is_ascii())
}

/// Return the kind of string this should be encoded as
pub(crate) fn get_string_kind_tag(data: &str) -> Tag {
	if is_printable_string(data) {
		Tag::PRINTABLE_STRING
	} else if is_ia5_string(data) {
		Tag::IA5_STRING
	} else {
		Tag::UTF8_STRING
	}
}

pub(crate) fn convert_string_kind_to_tag(kind: &str) -> Result<Tag> {
	Ok(match kind {
		"printable" => Tag::PRINTABLE_STRING,
		"ia5" => Tag::IA5_STRING,
		"utf8" => Tag::UTF8_STRING,
		"bmp" => Tag::BMP_STRING,
		_ => bail!(ASN1NAPIError::UnknownStringFormat),
	})
}

pub(crate) fn get_string_kind_from_tag(tag: Tag) -> &'static str {
	match tag {
		Tag::PRINTABLE_STRING => "printable",
		Tag::IA5_STRING => "ia5",
		Tag::UTF8_STRING => "utf8",
		Tag::BMP_STRING => "bmp",
		_ => "unknown",
	}
}

/// The "rasn" library authors forgot to include a way to get the header
/// length for a tag, so we must re-implement ASN.1 BER parsing here.
pub(crate) fn header_length(data: &[u8]) -> Result<usize, &'static str> {
	if data.is_empty() {
		return Err("data too short for tag");
	}

	match read_ber_header(data, 0) {
		Some(header) => Ok(header.content_start),
		None => Err("data too short for header"),
	}
}

/// One BER header.
struct BerHeader {
	/// Whether the element is a constructed universal string: BIT STRING,
	/// OCTET STRING, UTF8String or a tag number from 18 to 30 (the restricted
	/// strings and the time types), in the short or the long tag form. rasn
	/// decodes the parts of these as described for `check_nesting_depth`.
	constructed_universal_string: bool,
	constructed: bool,
	/// Offset of the first content byte.
	content_start: usize,
	/// `None` for indefinite length.
	content_length: Option<usize>,
}

/// Read one BER header at `pos`. Returns `None` when the header cannot be
/// read.
fn read_ber_header(data: &[u8], pos: usize) -> Option<BerHeader> {
	let first = *data.get(pos)?;
	let constructed = first & 0x20 != 0;
	let mut pos = pos + 1;

	// `None` when the long form does not fit in a `u32`, which rasn rejects
	let mut tag_number = Some(u32::from(first & 0x1F));
	if first & 0x1F == 0x1F {
		tag_number = Some(0);
		loop {
			let tag_byte = *data.get(pos)?;
			pos += 1;
			tag_number = tag_number
				.and_then(|number| number.checked_mul(0x80))
				.and_then(|number| number.checked_add(u32::from(tag_byte & 0x7F)));
			if tag_byte & 0x80 == 0 {
				break;
			}
		}
	}

	let length_byte = *data.get(pos)?;
	pos += 1;

	let content_length = match length_byte {
		0x00..=0x7F => Some(length_byte as usize),
		0x80 if constructed => None,
		0x80 => return None,
		_ => {
			let mut length: usize = 0;
			for _ in 0..(length_byte & 0x7F) {
				length = length
					.checked_mul(0x100)?
					.checked_add(*data.get(pos)? as usize)?;
				pos += 1;
			}
			Some(length)
		}
	};

	Some(BerHeader {
		constructed_universal_string: constructed
			&& first & 0xC0 == 0
			&& matches!(tag_number, Some(3 | 4 | 12 | 18..=30)),
		constructed,
		content_start: pos,
		content_length,
	})
}

/// One open constructed element during the walk in `check_nesting_depth`.
struct OpenElement {
	/// End offset, `None` for indefinite length.
	end: Option<usize>,
	/// Depth counted before this element opened.
	depth_at_open: usize,
	/// Whether each constructed child adds a level for the children after it.
	counts_siblings: bool,
}

/// Reject BER data that would make decoding recurse deeper than `max_depth`.
///
/// Decoding recurses once per nesting level. rasn also recurses once per
/// constructed child of an indefinite-length element or of a constructed
/// string, because it parses a definite-length constructed child there
/// together with the siblings after it instead of with its own contents. So
/// in those elements each definite-length constructed child adds one level
/// for the children after it, until the parent ends. An indefinite-length
/// child adds nothing after its end-of-contents marker, since rasn returns
/// from it there. The subtree of each child still counts from its own depth,
/// so the depths of sibling subtrees do not add up. The walk runs over the
/// headers of the first element without recursion, before anything is
/// decoded.
///
/// Only depth is rejected here. When a header cannot be read, the walk skips
/// to the end of the innermost definite-length element that holds it, which is
/// where the decoder gives up on that element too, and leaves the error to the
/// decoder.
pub(crate) fn check_nesting_depth(data: &[u8], max_depth: usize) -> Result<()> {
	let mut open: Vec<OpenElement> = Vec::new();
	// Depth counted toward the limit.
	let mut depth: usize = 0;
	let mut pos = 0;

	// Close the innermost open element.
	let close = |open: &mut Vec<OpenElement>, depth: &mut usize| {
		if let Some(element) = open.pop() {
			let parent_counts_siblings = open.last().is_some_and(|parent| parent.counts_siblings);
			*depth = element.depth_at_open;
			if element.end.is_some() && parent_counts_siblings {
				*depth += 1;
			}
		}
	};

	loop {
		while let Some(&OpenElement { end: Some(end), .. }) = open.last() {
			if pos < end {
				break;
			}
			close(&mut open, &mut depth);
		}

		if open.is_empty() && pos > 0 {
			return Ok(());
		}

		if open.last().is_some_and(|element| element.end.is_none())
			&& data.get(pos..pos + 2) == Some(&[0, 0])
		{
			close(&mut open, &mut depth);
			pos += 2;
			continue;
		}

		let limit = open
			.iter()
			.rev()
			.find_map(|element| element.end)
			.unwrap_or(data.len());
		let header = read_ber_header(data, pos).and_then(|header| {
			let end = match header.content_length {
				Some(length) => Some(header.content_start.checked_add(length)?),
				None => None,
			};

			if pos >= limit || end.unwrap_or(header.content_start) > limit {
				return None;
			}

			Some((
				header.constructed,
				header.constructed_universal_string,
				header.content_start,
				end,
			))
		});

		match header {
			Some((true, string, start, end)) => {
				open.push(OpenElement {
					end,
					depth_at_open: depth,
					counts_siblings: end.is_none() || string,
				});
				depth += 1;
				if depth > max_depth {
					bail!(ASN1NAPIError::NestingTooDeep);
				}
				pos = start;
			}
			Some((false, _, _, Some(end))) => pos = end,
			_ => loop {
				match open.last() {
					None => return Ok(()),
					Some(OpenElement { end: None, .. }) => close(&mut open, &mut depth),
					Some(&OpenElement { end: Some(end), .. }) => {
						close(&mut open, &mut depth);
						pos = end;
						break;
					}
				}
			},
		}
	}
}

#[cfg(test)]
mod test {
	use anyhow::Result;
	use chrono::{Datelike, TimeZone, Utc};
	use num_bigint::BigInt;

	use crate::utils::get_utf16_from_string;

	use super::check_nesting_depth;
	use super::get_oid_elements_from_string;
	use super::get_string_from_oid_elements;
	use super::get_utc_date_time_from_asn1_milli;
	use super::get_words_from_big_int;

	fn build_time_der(tag: u8, time_str: &str) -> Vec<u8> {
		let bytes = time_str.as_bytes();
		let mut der = Vec::with_capacity(2 + bytes.len());
		der.push(tag);
		der.push(bytes.len() as u8);
		der.extend_from_slice(bytes);
		der
	}

	fn utc_time_der(time_str: &str) -> Vec<u8> {
		build_time_der(0x17, time_str)
	}

	fn generalized_time_der(time_str: &str) -> Vec<u8> {
		build_time_der(0x18, time_str)
	}

	#[test]
	fn test_get_utf16_from_string() {
		assert_eq!(get_utf16_from_string("test"), vec![0x74, 0x65, 0x73, 0x74]);
	}

	#[test]
	fn test_oid_roundtrip() -> Result<()> {
		let cases: &[(&str, &[u32])] = &[("2.5.4.5", &[2, 5, 4, 5])];

		for (string, elements) in cases {
			assert_eq!(
				get_oid_elements_from_string(string)?,
				*elements,
				"parse {string}"
			);
			assert_eq!(
				get_string_from_oid_elements(*elements)?,
				*string,
				"format {elements:?}"
			);
		}

		Ok(())
	}

	#[test]
	fn test_get_words_from_big_int() {
		let cases: &[(i128, bool, &[u64])] = &[
			(18591708106338011145, false, &[0x203040506070809, 0x01]),
			(-18591708106338011145, true, &[0x203040506070809, 0x01]),
		];

		for (value, expected_negative, expected_words) in cases {
			let (negative, words) = get_words_from_big_int(BigInt::from(*value));
			assert_eq!(negative, *expected_negative, "sign for {value}");
			assert_eq!(words.as_slice(), *expected_words, "words for {value}");
		}
	}

	#[test]
	fn test_utc_time_rfc5280_pivot() -> Result<()> {
		// RFC 5280 §4.1.2.5.1: >= 50 → 19xx, < 50 → 20xx
		let cases: &[(&str, i32)] = &[
			("000601120000Z", 2000), // below pivot, 21st century
			("490601120000Z", 2049), // boundary: last year below pivot
			("500601120000Z", 1950), // boundary: first year at pivot
			("690101000000Z", 1969), // above pivot, chrono disagrees (bug case)
			("700601120000Z", 1970), // at chrono's pivot, both agree
			("990601120000Z", 1999), // max 2-digit year
		];

		for (time_str, expected_year) in cases {
			let result = get_utc_date_time_from_asn1_milli(utc_time_der(time_str))?;
			assert_eq!(
				result.year(),
				*expected_year,
				"UTCTime {time_str} should decode to year {expected_year}"
			);
		}

		Ok(())
	}

	#[test]
	fn test_generalized_time_decode() -> Result<()> {
		let cases = [
			(
				"20220622181800.210Z",
				Utc.timestamp_millis_opt(1655921880210).single(),
			),
			(
				"20220926100000Z",
				Utc.with_ymd_and_hms(2022, 9, 26, 10, 0, 0).single(),
			),
		];

		for (time_str, expected) in cases {
			let expected =
				expected.ok_or_else(|| anyhow::anyhow!("invalid test date {time_str}"))?;
			let result = get_utc_date_time_from_asn1_milli(generalized_time_der(time_str))?;
			assert_eq!(result, expected, "GeneralizedTime {time_str}");
		}

		Ok(())
	}

	/// Wrap an INTEGER in `depth` definite-length SEQUENCEs.
	fn nested_sequences(depth: usize) -> Vec<u8> {
		let mut data = vec![0x02, 0x01, 0x01];
		for _ in 0..depth {
			let length = data.len();
			let mut wrapped = vec![0x30];
			if length < 0x80 {
				wrapped.push(length as u8);
			} else {
				let bytes: Vec<u8> = length
					.to_be_bytes()
					.into_iter()
					.skip_while(|byte| *byte == 0)
					.collect();
				wrapped.push(0x80 | bytes.len() as u8);
				wrapped.extend(bytes);
			}
			wrapped.extend(data);
			data = wrapped;
		}
		data
	}

	/// Assert that the nesting check failed with `NestingTooDeep`.
	fn assert_too_deep(result: Result<()>) {
		let error = result.expect_err("expected the nesting check to reject the input");
		assert!(
			matches!(
				error.downcast_ref::<crate::ASN1NAPIError>(),
				Some(crate::ASN1NAPIError::NestingTooDeep)
			),
			"expected NestingTooDeep, got {error}"
		);
	}

	/// An indefinite-length element with tag `tag` holding `count` empty
	/// SEQUENCEs side by side.
	fn indefinite_with_siblings(tag: u8, count: usize) -> Vec<u8> {
		let mut data = vec![tag, 0x80];
		data.extend([0x30, 0x00].repeat(count));
		data.extend([0x00, 0x00]);
		data
	}

	/// `content` inside a definite-length SEQUENCE.
	fn definite_sequence(content: &[u8]) -> Vec<u8> {
		definite_element(0x30, content)
	}

	/// `content` inside a definite-length element with tag `tag`.
	fn definite_element(tag: u8, content: &[u8]) -> Vec<u8> {
		let mut data = vec![tag, 0x84];
		data.extend((content.len() as u32).to_be_bytes());
		data.extend(content);
		data
	}

	/// Wrap an INTEGER in `depth` indefinite-length SEQUENCEs.
	fn nested_indefinite_sequences(depth: usize) -> Vec<u8> {
		let mut data = vec![0x30, 0x80].repeat(depth);
		data.extend([0x02, 0x01, 0x01]);
		data.extend([0x00, 0x00].repeat(depth));
		data
	}

	#[test]
	fn test_check_nesting_depth_at_limit() {
		assert!(check_nesting_depth(&nested_sequences(8), 8).is_ok());
		assert!(check_nesting_depth(&nested_indefinite_sequences(8), 8).is_ok());
		assert!(check_nesting_depth(&[0x02, 0x01, 0x01], 0).is_ok());
	}

	#[test]
	fn test_check_nesting_depth_over_limit() {
		assert_too_deep(check_nesting_depth(&nested_sequences(9), 8));
		assert_too_deep(check_nesting_depth(&nested_indefinite_sequences(9), 8));
		assert_too_deep(check_nesting_depth(&nested_sequences(100_000), 128));
	}

	#[test]
	fn test_check_nesting_depth_counts_depth_not_width() {
		// Many siblings at one level are not nesting
		let mut content = Vec::new();
		for _ in 0..1000 {
			content.extend(nested_sequences(4));
		}
		let mut data = vec![0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8];
		data.extend(content);
		assert!(check_nesting_depth(&data, 5).is_ok());
		assert_too_deep(check_nesting_depth(&data, 4));
	}

	#[test]
	fn test_check_nesting_depth_ignores_trailing_data() {
		let mut data = vec![0x02, 0x01, 0x01];
		data.extend(nested_sequences(10));
		assert!(check_nesting_depth(&data, 2).is_ok());
	}

	#[test]
	fn test_check_nesting_depth_leaves_malformed_data_to_decoder() {
		assert!(check_nesting_depth(&[], 8).is_ok());
		assert!(check_nesting_depth(&[0x30], 8).is_ok());
		assert!(check_nesting_depth(&[0x30, 0x05, 0x02], 8).is_ok());
		assert!(check_nesting_depth(&[0x30, 0x89, 1, 2, 3, 4, 5, 6, 7, 8, 9], 8).is_ok());
	}

	#[test]
	fn test_check_nesting_depth_after_malformed_sibling() {
		// A malformed element ends the walk of its definite-length parent, but
		// a deep sibling of that parent is still checked
		let deep = nested_sequences(20);
		let broken = vec![0x30, 0x03, 0x04, 0x7F, 0x00];
		let mut content = broken;
		content.extend(&deep);
		let mut data = vec![0x30, 0x82, (content.len() >> 8) as u8, content.len() as u8];
		data.extend(content);
		assert_too_deep(check_nesting_depth(&data, 10));
	}

	#[test]
	fn test_check_nesting_depth_with_default_limit() {
		for depth in [
			nested_sequences(1),
			nested_sequences(127),
			nested_indefinite_sequences(128),
		] {
			assert!(check_nesting_depth(&depth, crate::constants::ASN1_MAX_NESTING_DEPTH).is_ok());
		}
		assert_too_deep(check_nesting_depth(
			&nested_sequences(129),
			crate::constants::ASN1_MAX_NESTING_DEPTH,
		));
	}

	#[test]
	fn test_check_nesting_depth_counts_constructed_siblings_under_indefinite_length() {
		// rasn recurses once per constructed sibling under an open
		// indefinite-length element, so siblings there count as depth
		assert!(check_nesting_depth(&indefinite_with_siblings(0x21, 7), 8).is_ok());
		assert_too_deep(check_nesting_depth(&indefinite_with_siblings(0x21, 8), 8));
		assert_too_deep(check_nesting_depth(
			&indefinite_with_siblings(0x21, 200_000),
			128,
		));
		assert_too_deep(check_nesting_depth(
			&definite_sequence(&indefinite_with_siblings(0x30, 200_000)),
			128,
		));

		// The count returns to the depth before the element after its
		// end-of-contents marker, so siblings of indefinite elements are not
		// counted together
		let mut content = Vec::new();
		for _ in 0..1000 {
			content.extend(indefinite_with_siblings(0x30, 3));
		}
		let data = definite_sequence(&content);
		assert!(check_nesting_depth(&data, 5).is_ok());
		assert_too_deep(check_nesting_depth(&data, 4));
	}

	#[test]
	fn test_check_nesting_depth_counts_constructed_siblings_in_constructed_strings() {
		// rasn also recurses once per constructed part of a constructed
		// string, whether the string has definite or indefinite length
		for tag in [0x23, 0x24, 0x2C, 0x33, 0x37, 0x3E] {
			let parts = [0x24, 0x00].repeat(7);
			assert!(check_nesting_depth(&definite_element(tag, &parts), 8).is_ok());
			let parts = [0x24, 0x00].repeat(8);
			assert_too_deep(check_nesting_depth(&definite_element(tag, &parts), 8));
		}
		for tag in [0x23, 0x24] {
			let parts = [0x24, 0x00].repeat(60_000);
			assert_too_deep(check_nesting_depth(&definite_element(tag, &parts), 128));
		}

		// rasn also reads a tag number below 31 in the long form
		let mut data = vec![0x3F, 0x04, 0x84];
		let parts = [0x3F, 0x04, 0x00].repeat(60_000);
		data.extend((parts.len() as u32).to_be_bytes());
		data.extend(&parts);
		assert_too_deep(check_nesting_depth(&data, 128));
		let mut data = vec![0x3F, 0x80, 0x04, 0x84];
		let parts = [0x24, 0x00].repeat(60_000);
		data.extend((parts.len() as u32).to_be_bytes());
		data.extend(&parts);
		assert_too_deep(check_nesting_depth(&data, 128));

		// Other definite-length constructed elements do not count siblings
		let parts = [0x30, 0x00].repeat(60_000);
		assert!(check_nesting_depth(&definite_element(0x30, &parts), 2).is_ok());
		assert!(check_nesting_depth(&definite_element(0x3F, &[0x1F, 0x00]), 2).is_ok());
	}

	#[test]
	fn test_check_nesting_depth_does_not_add_up_sibling_subtrees() {
		// Each SEQUENCE chain under the indefinite-length element counts from
		// its own depth, plus one per chain before it
		let mut data = vec![0x30, 0x80];
		for _ in 0..3 {
			data.extend(nested_sequences(60));
		}
		data.extend([0x00, 0x00]);
		assert!(check_nesting_depth(&data, 63).is_ok());
		assert_too_deep(check_nesting_depth(&data, 62));
		assert!(check_nesting_depth(&data, crate::constants::ASN1_MAX_NESTING_DEPTH).is_ok());
	}
}
