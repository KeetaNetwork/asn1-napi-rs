/// Key string for "type" attribute of objects.
pub(crate) const ASN1_OBJECT_TYPE_KEY: &str = "type";
/// Key string for "value" attribute of objects.
pub(crate) const ASN1_OBJECT_VALUE_KEY: &str = "value";
/// Key string for "kind" attribute of objects.
pub(crate) const ASN1_OBJECT_KIND_KEY: &str = "kind";
/// Key string for "date" attribute of objects.
pub(crate) const ASN1_OBJECT_DATE_KEY: &str = "date";
/// Key string for "name" attribute of objects.
pub(crate) const ASN1_OBJECT_NAME_KEY: &str = "name";
/// Key string for "fieldNames" attribute of struct objects.
pub(crate) const ASN1_OBJECT_FIELD_NAMES_KEY: &str = "fieldNames";
/// Key string for "contains" attribute of struct objects.
pub(crate) const ASN1_OBJECT_CONTAINS_KEY: &str = "contains";
/// ASN1 Date format for GeneralizedTime but without milliseconds.
pub(crate) const ASN1_DATE_TIME_GENERAL_FORMAT: &str = "%Y%m%d%H%M%SZ";
/// ASN1 Date format for GeneralizedTime with milliseconds.
pub(crate) const ASN1_DATE_TIME_GENERAL_FORMAT_WITH_MS: &str = "%Y%m%d%H%M%S%.3fZ";
/// ASN1 Date format for UTCTime.
pub(crate) const ASN1_DATE_TIME_UTC_FORMAT: &str = "%y%m%d%H%M%SZ";
/// ASN1 null data.
pub(crate) const ASN1_NULL: &[u8] = &[0x05, 0x00];
/// Deepest recursion that the decode entries accept, counted by
/// `check_nesting_depth`: one per nesting level, plus one per definite-length
/// constructed child before it in an indefinite-length element or a
/// constructed string. Real certificates, blocks
/// and vote staples are DER and nest fewer than 20 levels.
pub(crate) const ASN1_MAX_NESTING_DEPTH: usize = 128;
