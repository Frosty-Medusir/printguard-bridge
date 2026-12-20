pub mod ops {
    pub const PRINT_JOB: u16 = 0x0002;
    pub const VALIDATE_JOB: u16 = 0x0004;
    pub const CREATE_JOB: u16 = 0x0005;
    pub const SEND_DOCUMENT: u16 = 0x0006;
    pub const CANCEL_JOB: u16 = 0x0008;
    pub const GET_JOB_ATTRIBUTES: u16 = 0x0009;
    pub const GET_JOBS: u16 = 0x000A;
    pub const GET_PRINTER_ATTRIBUTES: u16 = 0x000B;
}

pub mod status {
    pub const SUCCESSFUL_OK: u16 = 0x0000;
    pub const SUCCESSFUL_OK_IGNORED_OR_SUBSTITUTED: u16 = 0x0001;
    pub const CLIENT_ERROR_BAD_REQUEST: u16 = 0x0400;
    pub const CLIENT_ERROR_NOT_AUTHORIZED: u16 = 0x0403;
    pub const CLIENT_ERROR_NOT_POSSIBLE: u16 = 0x0404;
    pub const CLIENT_ERROR_NOT_FOUND: u16 = 0x0406;
    pub const CLIENT_ERROR_DOCUMENT_FORMAT_NOT_SUPPORTED: u16 = 0x040A;
    pub const CLIENT_ERROR_ATTRIBUTES_OR_VALUES_NOT_SUPPORTED: u16 = 0x040B;
    pub const SERVER_ERROR_INTERNAL: u16 = 0x0500;
    pub const SERVER_ERROR_OPERATION_NOT_SUPPORTED: u16 = 0x0501;
    pub const SERVER_ERROR_VERSION_NOT_SUPPORTED: u16 = 0x0503;
    pub const SERVER_ERROR_BUSY: u16 = 0x0507;
}

pub mod tags {
    // Delimiter tags
    pub const OPERATION_ATTRIBUTES: u8 = 0x01;
    pub const JOB_ATTRIBUTES: u8 = 0x02;
    pub const END_OF_ATTRIBUTES: u8 = 0x03;
    pub const PRINTER_ATTRIBUTES: u8 = 0x04;
    pub const UNSUPPORTED_ATTRIBUTES: u8 = 0x05;

    // Value tags
    pub const UNSUPPORTED: u8 = 0x10;
    pub const UNKNOWN: u8 = 0x12;
    pub const NO_VALUE: u8 = 0x13;
    pub const INTEGER: u8 = 0x21;
    pub const BOOLEAN: u8 = 0x22;
    pub const ENUM: u8 = 0x23;
    pub const OCTET_STRING: u8 = 0x30;
    pub const DATE_TIME: u8 = 0x31;
    pub const RESOLUTION: u8 = 0x32;
    pub const RANGE_OF_INTEGER: u8 = 0x33;
    pub const BEG_COLLECTION: u8 = 0x34;
    pub const TEXT_WITH_LANGUAGE: u8 = 0x35;
    pub const NAME_WITH_LANGUAGE: u8 = 0x36;
    pub const END_COLLECTION: u8 = 0x37;
    pub const TEXT_WITHOUT_LANGUAGE: u8 = 0x41;
    pub const NAME_WITHOUT_LANGUAGE: u8 = 0x42;
    pub const KEYWORD: u8 = 0x44;
    pub const URI: u8 = 0x45;
    pub const URI_SCHEME: u8 = 0x46;
    pub const CHARSET: u8 = 0x47;
    pub const NATURAL_LANGUAGE: u8 = 0x48;
    pub const MIME_MEDIA_TYPE: u8 = 0x49;
    pub const MEMBER_ATTR_NAME: u8 = 0x4A;
}

const MAX_GROUPS: usize = 16;
const MAX_ATTRS_PER_GROUP: usize = 512;
const MAX_NAME_LEN: usize = 1024;
const MAX_VALUE_LEN: usize = 32_768;
const MAX_COLLECTION_DEPTH: usize = 16;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum IppValue {
    Integer(i32),
    Boolean(bool),
    Enum(i32),
    RangeOfInteger(i32, i32),
    String { tag: u8, value: String },
    Raw { tag: u8, bytes: Vec<u8> },
}

impl IppValue {
    pub fn string(tag: u8, value: impl Into<String>) -> Self {
        Self::String {
            tag,
            value: value.into(),
        }
    }

    pub fn as_str(&self) -> Option<&str> {
        match self {
            Self::String { value, .. } => Some(value.as_str()),
            _ => None,
        }
    }

    pub fn as_i32(&self) -> Option<i32> {
        match self {
            Self::Integer(v) | Self::Enum(v) => Some(*v),
            _ => None,
        }
    }

    pub fn as_bool(&self) -> Option<bool> {
        match self {
            Self::Boolean(b) => Some(*b),
            _ => None,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IppAttribute {
    pub name: String,
    pub values: Vec<IppValue>,
}

impl IppAttribute {
    pub fn single(name: impl Into<String>, value: IppValue) -> Self {
        Self {
            name: name.into(),
            values: vec![value],
        }
    }

    pub fn multi(name: impl Into<String>, values: Vec<IppValue>) -> Self {
        Self {
            name: name.into(),
            values,
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IppAttributeGroup {
    pub tag: u8,
    pub attributes: Vec<IppAttribute>,
}

impl IppAttributeGroup {
    pub fn new(tag: u8) -> Self {
        Self {
            tag,
            attributes: Vec::new(),
        }
    }

    pub fn push(&mut self, attr: IppAttribute) {
        self.attributes.push(attr);
    }
}

#[derive(Debug, Clone)]
pub struct IppMessage {
    pub version_major: u8,
    pub version_minor: u8,
    /// Operation ID on requests, Status Code on responses.
    pub code: u16,
    pub request_id: i32,
    pub groups: Vec<IppAttributeGroup>,
    /// Byte offset inside the raw HTTP body where document payload starts (after 0x03).
    pub payload_offset: usize,
}

#[derive(Debug, thiserror::Error)]
pub enum IppCodecError {
    #[error("IPP frame truncated at offset {0}")]
    Truncated(usize),
    #[error("missing end-of-attributes delimiter (0x03)")]
    MissingEndTag,
    #[error("invalid attribute delimiter tag 0x{0:02x}")]
    InvalidGroupTag(u8),
    #[error("additional-value (empty name) without preceding attribute")]
    OrphanAdditionalValue,
    #[error("limit exceeded: {0}")]
    LimitExceeded(&'static str),
    #[error("invalid integer/boolean length {0} for tag 0x{1:02x}")]
    InvalidValueLength(usize, u8),
}

impl IppMessage {
    /// Creates an IPP response with the mandatory RFC 8011 operation-attributes group
    /// populated with `attributes-charset` (`utf-8`) and `attributes-natural-language` (`en`) first.
    pub fn response(version_major: u8, version_minor: u8, status: u16, request_id: i32) -> Self {
        let mut op_group = IppAttributeGroup::new(tags::OPERATION_ATTRIBUTES);
        op_group.push(IppAttribute::single(
            "attributes-charset",
            IppValue::string(tags::CHARSET, "utf-8"),
        ));
        op_group.push(IppAttribute::single(
            "attributes-natural-language",
            IppValue::string(tags::NATURAL_LANGUAGE, "en"),
        ));
        Self {
            version_major,
            version_minor,
            code: status,
            request_id,
            groups: vec![op_group],
            payload_offset: 0,
        }
    }

    pub fn request(version_major: u8, version_minor: u8, op_id: u16, request_id: i32) -> Self {
        let mut op_group = IppAttributeGroup::new(tags::OPERATION_ATTRIBUTES);
        op_group.push(IppAttribute::single(
            "attributes-charset",
            IppValue::string(tags::CHARSET, "utf-8"),
        ));
        op_group.push(IppAttribute::single(
            "attributes-natural-language",
            IppValue::string(tags::NATURAL_LANGUAGE, "en"),
        ));
        Self {
            version_major,
            version_minor,
            code: op_id,
            request_id,
            groups: vec![op_group],
            payload_offset: 0,
        }
    }

    pub fn with_status_message(mut self, message: impl Into<String>) -> Self {
        if let Some(op_group) = self
            .groups
            .iter_mut()
            .find(|g| g.tag == tags::OPERATION_ATTRIBUTES)
        {
            op_group.push(IppAttribute::single(
                "status-message",
                IppValue::string(tags::TEXT_WITHOUT_LANGUAGE, message),
            ));
        }
        self
    }

    pub fn add_group(&mut self, group: IppAttributeGroup) {
        self.groups.push(group);
    }

    pub fn find_attr(&self, group_tag: u8, name: &str) -> Option<&IppAttribute> {
        self.groups
            .iter()
            .filter(|g| g.tag == group_tag)
            .flat_map(|g| g.attributes.iter())
            .find(|a| a.name == name)
    }

    pub fn operation_attr_str(&self, name: &str) -> Option<&str> {
        self.find_attr(tags::OPERATION_ATTRIBUTES, name)
            .and_then(|a| a.values.first())
            .and_then(IppValue::as_str)
    }

    pub fn operation_attr_i32(&self, name: &str) -> Option<i32> {
        self.find_attr(tags::OPERATION_ATTRIBUTES, name)
            .and_then(|a| a.values.first())
            .and_then(IppValue::as_i32)
    }

    pub fn operation_attr_bool(&self, name: &str) -> Option<bool> {
        self.find_attr(tags::OPERATION_ATTRIBUTES, name)
            .and_then(|a| a.values.first())
            .and_then(IppValue::as_bool)
    }

    pub fn job_attr_i32(&self, name: &str) -> Option<i32> {
        self.find_attr(tags::JOB_ATTRIBUTES, name)
            .and_then(|a| a.values.first())
            .and_then(IppValue::as_i32)
    }

    pub fn job_attr_str(&self, name: &str) -> Option<&str> {
        self.find_attr(tags::JOB_ATTRIBUTES, name)
            .and_then(|a| a.values.first())
            .and_then(IppValue::as_str)
    }

    pub fn printer_attr(&self, name: &str) -> Option<&IppAttribute> {
        self.find_attr(tags::PRINTER_ATTRIBUTES, name)
    }

    pub fn requested_attributes(&self) -> Vec<&str> {
        self.find_attr(tags::OPERATION_ATTRIBUTES, "requested-attributes")
            .map(|a| a.values.iter().filter_map(IppValue::as_str).collect())
            .unwrap_or_default()
    }
}

pub fn decode_ipp_header(buf: &[u8]) -> Result<IppMessage, IppCodecError> {
    if buf.len() < 9 {
        return Err(IppCodecError::Truncated(buf.len()));
    }

    let version_major = buf[0];
    let version_minor = buf[1];
    let code = u16::from_be_bytes([buf[2], buf[3]]);
    let request_id = i32::from_be_bytes([buf[4], buf[5], buf[6], buf[7]]);

    let mut pos = 8usize;
    let mut groups: Vec<IppAttributeGroup> = Vec::new();
    let mut current_group: Option<IppAttributeGroup> = None;
    let mut collection_depth: usize = 0;
    let mut total_items_in_group: usize = 0;

    while pos < buf.len() {
        let tag = buf[pos];
        pos += 1;

        if tag == tags::END_OF_ATTRIBUTES {
            if collection_depth != 0 {
                return Err(IppCodecError::InvalidGroupTag(tag));
            }
            if let Some(g) = current_group.take() {
                groups.push(g);
            }
            return Ok(IppMessage {
                version_major,
                version_minor,
                code,
                request_id,
                groups,
                payload_offset: pos,
            });
        }

        // Delimiter tags are 0x00..=0x0F (RFC 8010 Section 3.5.1)
        if tag < 0x10 {
            if collection_depth != 0 {
                return Err(IppCodecError::InvalidGroupTag(tag));
            }
            if !is_valid_delimiter_tag(tag) {
                return Err(IppCodecError::InvalidGroupTag(tag));
            }
            if let Some(g) = current_group.take() {
                groups.push(g);
            }
            if groups.len() >= MAX_GROUPS {
                return Err(IppCodecError::LimitExceeded("too many IPP attribute groups"));
            }
            current_group = Some(IppAttributeGroup::new(tag));
            total_items_in_group = 0;
            continue;
        }

        // Value tag >= 0x10: must be inside an active attribute group
        let group = match current_group.as_mut() {
            Some(g) => g,
            None => return Err(IppCodecError::InvalidGroupTag(tag)),
        };

        total_items_in_group += 1;
        if total_items_in_group > MAX_ATTRS_PER_GROUP * 4 {
            return Err(IppCodecError::LimitExceeded(
                "too many IPP attribute items in group",
            ));
        }

        // Read name-length (u16 BE) + name bytes
        if pos + 2 > buf.len() {
            return Err(IppCodecError::Truncated(pos));
        }
        let name_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        if name_len > MAX_NAME_LEN {
            return Err(IppCodecError::LimitExceeded("attribute name too long"));
        }
        if pos + name_len > buf.len() {
            return Err(IppCodecError::Truncated(pos));
        }
        let name_bytes = &buf[pos..pos + name_len];
        pos += name_len;

        // Read value-length (u16 BE) + value bytes
        if pos + 2 > buf.len() {
            return Err(IppCodecError::Truncated(pos));
        }
        let val_len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
        if val_len > MAX_VALUE_LEN {
            return Err(IppCodecError::LimitExceeded("attribute value too long"));
        }
        if pos + val_len > buf.len() {
            return Err(IppCodecError::Truncated(pos));
        }
        let val_bytes = &buf[pos..pos + val_len];
        pos += val_len;

        // Track RFC 8010 collection nesting depth so nested memberAttrName (0x4A),
        // member values, and endCollection (0x37) (which all carry name_len = 0)
        // never pollute top-level attribute lookups or trigger OrphanAdditionalValue.
        if collection_depth > 0 {
            if tag == tags::BEG_COLLECTION {
                collection_depth += 1;
                if collection_depth > MAX_COLLECTION_DEPTH {
                    return Err(IppCodecError::LimitExceeded(
                        "IPP collection nesting too deep",
                    ));
                }
            } else if tag == tags::END_COLLECTION {
                collection_depth -= 1;
            }
            continue;
        }

        if tag == tags::END_COLLECTION {
            return Err(IppCodecError::InvalidGroupTag(tag));
        }

        let value = decode_ipp_value(tag, val_bytes)?;

        if name_len == 0 {
            let last_attr = group
                .attributes
                .last_mut()
                .ok_or(IppCodecError::OrphanAdditionalValue)?;
            if last_attr.values.len() >= MAX_ATTRS_PER_GROUP {
                return Err(IppCodecError::LimitExceeded("too many 1setOf values"));
            }
            last_attr.values.push(value);
        } else {
            if group.attributes.len() >= MAX_ATTRS_PER_GROUP {
                return Err(IppCodecError::LimitExceeded("too many attributes in group"));
            }
            let name = String::from_utf8_lossy(name_bytes).into_owned();
            group.attributes.push(IppAttribute {
                name,
                values: vec![value],
            });
        }

        if tag == tags::BEG_COLLECTION {
            collection_depth += 1;
        }
    }

    Err(IppCodecError::MissingEndTag)
}

fn is_valid_delimiter_tag(tag: u8) -> bool {
    matches!(
        tag,
        tags::OPERATION_ATTRIBUTES
            | tags::JOB_ATTRIBUTES
            | tags::PRINTER_ATTRIBUTES
            | tags::UNSUPPORTED_ATTRIBUTES
            | 0x06
            | 0x07
            | 0x08
            | 0x09
    )
}

fn decode_ipp_value(tag: u8, bytes: &[u8]) -> Result<IppValue, IppCodecError> {
    match tag {
        tags::INTEGER => {
            if bytes.len() != 4 {
                return Err(IppCodecError::InvalidValueLength(bytes.len(), tag));
            }
            Ok(IppValue::Integer(i32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])))
        }
        tags::ENUM => {
            if bytes.len() != 4 {
                return Err(IppCodecError::InvalidValueLength(bytes.len(), tag));
            }
            Ok(IppValue::Enum(i32::from_be_bytes([
                bytes[0], bytes[1], bytes[2], bytes[3],
            ])))
        }
        tags::BOOLEAN => {
            if bytes.len() != 1 {
                return Err(IppCodecError::InvalidValueLength(bytes.len(), tag));
            }
            Ok(IppValue::Boolean(bytes[0] != 0))
        }
        tags::RANGE_OF_INTEGER => {
            if bytes.len() != 8 {
                return Err(IppCodecError::InvalidValueLength(bytes.len(), tag));
            }
            let low = i32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
            let high = i32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]);
            Ok(IppValue::RangeOfInteger(low, high))
        }
        tags::TEXT_WITH_LANGUAGE | tags::NAME_WITH_LANGUAGE => {
            // [lang_len: u16][lang][text_len: u16][text]
            if bytes.len() >= 4 {
                let lang_len = u16::from_be_bytes([bytes[0], bytes[1]]) as usize;
                if 2 + lang_len + 2 <= bytes.len() {
                    let text_len_off = 2 + lang_len;
                    let text_len =
                        u16::from_be_bytes([bytes[text_len_off], bytes[text_len_off + 1]]) as usize;
                    let text_start = text_len_off + 2;
                    if text_start + text_len <= bytes.len() {
                        return Ok(IppValue::String {
                            tag,
                            value: String::from_utf8_lossy(&bytes[text_start..text_start + text_len])
                                .into_owned(),
                        });
                    }
                }
            }
            Ok(IppValue::Raw {
                tag,
                bytes: bytes.to_vec(),
            })
        }
        tags::TEXT_WITHOUT_LANGUAGE
        | tags::NAME_WITHOUT_LANGUAGE
        | tags::KEYWORD
        | tags::URI
        | tags::URI_SCHEME
        | tags::CHARSET
        | tags::NATURAL_LANGUAGE
        | tags::MIME_MEDIA_TYPE => Ok(IppValue::String {
            tag,
            value: String::from_utf8_lossy(bytes).into_owned(),
        }),
        _ => Ok(IppValue::Raw {
            tag,
            bytes: bytes.to_vec(),
        }),
    }
}

pub fn encode_ipp_message(msg: &IppMessage, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(256 + payload.len());
    out.push(msg.version_major);
    out.push(msg.version_minor);
    out.extend_from_slice(&msg.code.to_be_bytes());
    out.extend_from_slice(&msg.request_id.to_be_bytes());

    for group in &msg.groups {
        out.push(group.tag);
        for attr in &group.attributes {
            let name_bytes = attr.name.as_bytes();
            for (idx, val) in attr.values.iter().enumerate() {
                let emitted_name = if idx == 0 { name_bytes } else { &[] };
                encode_single_value(&mut out, emitted_name, val);
            }
        }
    }

    out.push(tags::END_OF_ATTRIBUTES);
    out.extend_from_slice(payload);
    out
}

fn encode_single_value(out: &mut Vec<u8>, name: &[u8], val: &IppValue) {
    let name_len = u16::try_from(name.len()).unwrap_or(u16::MAX);
    let name_slice = &name[..name_len as usize];

    match val {
        IppValue::Integer(v) => {
            out.push(tags::INTEGER);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_slice);
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&v.to_be_bytes());
        }
        IppValue::Enum(v) => {
            out.push(tags::ENUM);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_slice);
            out.extend_from_slice(&4u16.to_be_bytes());
            out.extend_from_slice(&v.to_be_bytes());
        }
        IppValue::Boolean(b) => {
            out.push(tags::BOOLEAN);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_slice);
            out.extend_from_slice(&1u16.to_be_bytes());
            out.push(u8::from(*b));
        }
        IppValue::RangeOfInteger(low, high) => {
            out.push(tags::RANGE_OF_INTEGER);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_slice);
            out.extend_from_slice(&8u16.to_be_bytes());
            out.extend_from_slice(&low.to_be_bytes());
            out.extend_from_slice(&high.to_be_bytes());
        }
        IppValue::String { tag, value } => {
            let vbytes = value.as_bytes();
            let vlen = u16::try_from(vbytes.len()).unwrap_or(u16::MAX);
            out.push(*tag);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_slice);
            out.extend_from_slice(&vlen.to_be_bytes());
            out.extend_from_slice(&vbytes[..vlen as usize]);
        }
        IppValue::Raw { tag, bytes } => {
            let vlen = u16::try_from(bytes.len()).unwrap_or(u16::MAX);
            out.push(*tag);
            out.extend_from_slice(&name_len.to_be_bytes());
            out.extend_from_slice(name_slice);
            out.extend_from_slice(&vlen.to_be_bytes());
            out.extend_from_slice(&bytes[..vlen as usize]);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_print_job_and_1setof() {
        let mut msg = IppMessage::request(2, 0, ops::PRINT_JOB, 42);
        msg.groups[0].push(IppAttribute::single(
            "printer-uri",
            IppValue::string(tags::URI, "ipp://localhost:8631/ipp/print/main"),
        ));
        msg.groups[0].push(IppAttribute::single(
            "requesting-user-name",
            IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "alice"),
        ));
        msg.groups[0].push(IppAttribute::multi(
            "requested-attributes",
            vec![
                IppValue::string(tags::KEYWORD, "printer-name"),
                IppValue::string(tags::KEYWORD, "printer-state"),
            ],
        ));
        let mut job_group = IppAttributeGroup::new(tags::JOB_ATTRIBUTES);
        job_group.push(IppAttribute::single("copies", IppValue::Integer(3)));
        job_group.push(IppAttribute::single(
            "copies-supported",
            IppValue::RangeOfInteger(1, 99),
        ));
        msg.add_group(job_group);

        let payload = b"%PDF-1.4 sample payload";
        let wire = encode_ipp_message(&msg, payload);
        let decoded = decode_ipp_header(&wire).expect("valid IPP frame");

        assert_eq!(decoded.version_major, 2);
        assert_eq!(decoded.version_minor, 0);
        assert_eq!(decoded.code, ops::PRINT_JOB);
        assert_eq!(decoded.request_id, 42);
        assert_eq!(decoded.operation_attr_str("requesting-user-name"), Some("alice"));
        assert_eq!(
            decoded.requested_attributes(),
            vec!["printer-name", "printer-state"]
        );
        assert_eq!(decoded.job_attr_i32("copies"), Some(3));
        assert_eq!(&wire[decoded.payload_offset..], payload);
    }

    #[test]
    fn response_populates_mandatory_charset_and_language_first() {
        let resp = IppMessage::response(1, 1, status::SUCCESSFUL_OK, 7);
        assert_eq!(resp.groups.len(), 1);
        assert_eq!(resp.groups[0].tag, tags::OPERATION_ATTRIBUTES);
        assert_eq!(resp.groups[0].attributes[0].name, "attributes-charset");
        assert_eq!(
            resp.groups[0].attributes[0].values[0].as_str(),
            Some("utf-8")
        );
        assert_eq!(
            resp.groups[0].attributes[1].name,
            "attributes-natural-language"
        );
        assert_eq!(resp.groups[0].attributes[1].values[0].as_str(), Some("en"));
    }

    #[test]
    fn collection_nesting_does_not_pollute_top_level_attributes() {
        // Build a Print-Job request containing a nested media-col collection inside job attributes
        let mut raw = Vec::new();
        raw.extend_from_slice(&[2, 0]); // IPP 2.0
        raw.extend_from_slice(&ops::PRINT_JOB.to_be_bytes());
        raw.extend_from_slice(&99i32.to_be_bytes());
        raw.push(tags::OPERATION_ATTRIBUTES);

        // attributes-charset = utf-8
        encode_single_value(
            &mut raw,
            b"attributes-charset",
            &IppValue::string(tags::CHARSET, "utf-8"),
        );
        // requesting-user-name = bob
        encode_single_value(
            &mut raw,
            b"requesting-user-name",
            &IppValue::string(tags::NAME_WITHOUT_LANGUAGE, "bob"),
        );

        raw.push(tags::JOB_ATTRIBUTES);
        // copies = 2
        encode_single_value(&mut raw, b"copies", &IppValue::Integer(2));
        // begCollection "media-col"
        encode_single_value(
            &mut raw,
            b"media-col",
            &IppValue::Raw {
                tag: tags::BEG_COLLECTION,
                bytes: vec![],
            },
        );
        // memberAttrName (name_len = 0, val = "media-size")
        encode_single_value(
            &mut raw,
            b"",
            &IppValue::Raw {
                tag: tags::MEMBER_ATTR_NAME,
                bytes: b"media-size".to_vec(),
            },
        );
        // nested begCollection (name_len = 0)
        encode_single_value(
            &mut raw,
            b"",
            &IppValue::Raw {
                tag: tags::BEG_COLLECTION,
                bytes: vec![],
            },
        );
        // nested memberAttrName "x-dimension"
        encode_single_value(
            &mut raw,
            b"",
            &IppValue::Raw {
                tag: tags::MEMBER_ATTR_NAME,
                bytes: b"x-dimension".to_vec(),
            },
        );
        // nested integer value 21000 (name_len = 0)
        encode_single_value(&mut raw, b"", &IppValue::Integer(21000));
        // end nested collection
        encode_single_value(
            &mut raw,
            b"",
            &IppValue::Raw {
                tag: tags::END_COLLECTION,
                bytes: vec![],
            },
        );
        // end outer media-col collection
        encode_single_value(
            &mut raw,
            b"",
            &IppValue::Raw {
                tag: tags::END_COLLECTION,
                bytes: vec![],
            },
        );
        // Top-level attribute after collection: sides = one-sided
        encode_single_value(
            &mut raw,
            b"sides",
            &IppValue::string(tags::KEYWORD, "one-sided"),
        );
        raw.push(tags::END_OF_ATTRIBUTES);
        raw.extend_from_slice(b"%PDF-1.4");

        let decoded = decode_ipp_header(&raw).expect("collection should decode cleanly");
        assert_eq!(decoded.operation_attr_str("requesting-user-name"), Some("bob"));
        assert_eq!(decoded.job_attr_i32("copies"), Some(2));
        assert_eq!(decoded.job_attr_str("sides"), Some("one-sided"));
        // Verify media-col has only 1 top-level value (not polluted by memberAttrName or 21000)
        let media_col = decoded
            .find_attr(tags::JOB_ATTRIBUTES, "media-col")
            .expect("media-col exists");
        assert_eq!(media_col.values.len(), 1);
        assert_eq!(&raw[decoded.payload_offset..], b"%PDF-1.4");
    }

    #[test]
    fn malformed_frames_never_panic() {
        assert!(decode_ipp_header(&[]).is_err());
        assert!(decode_ipp_header(&[1, 1, 0, 2, 0, 0, 0]).is_err());
        // Missing 0x03 end tag
        assert!(decode_ipp_header(&[1, 1, 0, 2, 0, 0, 0, 1, 0x01]).is_err());
        // Orphan name_len = 0 with no preceding attribute
        let orphan = [
            1, 1, 0, 2, 0, 0, 0, 1, 0x01, // op group
            0x44, 0x00, 0x00, 0x00, 0x01, b'a', // keyword with empty name
            0x03,
        ];
        assert!(matches!(
            decode_ipp_header(&orphan),
            Err(IppCodecError::OrphanAdditionalValue)
        ));
        // Invalid boolean length
        let bad_bool = [
            1, 1, 0, 2, 0, 0, 0, 1, 0x01, 0x22, 0x00, 0x01, b'x', 0x00, 0x02, 0, 1, 0x03,
        ];
        assert!(matches!(
            decode_ipp_header(&bad_bool),
            Err(IppCodecError::InvalidValueLength(2, 0x22))
        ));
    }
}
