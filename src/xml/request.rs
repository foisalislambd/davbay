use quick_xml::events::{BytesStart, BytesText, Event};
use quick_xml::name::ResolveResult;
use quick_xml::NsReader;

use crate::xml::error::XmlError;
use crate::xml::ns::{PropertyName, NS_APPLE_ICAL, NS_CALDAV, NS_CARDDAV, NS_DAV};

/// Parsed `PROPFIND` request body (RFC 4918 §9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropfindRequest {
    /// Request all live and dead properties (`<D:allprop/>`).
    AllProp,
    /// Request only property names (`<D:propname/>`).
    PropName,
    /// Request a specific list of properties (`<D:prop>...</D:prop>`).
    Prop(Vec<PropertyName>),
}

/// A single `PROPPATCH` operation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PropUpdate {
    Set(PropertyName, String),
    Remove(PropertyName),
}

/// Parsed `PROPPATCH` request body (RFC 4918 §9.2).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct ProppatchRequest {
    pub updates: Vec<PropUpdate>,
}

/// Optional RFC 4791 time-range bounds (raw RFC 5545 UTC strings such as `20260101T000000Z`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct TimeRange {
    pub start: Option<String>,
    pub end: Option<String>,
}

/// Logical test combinator (`anyof` vs `allof`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XmlFilterTest {
    #[default]
    AnyOf,
    AllOf,
}

/// Text match operator (`contains`, `equals`, `starts-with`, `ends-with`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XmlMatchType {
    #[default]
    Contains,
    Equals,
    StartsWith,
    EndsWith,
}

/// Parsed `<text-match>` element for CalDAV or CardDAV queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlTextMatch {
    pub value: String,
    pub match_type: XmlMatchType,
    pub negate_condition: bool,
    pub collation: Option<String>,
}

/// Parsed `<param-filter>` element for CalDAV or CardDAV queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlParamFilter {
    pub name: String,
    pub is_not_defined: bool,
    pub text_match: Option<XmlTextMatch>,
}

/// Parsed `<prop-filter>` element for CalDAV or CardDAV queries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlPropFilter {
    pub name: String,
    pub test: XmlFilterTest,
    pub is_not_defined: bool,
    pub param_filters: Vec<XmlParamFilter>,
    pub text_matches: Vec<XmlTextMatch>,
}

/// Filter criteria extracted from a CalDAV `calendar-query` report.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct CalendarFilter {
    /// Component name to match (e.g. `VEVENT`, `VTODO`), excluding the outer `VCALENDAR`.
    pub component: Option<String>,
    /// Optional time range filter.
    pub time_range: Option<TimeRange>,
    /// Optional property filters inside the component filter.
    pub prop_filters: Vec<XmlPropFilter>,
    /// Optional `<C:expand start="..." end="..."/>` inside `<C:calendar-data>` (RFC 4791 §9.6.5).
    pub expand: Option<TimeRange>,
    /// Optional `<C:limit-recurrence-set start="..." end="..."/>` inside `<C:calendar-data>` (RFC 4791 §9.6.6).
    pub limit_recurrence_set: Option<TimeRange>,
}

/// A `<D:property-search>` clause inside RFC 3744 `principal-property-search`.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PrincipalPropertySearchClause {
    pub props: Vec<PropertyName>,
    pub match_text: String,
}

/// WebDAV `LOCK` scope (RFC 4918 §14.13).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum XmlLockScope {
    #[default]
    Exclusive,
    Shared,
}

/// Parsed WebDAV `LOCK` request body (`<D:lockinfo>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct LockInfoRequest {
    pub scope: XmlLockScope,
    pub owner: Option<String>,
}

/// Principal selector inside an RFC 3744 `<D:ace><D:principal>` element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum XmlAcePrincipal {
    Href(String),
    All,
    Authenticated,
    Unauthenticated,
    SelfPrincipal,
}

/// A single Access Control Entry parsed from an RFC 3744 `ACL` request body.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct XmlAce {
    pub principal: XmlAcePrincipal,
    pub privileges: Vec<String>,
}

/// Parsed RFC 3744 `ACL` request body (`<D:acl>`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AclRequest {
    pub aces: Vec<XmlAce>,
}

/// Filter criteria extracted from a CardDAV `addressbook-query` report.
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct AddressbookFilter {
    /// Logical combinator across `prop_filters` (`anyof` or `allof`).
    pub test: XmlFilterTest,
    /// Property filters extracted from `<CARD:prop-filter>`.
    pub prop_filters: Vec<XmlPropFilter>,
}

/// Parsed `REPORT` request body covering CalDAV, CardDAV, Free-Busy, and Sync Collection reports.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ReportRequest {
    /// CalDAV `calendar-query` (RFC 4791 §7.8).
    CalendarQuery {
        props: Vec<PropertyName>,
        filter: CalendarFilter,
    },
    /// CalDAV `calendar-multiget` (RFC 4791 §7.9).
    CalendarMultiget {
        props: Vec<PropertyName>,
        hrefs: Vec<String>,
    },
    /// CalDAV `free-busy-query` (RFC 4791 §7.10).
    FreeBusyQuery { time_range: TimeRange },
    /// CardDAV `addressbook-query` (RFC 6352 §8.6).
    AddressbookQuery {
        props: Vec<PropertyName>,
        filter: AddressbookFilter,
    },
    /// CardDAV `addressbook-multiget` (RFC 6352 §8.7).
    AddressbookMultiget {
        props: Vec<PropertyName>,
        hrefs: Vec<String>,
    },
    /// WebDAV `sync-collection` (RFC 6578 §3.2).
    SyncCollection {
        sync_token: Option<String>,
        sync_level: Option<String>,
        limit: Option<usize>,
        props: Vec<PropertyName>,
    },
    /// WebDAV ACL `principal-property-search` (RFC 3744 §9.4).
    PrincipalPropertySearch {
        clauses: Vec<PrincipalPropertySearchClause>,
        props: Vec<PropertyName>,
    },
    /// WebDAV ACL `principal-search-property-set` (RFC 3744 §9.5).
    PrincipalSearchPropertySet,
}

/// Parsed `MKCALENDAR` request body (RFC 4791 §5.3.1).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MkcalendarRequest {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub color: Option<String>,
    pub supported_components: Vec<String>,
}

/// Parsed extended `MKCOL` request body (RFC 5689).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct MkcolRequest {
    pub display_name: Option<String>,
    pub description: Option<String>,
    pub is_calendar: bool,
    pub is_addressbook: bool,
}

fn resolve_name(
    reader: &mut NsReader<&[u8]>,
    e: &BytesStart<'_>,
) -> Result<(String, String), XmlError> {
    let (ns, local) = reader.resolver_mut().resolve_element(e.name());
    let ns_str = match ns {
        ResolveResult::Bound(b) => std::str::from_utf8(b.as_ref())?.to_owned(),
        ResolveResult::Unbound | ResolveResult::Unknown(_) => String::new(),
    };
    let local_str = std::str::from_utf8(local.as_ref())?.to_owned();
    Ok((ns_str, local_str))
}

fn text_content(event: &BytesText<'_>) -> Result<String, XmlError> {
    let decoded = event.xml10_content().map_err(quick_xml::Error::from)?;
    Ok(quick_xml::escape::unescape(&decoded)
        .map_err(quick_xml::Error::from)?
        .into_owned())
}

fn attr_value(e: &BytesStart<'_>, target: &str) -> Result<Option<String>, XmlError> {
    for attr in e.attributes().with_checks(false) {
        let attr = attr.map_err(|err| XmlError::InvalidStructure(err.to_string()))?;
        let key = std::str::from_utf8(attr.key.as_ref())?;
        if key.eq_ignore_ascii_case(target) {
            let val = attr
                .normalized_value(quick_xml::XmlVersion::Implicit1_0)?
                .into_owned();
            return Ok(Some(val));
        }
    }
    Ok(None)
}

fn parse_filter_test(raw: Option<&str>) -> XmlFilterTest {
    match raw.map(str::trim) {
        Some(s) if s.eq_ignore_ascii_case("allof") => XmlFilterTest::AllOf,
        _ => XmlFilterTest::AnyOf,
    }
}

fn parse_match_type(raw: Option<&str>) -> XmlMatchType {
    match raw.map(str::trim) {
        Some(s) if s.eq_ignore_ascii_case("equals") => XmlMatchType::Equals,
        Some(s) if s.eq_ignore_ascii_case("starts-with") => XmlMatchType::StartsWith,
        Some(s) if s.eq_ignore_ascii_case("ends-with") => XmlMatchType::EndsWith,
        _ => XmlMatchType::Contains,
    }
}

fn parse_bool_yes_no(raw: Option<&str>) -> bool {
    raw.is_some_and(|s| {
        s.trim().eq_ignore_ascii_case("yes") || s.trim().eq_ignore_ascii_case("true")
    })
}

/// Maximum allowed XML request body size in bytes (2 MiB).
pub const MAX_XML_BODY_BYTES: usize = 2 * 1024 * 1024;

/// Maximum allowed XML element nesting depth.
pub const MAX_XML_DEPTH: usize = 64;

fn contains_ascii_case_insensitive(haystack: &[u8], needle: &[u8]) -> bool {
    if needle.is_empty() || haystack.len() < needle.len() {
        return false;
    }
    haystack
        .windows(needle.len())
        .any(|w| w.eq_ignore_ascii_case(needle))
}

/// Enforce strict XML security bounds prior to WebDAV parsing:
/// - Caps raw body length at `MAX_XML_BODY_BYTES` (2 MiB).
/// - Rejects `<!DOCTYPE` and `<!ENTITY` declarations (XXE & Billion Laughs defense).
/// - Enforces maximum element nesting depth of `MAX_XML_DEPTH` (64).
pub fn validate_xml_security(xml: &[u8]) -> Result<(), XmlError> {
    if xml.len() > MAX_XML_BODY_BYTES {
        return Err(XmlError::SecurityViolation(format!(
            "XML body size {} exceeds maximum allowed {} bytes",
            xml.len(),
            MAX_XML_BODY_BYTES
        )));
    }
    if contains_ascii_case_insensitive(xml, b"<!doctype")
        || contains_ascii_case_insensitive(xml, b"<!entity")
    {
        return Err(XmlError::SecurityViolation(
            "DOCTYPE and ENTITY declarations are forbidden".into(),
        ));
    }
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(());
    }

    let mut reader = quick_xml::Reader::from_reader(xml);
    reader.config_mut().trim_text(false);
    let mut buf = Vec::new();
    let mut depth: usize = 0;

    loop {
        match reader.read_event_into(&mut buf) {
            Ok(Event::DocType(_)) => {
                return Err(XmlError::SecurityViolation(
                    "DOCTYPE declarations are forbidden".into(),
                ));
            }
            Ok(Event::Start(_)) => {
                depth = depth.saturating_add(1);
                if depth > MAX_XML_DEPTH {
                    return Err(XmlError::SecurityViolation(format!(
                        "XML nesting depth exceeds maximum allowed {MAX_XML_DEPTH}"
                    )));
                }
            }
            Ok(Event::Empty(_)) => {
                if depth.saturating_add(1) > MAX_XML_DEPTH {
                    return Err(XmlError::SecurityViolation(format!(
                        "XML nesting depth exceeds maximum allowed {MAX_XML_DEPTH}"
                    )));
                }
            }
            Ok(Event::End(_)) => {
                depth = depth.saturating_sub(1);
            }
            Ok(Event::Eof) => break,
            Ok(_) => {}
            Err(e) => return Err(XmlError::Syntax(e)),
        }
        buf.clear();
    }

    Ok(())
}

/// Parse a WebDAV `PROPFIND` request body. An empty body defaults to `AllProp`.
pub fn parse_propfind(xml: &[u8]) -> Result<PropfindRequest, XmlError> {
    validate_xml_security(xml)?;
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(PropfindRequest::AllProp);
    }

    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut saw_root = false;
    let mut in_prop = false;
    let mut prop_depth: usize = 0;
    let mut props = Vec::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local != "propfind" {
                        return Err(XmlError::UnexpectedRoot(local));
                    }
                    saw_root = true;
                } else if in_prop {
                    if prop_depth == 0 {
                        props.push(PropertyName::new(ns, local));
                    }
                    prop_depth += 1;
                } else if ns == NS_DAV && local == "prop" {
                    in_prop = true;
                } else if ns == NS_DAV && local == "allprop" {
                    return Ok(PropfindRequest::AllProp);
                } else if ns == NS_DAV && local == "propname" {
                    return Ok(PropfindRequest::PropName);
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local == "propfind" {
                        return Ok(PropfindRequest::AllProp);
                    }
                    return Err(XmlError::UnexpectedRoot(local));
                } else if in_prop {
                    if prop_depth == 0 {
                        props.push(PropertyName::new(ns, local));
                    }
                } else if ns == NS_DAV && local == "allprop" {
                    return Ok(PropfindRequest::AllProp);
                } else if ns == NS_DAV && local == "propname" {
                    return Ok(PropfindRequest::PropName);
                }
            }
            Event::End(ref e) => {
                let (ns, local) = reader.resolver_mut().resolve_element(e.name());
                let ns_str = match &ns {
                    ResolveResult::Bound(b) => std::str::from_utf8(b.as_ref())?,
                    ResolveResult::Unbound | ResolveResult::Unknown(_) => "",
                };
                let local_str = std::str::from_utf8(local.as_ref())?;
                if in_prop {
                    if prop_depth == 0 && ns_str == NS_DAV && local_str == "prop" {
                        in_prop = false;
                    } else {
                        prop_depth = prop_depth.saturating_sub(1);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    if !saw_root {
        return Ok(PropfindRequest::AllProp);
    }

    Ok(PropfindRequest::Prop(props))
}

/// Parse a WebDAV `PROPPATCH` (`<D:propertyupdate>`) request body.
pub fn parse_proppatch(xml: &[u8]) -> Result<ProppatchRequest, XmlError> {
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Mode {
        None,
        Set,
        Remove,
    }
    validate_xml_security(xml)?;

    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut saw_root = false;
    let mut mode = Mode::None;
    let mut in_prop = false;
    let mut current_prop: Option<PropertyName> = None;
    let mut current_text = String::new();
    let mut updates = Vec::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local != "propertyupdate" {
                        return Err(XmlError::UnexpectedRoot(local));
                    }
                    saw_root = true;
                } else if ns == NS_DAV && local == "set" && !in_prop {
                    mode = Mode::Set;
                } else if ns == NS_DAV && local == "remove" && !in_prop {
                    mode = Mode::Remove;
                } else if ns == NS_DAV && local == "prop" && mode != Mode::None && !in_prop {
                    in_prop = true;
                } else if in_prop && current_prop.is_none() {
                    current_prop = Some(PropertyName::new(ns, local));
                    current_text.clear();
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if in_prop && current_prop.is_none() {
                    let pname = PropertyName::new(ns, local);
                    match mode {
                        Mode::Set => updates.push(PropUpdate::Set(pname, String::new())),
                        Mode::Remove => updates.push(PropUpdate::Remove(pname)),
                        Mode::None => {}
                    }
                }
            }
            Event::Text(ref e) => {
                if current_prop.is_some() {
                    current_text.push_str(&text_content(e)?);
                }
            }
            Event::End(ref e) => {
                let (ns, local) = reader.resolver_mut().resolve_element(e.name());
                let ns_str = match &ns {
                    ResolveResult::Bound(b) => std::str::from_utf8(b.as_ref())?,
                    ResolveResult::Unbound | ResolveResult::Unknown(_) => "",
                };
                let local_str = std::str::from_utf8(local.as_ref())?;

                if let Some(pname) = current_prop.as_ref() {
                    if pname.namespace == ns_str && pname.local_name == local_str {
                        let pname = current_prop.take().ok_or_else(|| {
                            XmlError::InvalidStructure("unexpected property end".into())
                        })?;
                        match mode {
                            Mode::Set => {
                                updates
                                    .push(PropUpdate::Set(pname, current_text.trim().to_owned()));
                            }
                            Mode::Remove => updates.push(PropUpdate::Remove(pname)),
                            Mode::None => {}
                        }
                        current_text.clear();
                        continue;
                    }
                }

                if ns_str == NS_DAV && local_str == "prop" && in_prop {
                    in_prop = false;
                } else if ns_str == NS_DAV && (local_str == "set" || local_str == "remove") {
                    mode = Mode::None;
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    if !saw_root {
        return Err(XmlError::InvalidStructure(
            "missing propertyupdate root".into(),
        ));
    }

    Ok(ProppatchRequest { updates })
}

/// Parse a WebDAV/CalDAV/CardDAV `REPORT` request body.
pub fn parse_report(xml: &[u8]) -> Result<ReportRequest, XmlError> {
    #[derive(Copy, Clone, PartialEq, Eq)]
    enum Kind {
        Unknown,
        CalendarQuery,
        CalendarMultiget,
        FreeBusyQuery,
        AddressbookQuery,
        AddressbookMultiget,
        SyncCollection,
        PrincipalPropertySearch,
        PrincipalSearchPropertySet,
    }
    validate_xml_security(xml)?;

    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut kind = Kind::Unknown;
    let mut in_prop = false;
    let mut props: Vec<PropertyName> = Vec::new();
    let mut hrefs: Vec<String> = Vec::new();
    let mut sync_token: Option<String> = None;
    let mut sync_level: Option<String> = None;
    let mut limit: Option<usize> = None;
    let mut cal_filter = CalendarFilter::default();
    let mut fb_time_range = TimeRange::default();
    let mut ab_filter = AddressbookFilter::default();

    let mut current_prop_filter: Option<XmlPropFilter> = None;
    let mut current_param_filter: Option<XmlParamFilter> = None;
    let mut pending_text_match: Option<(XmlMatchType, bool, Option<String>)> = None;

    let mut in_property_search = false;
    let mut in_calendar_data = false;
    let mut current_search_clause: Option<PrincipalPropertySearchClause> = None;
    let mut search_clauses: Vec<PrincipalPropertySearchClause> = Vec::new();
    let mut capture_tag: Option<String> = None;
    let mut capture_buf = String::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if kind == Kind::Unknown {
                    kind = match (ns.as_str(), local.as_str()) {
                        (NS_CALDAV, "calendar-query") => Kind::CalendarQuery,
                        (NS_CALDAV, "calendar-multiget") => Kind::CalendarMultiget,
                        (NS_CALDAV, "free-busy-query") => Kind::FreeBusyQuery,
                        (NS_CARDDAV, "addressbook-query") => Kind::AddressbookQuery,
                        (NS_CARDDAV, "addressbook-multiget") => Kind::AddressbookMultiget,
                        (NS_DAV, "sync-collection") => Kind::SyncCollection,
                        (NS_DAV, "principal-property-search") => Kind::PrincipalPropertySearch,
                        (NS_DAV, "principal-search-property-set") => {
                            Kind::PrincipalSearchPropertySet
                        }
                        _ => return Err(XmlError::UnexpectedRoot(local)),
                    };
                } else if in_calendar_data {
                    if ns == NS_CALDAV && local == "expand" {
                        cal_filter.expand = Some(TimeRange {
                            start: attr_value(e, "start")?,
                            end: attr_value(e, "end")?,
                        });
                    } else if ns == NS_CALDAV && local == "limit-recurrence-set" {
                        cal_filter.limit_recurrence_set = Some(TimeRange {
                            start: attr_value(e, "start")?,
                            end: attr_value(e, "end")?,
                        });
                    }
                } else if in_prop {
                    let pn = PropertyName::new(ns.clone(), local.clone());
                    if in_property_search {
                        if let Some(ref mut clause) = current_search_clause {
                            clause.props.push(pn);
                        }
                    } else {
                        if ns == NS_CALDAV && local == "calendar-data" {
                            in_calendar_data = true;
                        }
                        props.push(pn);
                    }
                } else if ns == NS_DAV && local == "property-search" {
                    in_property_search = true;
                    current_search_clause = Some(PrincipalPropertySearchClause::default());
                } else if ns == NS_DAV && local == "prop" {
                    in_prop = true;
                } else if ns == NS_DAV
                    && matches!(
                        local.as_str(),
                        "href" | "sync-token" | "sync-level" | "nresults" | "match"
                    )
                {
                    capture_tag = Some(local);
                    capture_buf.clear();
                } else if ns == NS_CALDAV && local == "comp-filter" {
                    if let Some(name) = attr_value(e, "name")? {
                        if !name.eq_ignore_ascii_case("VCALENDAR") {
                            cal_filter.component = Some(name.to_ascii_uppercase());
                        }
                    }
                } else if ns == NS_CALDAV && local == "time-range" {
                    let tr = TimeRange {
                        start: attr_value(e, "start")?,
                        end: attr_value(e, "end")?,
                    };
                    if kind == Kind::FreeBusyQuery {
                        fb_time_range = tr;
                    } else {
                        cal_filter.time_range = Some(tr);
                    }
                } else if ns == NS_CARDDAV && local == "filter" {
                    ab_filter.test = parse_filter_test(attr_value(e, "test")?.as_deref());
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "prop-filter" {
                    if let Some(name) = attr_value(e, "name")? {
                        current_prop_filter = Some(XmlPropFilter {
                            name: name.to_ascii_uppercase(),
                            test: parse_filter_test(attr_value(e, "test")?.as_deref()),
                            is_not_defined: false,
                            param_filters: Vec::new(),
                            text_matches: Vec::new(),
                        });
                    }
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "param-filter" {
                    if let Some(name) = attr_value(e, "name")? {
                        current_param_filter = Some(XmlParamFilter {
                            name: name.to_ascii_uppercase(),
                            is_not_defined: false,
                            text_match: None,
                        });
                    }
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "text-match" {
                    let match_type = parse_match_type(attr_value(e, "match-type")?.as_deref());
                    let negate = parse_bool_yes_no(attr_value(e, "negate-condition")?.as_deref());
                    let collation = attr_value(e, "collation")?;
                    pending_text_match = Some((match_type, negate, collation));
                    capture_tag = Some("text-match".into());
                    capture_buf.clear();
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "is-not-defined" {
                    if let Some(ref mut pf) = current_param_filter {
                        pf.is_not_defined = true;
                    } else if let Some(ref mut pf) = current_prop_filter {
                        pf.is_not_defined = true;
                    }
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if kind == Kind::Unknown {
                    kind = match (ns.as_str(), local.as_str()) {
                        (NS_DAV, "principal-search-property-set") => {
                            Kind::PrincipalSearchPropertySet
                        }
                        (NS_DAV, "sync-collection") => Kind::SyncCollection,
                        _ => return Err(XmlError::UnexpectedRoot(local)),
                    };
                } else if in_calendar_data {
                    if ns == NS_CALDAV && local == "expand" {
                        cal_filter.expand = Some(TimeRange {
                            start: attr_value(e, "start")?,
                            end: attr_value(e, "end")?,
                        });
                    } else if ns == NS_CALDAV && local == "limit-recurrence-set" {
                        cal_filter.limit_recurrence_set = Some(TimeRange {
                            start: attr_value(e, "start")?,
                            end: attr_value(e, "end")?,
                        });
                    }
                } else if in_prop {
                    let pn = PropertyName::new(ns, local);
                    if in_property_search {
                        if let Some(ref mut clause) = current_search_clause {
                            clause.props.push(pn);
                        }
                    } else {
                        props.push(pn);
                    }
                } else if ns == NS_CALDAV && local == "comp-filter" {
                    if let Some(name) = attr_value(e, "name")? {
                        if !name.eq_ignore_ascii_case("VCALENDAR") {
                            cal_filter.component = Some(name.to_ascii_uppercase());
                        }
                    }
                } else if ns == NS_CALDAV && local == "time-range" {
                    let tr = TimeRange {
                        start: attr_value(e, "start")?,
                        end: attr_value(e, "end")?,
                    };
                    if kind == Kind::FreeBusyQuery {
                        fb_time_range = tr;
                    } else {
                        cal_filter.time_range = Some(tr);
                    }
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "prop-filter" {
                    if let Some(name) = attr_value(e, "name")? {
                        let pf = XmlPropFilter {
                            name: name.to_ascii_uppercase(),
                            test: parse_filter_test(attr_value(e, "test")?.as_deref()),
                            is_not_defined: false,
                            param_filters: Vec::new(),
                            text_matches: Vec::new(),
                        };
                        if kind == Kind::AddressbookQuery {
                            ab_filter.prop_filters.push(pf);
                        } else {
                            cal_filter.prop_filters.push(pf);
                        }
                    }
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "param-filter" {
                    if let Some(name) = attr_value(e, "name")? {
                        if let Some(ref mut prop_f) = current_prop_filter {
                            prop_f.param_filters.push(XmlParamFilter {
                                name: name.to_ascii_uppercase(),
                                is_not_defined: false,
                                text_match: None,
                            });
                        }
                    }
                } else if (ns == NS_CARDDAV || ns == NS_CALDAV) && local == "is-not-defined" {
                    if let Some(ref mut param_f) = current_param_filter {
                        param_f.is_not_defined = true;
                    } else if let Some(ref mut prop_f) = current_prop_filter {
                        prop_f.is_not_defined = true;
                    }
                } else if ns == NS_DAV && local == "sync-token" {
                    sync_token = Some(String::new());
                }
            }
            Event::Text(ref e) => {
                if capture_tag.is_some() {
                    capture_buf.push_str(&text_content(e)?);
                }
            }
            Event::End(ref e) => {
                let (ns, local) = reader.resolver_mut().resolve_element(e.name());
                let ns_str = match &ns {
                    ResolveResult::Bound(b) => std::str::from_utf8(b.as_ref())?,
                    ResolveResult::Unbound | ResolveResult::Unknown(_) => "",
                };
                let local_str = std::str::from_utf8(local.as_ref())?;

                if ns_str == NS_CALDAV && local_str == "calendar-data" && in_calendar_data {
                    in_calendar_data = false;
                } else if ns_str == NS_DAV && local_str == "prop" && in_prop {
                    in_prop = false;
                } else if ns_str == NS_DAV && local_str == "property-search" && in_property_search {
                    in_property_search = false;
                    if let Some(clause) = current_search_clause.take() {
                        search_clauses.push(clause);
                    }
                } else if (ns_str == NS_CARDDAV || ns_str == NS_CALDAV)
                    && local_str == "param-filter"
                {
                    if let Some(pf) = current_param_filter.take() {
                        if let Some(ref mut prop_f) = current_prop_filter {
                            prop_f.param_filters.push(pf);
                        }
                    }
                } else if (ns_str == NS_CARDDAV || ns_str == NS_CALDAV)
                    && local_str == "prop-filter"
                {
                    if let Some(pf) = current_prop_filter.take() {
                        if kind == Kind::AddressbookQuery {
                            ab_filter.prop_filters.push(pf);
                        } else {
                            cal_filter.prop_filters.push(pf);
                        }
                    }
                } else if let Some(ref tag) = capture_tag {
                    if tag == local_str {
                        let val = capture_buf.trim().to_owned();
                        match tag.as_str() {
                            "href" => {
                                if !val.is_empty() {
                                    hrefs.push(val);
                                }
                            }
                            "sync-token" => {
                                sync_token = if val.is_empty() { None } else { Some(val) };
                            }
                            "sync-level" => {
                                sync_level = Some(val);
                            }
                            "nresults" => {
                                limit = val.parse::<usize>().ok();
                            }
                            "match" => {
                                if let Some(ref mut clause) = current_search_clause {
                                    clause.match_text = val;
                                }
                            }
                            "text-match" => {
                                if let Some((match_type, negate_condition, collation)) =
                                    pending_text_match.take()
                                {
                                    let tm = XmlTextMatch {
                                        value: val,
                                        match_type,
                                        negate_condition,
                                        collation,
                                    };
                                    if let Some(ref mut param_f) = current_param_filter {
                                        param_f.text_match = Some(tm);
                                    } else if let Some(ref mut prop_f) = current_prop_filter {
                                        prop_f.text_matches.push(tm);
                                    }
                                }
                            }
                            _ => {}
                        }
                        capture_tag = None;
                        capture_buf.clear();
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    match kind {
        Kind::CalendarQuery => Ok(ReportRequest::CalendarQuery {
            props,
            filter: cal_filter,
        }),
        Kind::CalendarMultiget => Ok(ReportRequest::CalendarMultiget { props, hrefs }),
        Kind::FreeBusyQuery => Ok(ReportRequest::FreeBusyQuery {
            time_range: fb_time_range,
        }),
        Kind::AddressbookQuery => Ok(ReportRequest::AddressbookQuery {
            props,
            filter: ab_filter,
        }),
        Kind::AddressbookMultiget => Ok(ReportRequest::AddressbookMultiget { props, hrefs }),
        Kind::SyncCollection => Ok(ReportRequest::SyncCollection {
            sync_token,
            sync_level,
            limit,
            props,
        }),
        Kind::PrincipalPropertySearch => Ok(ReportRequest::PrincipalPropertySearch {
            clauses: search_clauses,
            props,
        }),
        Kind::PrincipalSearchPropertySet => Ok(ReportRequest::PrincipalSearchPropertySet),
        Kind::Unknown => Err(XmlError::InvalidStructure("missing REPORT root".into())),
    }
}

/// Parse a CalDAV `MKCALENDAR` request body. Empty body is valid and yields defaults.
pub fn parse_mkcalendar(xml: &[u8]) -> Result<MkcalendarRequest, XmlError> {
    validate_xml_security(xml)?;
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(MkcalendarRequest::default());
    }

    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut req = MkcalendarRequest::default();
    let mut saw_root = false;
    let mut capture: Option<&'static str> = None;
    let mut text = String::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local != "mkcalendar" {
                        return Err(XmlError::UnexpectedRoot(local));
                    }
                    saw_root = true;
                } else if ns == NS_DAV && local == "displayname" {
                    capture = Some("displayname");
                    text.clear();
                } else if ns == NS_CALDAV && local == "calendar-description" {
                    capture = Some("description");
                    text.clear();
                } else if ns == NS_APPLE_ICAL && local == "calendar-color" {
                    capture = Some("color");
                    text.clear();
                } else if ns == NS_CALDAV && local == "comp" {
                    if let Some(name) = attr_value(e, "name")? {
                        req.supported_components.push(name.to_ascii_uppercase());
                    }
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root && local == "mkcalendar" {
                    return Ok(req);
                }
                if ns == NS_CALDAV && local == "comp" {
                    if let Some(name) = attr_value(e, "name")? {
                        req.supported_components.push(name.to_ascii_uppercase());
                    }
                }
            }
            Event::Text(ref e) => {
                if capture.is_some() {
                    text.push_str(&text_content(e)?);
                }
            }
            Event::End(_) => {
                if let Some(field) = capture.take() {
                    let v = text.trim().to_owned();
                    match field {
                        "displayname" => req.display_name = Some(v),
                        "description" => req.description = Some(v),
                        "color" => req.color = Some(v),
                        _ => {}
                    }
                    text.clear();
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    Ok(req)
}

/// Parse an extended WebDAV `MKCOL` request body (RFC 5689, used for CardDAV address books).
pub fn parse_mkcol(xml: &[u8]) -> Result<MkcolRequest, XmlError> {
    validate_xml_security(xml)?;
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(MkcolRequest::default());
    }

    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut req = MkcolRequest::default();
    let mut saw_root = false;
    let mut capture: Option<&'static str> = None;
    let mut text = String::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local != "mkcol" {
                        return Err(XmlError::UnexpectedRoot(local));
                    }
                    saw_root = true;
                } else if ns == NS_DAV && local == "displayname" {
                    capture = Some("displayname");
                    text.clear();
                } else if (ns == NS_CARDDAV && local == "addressbook-description")
                    || (ns == NS_CALDAV && local == "calendar-description")
                {
                    capture = Some("description");
                    text.clear();
                } else if ns == NS_CALDAV && local == "calendar" {
                    req.is_calendar = true;
                } else if ns == NS_CARDDAV && local == "addressbook" {
                    req.is_addressbook = true;
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root && local == "mkcol" {
                    return Ok(req);
                }
                if ns == NS_CALDAV && local == "calendar" {
                    req.is_calendar = true;
                } else if ns == NS_CARDDAV && local == "addressbook" {
                    req.is_addressbook = true;
                }
            }
            Event::Text(ref e) => {
                if capture.is_some() {
                    text.push_str(&text_content(e)?);
                }
            }
            Event::End(_) => {
                if let Some(field) = capture.take() {
                    let v = text.trim().to_owned();
                    match field {
                        "displayname" => req.display_name = Some(v),
                        "description" => req.description = Some(v),
                        _ => {}
                    }
                    text.clear();
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }

    Ok(req)
}

/// Parse a WebDAV `LOCK` request body (`<D:lockinfo>`, RFC 4918 §9.10).
/// An empty body is valid for lock refresh and returns default exclusive lockinfo.
pub fn parse_lockinfo(xml: &[u8]) -> Result<LockInfoRequest, XmlError> {
    validate_xml_security(xml)?;
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(LockInfoRequest::default());
    }
    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();
    let mut req = LockInfoRequest::default();
    let mut saw_root = false;
    let mut in_owner = false;
    let mut owner_buf = String::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local != "lockinfo" {
                        return Err(XmlError::UnexpectedRoot(local));
                    }
                    saw_root = true;
                } else if ns == NS_DAV && local == "shared" {
                    req.scope = XmlLockScope::Shared;
                } else if ns == NS_DAV && local == "exclusive" {
                    req.scope = XmlLockScope::Exclusive;
                } else if ns == NS_DAV && local == "owner" {
                    in_owner = true;
                    owner_buf.clear();
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if ns == NS_DAV && local == "shared" {
                    req.scope = XmlLockScope::Shared;
                } else if ns == NS_DAV && local == "exclusive" {
                    req.scope = XmlLockScope::Exclusive;
                }
            }
            Event::Text(ref e) => {
                if in_owner {
                    owner_buf.push_str(&text_content(e)?);
                }
            }
            Event::End(ref e) => {
                let (ns, local) = reader.resolver_mut().resolve_element(e.name());
                let ns_str = match &ns {
                    ResolveResult::Bound(b) => std::str::from_utf8(b.as_ref())?,
                    ResolveResult::Unbound | ResolveResult::Unknown(_) => "",
                };
                let local_str = std::str::from_utf8(local.as_ref())?;
                if ns_str == NS_DAV && local_str == "owner" && in_owner {
                    in_owner = false;
                    let trimmed = owner_buf.trim().to_owned();
                    if !trimmed.is_empty() {
                        req.owner = Some(trimmed);
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(req)
}

/// Parse an RFC 3744 `ACL` request body (`<D:acl><D:ace>...</D:ace></D:acl>`).
pub fn parse_acl(xml: &[u8]) -> Result<AclRequest, XmlError> {
    validate_xml_security(xml)?;
    if xml.iter().all(u8::is_ascii_whitespace) {
        return Ok(AclRequest::default());
    }
    let mut reader = NsReader::from_reader(xml);
    reader.config_mut().trim_text(true);
    let mut buf = Vec::new();

    let mut req = AclRequest::default();
    let mut saw_root = false;
    let mut in_ace = false;
    let mut in_principal = false;
    let mut in_grant = false;
    let mut in_privilege = false;
    let mut in_href = false;
    let mut href_buf = String::new();

    let mut cur_principal: Option<XmlAcePrincipal> = None;
    let mut cur_privileges: Vec<String> = Vec::new();

    loop {
        match reader.read_event_into(&mut buf)? {
            Event::Start(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root {
                    if local != "acl" {
                        return Err(XmlError::UnexpectedRoot(local));
                    }
                    saw_root = true;
                } else if ns == NS_DAV && local == "ace" {
                    in_ace = true;
                    cur_principal = None;
                    cur_privileges.clear();
                } else if in_ace && ns == NS_DAV && local == "principal" {
                    in_principal = true;
                } else if in_principal && ns == NS_DAV && local == "href" {
                    in_href = true;
                    href_buf.clear();
                } else if in_ace && ns == NS_DAV && local == "grant" {
                    in_grant = true;
                } else if in_grant && ns == NS_DAV && local == "privilege" {
                    in_privilege = true;
                } else if in_privilege {
                    cur_privileges.push(local);
                }
            }
            Event::Empty(ref e) => {
                let (ns, local) = resolve_name(&mut reader, e)?;
                if !saw_root && local == "acl" {
                    saw_root = true;
                } else if in_principal && ns == NS_DAV {
                    match local.as_str() {
                        "all" => cur_principal = Some(XmlAcePrincipal::All),
                        "authenticated" => cur_principal = Some(XmlAcePrincipal::Authenticated),
                        "unauthenticated" => cur_principal = Some(XmlAcePrincipal::Unauthenticated),
                        "self" => cur_principal = Some(XmlAcePrincipal::SelfPrincipal),
                        _ => {}
                    }
                } else if in_privilege {
                    cur_privileges.push(local);
                }
            }
            Event::Text(ref e) => {
                if in_href {
                    href_buf.push_str(&text_content(e)?);
                }
            }
            Event::End(ref e) => {
                let (ns, local) = reader.resolver_mut().resolve_element(e.name());
                let ns_str = match &ns {
                    ResolveResult::Bound(b) => std::str::from_utf8(b.as_ref())?,
                    ResolveResult::Unbound | ResolveResult::Unknown(_) => "",
                };
                let local_str = std::str::from_utf8(local.as_ref())?;
                if ns_str == NS_DAV && local_str == "href" && in_href {
                    in_href = false;
                    let trimmed = href_buf.trim().to_owned();
                    if !trimmed.is_empty() {
                        cur_principal = Some(XmlAcePrincipal::Href(trimmed));
                    }
                } else if ns_str == NS_DAV && local_str == "principal" && in_principal {
                    in_principal = false;
                } else if ns_str == NS_DAV && local_str == "privilege" && in_privilege {
                    in_privilege = false;
                } else if ns_str == NS_DAV && local_str == "grant" && in_grant {
                    in_grant = false;
                } else if ns_str == NS_DAV && local_str == "ace" && in_ace {
                    in_ace = false;
                    if let Some(principal) = cur_principal.take() {
                        req.aces.push(XmlAce {
                            principal,
                            privileges: std::mem::take(&mut cur_privileges),
                        });
                    }
                }
            }
            Event::Eof => break,
            _ => {}
        }
        buf.clear();
    }
    Ok(req)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_propfind_prop_list() {
        let xml = br#"<?xml version="1.0" encoding="utf-8"?>
        <D:propfind xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:CS="http://calendarserver.org/ns/">
          <D:prop>
            <D:displayname/>
            <D:resourcetype/>
            <C:calendar-home-set/>
            <CS:getctag/>
          </D:prop>
        </D:propfind>"#;

        let parsed = parse_propfind(xml).expect("propfind should parse");
        assert_eq!(
            parsed,
            PropfindRequest::Prop(vec![
                PropertyName::dav("displayname"),
                PropertyName::dav("resourcetype"),
                PropertyName::caldav("calendar-home-set"),
                PropertyName::cs("getctag"),
            ])
        );
    }

    #[test]
    fn parses_empty_propfind_as_allprop() {
        assert_eq!(parse_propfind(b"   ").unwrap(), PropfindRequest::AllProp);
    }

    #[test]
    fn parses_proppatch_set_and_remove() {
        let xml = br#"<D:propertyupdate xmlns:D="DAV:" xmlns:A="http://apple.com/ns/ical/">
          <D:set>
            <D:prop>
              <D:displayname>Work Calendar</D:displayname>
              <A:calendar-color>#0E61B9FF</A:calendar-color>
            </D:prop>
          </D:set>
          <D:remove>
            <D:prop>
              <D:comment/>
            </D:prop>
          </D:remove>
        </D:propertyupdate>"#;

        let parsed = parse_proppatch(xml).expect("proppatch should parse");
        assert_eq!(
            parsed.updates,
            vec![
                PropUpdate::Set(PropertyName::dav("displayname"), "Work Calendar".into()),
                PropUpdate::Set(
                    PropertyName::apple_ical("calendar-color"),
                    "#0E61B9FF".into()
                ),
                PropUpdate::Remove(PropertyName::dav("comment")),
            ]
        );
    }

    #[test]
    fn parses_calendar_query_and_free_busy_query() {
        let xml = br#"<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
          <D:prop>
            <D:getetag/>
            <C:calendar-data/>
          </D:prop>
          <C:filter>
            <C:comp-filter name="VCALENDAR">
              <C:comp-filter name="VEVENT">
                <C:time-range start="20260101T000000Z" end="20261231T235959Z"/>
              </C:comp-filter>
            </C:comp-filter>
          </C:filter>
        </C:calendar-query>"#;

        let parsed = parse_report(xml).expect("calendar-query should parse");
        assert_eq!(
            parsed,
            ReportRequest::CalendarQuery {
                props: vec![
                    PropertyName::dav("getetag"),
                    PropertyName::caldav("calendar-data"),
                ],
                filter: CalendarFilter {
                    component: Some("VEVENT".into()),
                    time_range: Some(TimeRange {
                        start: Some("20260101T000000Z".into()),
                        end: Some("20261231T235959Z".into()),
                    }),
                    prop_filters: Vec::new(),
                    expand: None,
                    limit_recurrence_set: None,
                },
            }
        );

        let fb_xml = br#"<C:free-busy-query xmlns:C="urn:ietf:params:xml:ns:caldav">
          <C:time-range start="20260501T080000Z" end="20260501T180000Z"/>
        </C:free-busy-query>"#;
        let parsed_fb = parse_report(fb_xml).expect("free-busy-query should parse");
        assert_eq!(
            parsed_fb,
            ReportRequest::FreeBusyQuery {
                time_range: TimeRange {
                    start: Some("20260501T080000Z".into()),
                    end: Some("20260501T180000Z".into()),
                }
            }
        );
    }

    #[test]
    fn parses_rich_addressbook_query() {
        let xml = br#"<CARD:addressbook-query xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
          <D:prop><D:getetag/><CARD:address-data/></D:prop>
          <CARD:filter test="allof">
            <CARD:prop-filter name="EMAIL">
              <CARD:param-filter name="TYPE">
                <CARD:text-match match-type="equals">WORK</CARD:text-match>
              </CARD:param-filter>
              <CARD:text-match match-type="ends-with" negate-condition="no">@mailox.local</CARD:text-match>
            </CARD:prop-filter>
            <CARD:prop-filter name="NICKNAME">
              <CARD:is-not-defined/>
            </CARD:prop-filter>
          </CARD:filter>
        </CARD:addressbook-query>"#;

        let parsed = parse_report(xml).expect("addressbook-query");
        match parsed {
            ReportRequest::AddressbookQuery { filter, .. } => {
                assert_eq!(filter.test, XmlFilterTest::AllOf);
                assert_eq!(filter.prop_filters.len(), 2);
                assert_eq!(filter.prop_filters[0].name, "EMAIL");
                assert_eq!(filter.prop_filters[0].param_filters.len(), 1);
                assert_eq!(
                    filter.prop_filters[0].text_matches[0].match_type,
                    XmlMatchType::EndsWith
                );
                assert!(filter.prop_filters[1].is_not_defined);
            }
            other => panic!("unexpected variant: {other:?}"),
        }
    }

    #[test]
    fn parses_sync_collection_report() {
        let xml = br#"<D:sync-collection xmlns:D="DAV:">
          <D:sync-token>urn:davbay:sync:42</D:sync-token>
          <D:sync-level>1</D:sync-level>
          <D:limit><D:nresults>100</D:nresults></D:limit>
          <D:prop>
            <D:getetag/>
          </D:prop>
        </D:sync-collection>"#;

        let parsed = parse_report(xml).expect("sync-collection should parse");
        assert_eq!(
            parsed,
            ReportRequest::SyncCollection {
                sync_token: Some("urn:davbay:sync:42".into()),
                sync_level: Some("1".into()),
                limit: Some(100),
                props: vec![PropertyName::dav("getetag")],
            }
        );
    }

    #[test]
    fn parses_mkcalendar_and_mkcol() {
        let mkcal = br#"<C:mkcalendar xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav" xmlns:A="http://apple.com/ns/ical/">
          <D:set>
            <D:prop>
              <D:displayname>Personal</D:displayname>
              <C:calendar-description>My events</C:calendar-description>
              <A:calendar-color>#FF5733FF</A:calendar-color>
              <C:supported-calendar-component-set>
                <C:comp name="VEVENT"/>
                <C:comp name="VTODO"/>
              </C:supported-calendar-component-set>
            </D:prop>
          </D:set>
        </C:mkcalendar>"#;

        let parsed = parse_mkcalendar(mkcal).expect("mkcalendar should parse");
        assert_eq!(parsed.display_name.as_deref(), Some("Personal"));
        assert_eq!(parsed.description.as_deref(), Some("My events"));
        assert_eq!(parsed.color.as_deref(), Some("#FF5733FF"));
        assert_eq!(parsed.supported_components, vec!["VEVENT", "VTODO"]);

        let col_xml = br#"<D:mkcol xmlns:D="DAV:" xmlns:CARD="urn:ietf:params:xml:ns:carddav">
          <D:set>
            <D:prop>
              <D:resourcetype><D:collection/><CARD:addressbook/></D:resourcetype>
              <D:displayname>Team Contacts</D:displayname>
            </D:prop>
          </D:set>
        </D:mkcol>"#;

        let parsed_col = parse_mkcol(col_xml).expect("mkcol should parse");
        assert!(parsed_col.is_addressbook);
        assert!(!parsed_col.is_calendar);
        assert_eq!(parsed_col.display_name.as_deref(), Some("Team Contacts"));
    }

    #[test]
    fn parses_lockinfo_acl_principal_search_and_calendar_expand() {
        let lock_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<D:lockinfo xmlns:D="DAV:">
  <D:lockscope><D:exclusive/></D:lockscope>
  <D:locktype><D:write/></D:locktype>
  <D:owner><D:href>mailto:alice@example.com</D:href></D:owner>
</D:lockinfo>"#;
        let lock = parse_lockinfo(lock_xml).expect("lockinfo");
        assert_eq!(lock.scope, XmlLockScope::Exclusive);
        assert_eq!(lock.owner.as_deref(), Some("mailto:alice@example.com"));

        let acl_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<D:acl xmlns:D="DAV:">
  <D:ace>
    <D:principal><D:href>/dav/principals/bob/</D:href></D:principal>
    <D:grant><D:privilege><D:read/></D:privilege><D:privilege><D:write/></D:privilege></D:grant>
  </D:ace>
</D:acl>"#;
        let acl = parse_acl(acl_xml).expect("acl");
        assert_eq!(acl.aces.len(), 1);
        assert_eq!(
            acl.aces[0].principal,
            XmlAcePrincipal::Href("/dav/principals/bob/".into())
        );
        assert_eq!(acl.aces[0].privileges, vec!["read", "write"]);

        let pps_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<D:principal-property-search xmlns:D="DAV:">
  <D:property-search>
    <D:prop><D:displayname/></D:prop>
    <D:match>bob</D:match>
  </D:property-search>
  <D:prop><D:displayname/></D:prop>
</D:principal-property-search>"#;
        let rep = parse_report(pps_xml).expect("principal-property-search");
        match rep {
            ReportRequest::PrincipalPropertySearch { clauses, props } => {
                assert_eq!(clauses.len(), 1);
                assert_eq!(clauses[0].match_text, "bob");
                assert_eq!(props.len(), 1);
            }
            other => panic!("unexpected report: {other:?}"),
        }

        let expand_xml = br#"<?xml version="1.0" encoding="utf-8"?>
<C:calendar-query xmlns:D="DAV:" xmlns:C="urn:ietf:params:xml:ns:caldav">
  <D:prop>
    <D:getetag/>
    <C:calendar-data>
      <C:expand start="20260301T000000Z" end="20260401T000000Z"/>
    </C:calendar-data>
  </D:prop>
  <C:filter><C:comp-filter name="VCALENDAR"><C:comp-filter name="VEVENT"/></C:comp-filter></C:filter>
</C:calendar-query>"#;
        let rep2 = parse_report(expand_xml).expect("calendar-query expand");
        match rep2 {
            ReportRequest::CalendarQuery { filter, .. } => {
                let exp = filter.expand.expect("expand");
                assert_eq!(exp.start.as_deref(), Some("20260301T000000Z"));
                assert_eq!(exp.end.as_deref(), Some("20260401T000000Z"));
            }
            other => panic!("unexpected report: {other:?}"),
        }
    }

    #[test]
    fn rejects_xxe_billion_laughs_deep_nesting_and_oversized_xml() {
        // XXE attempt
        let xxe = br#"<?xml version="1.0"?>
<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/passwd">]>
<D:propfind xmlns:D="DAV:"><D:prop><D:displayname>&xxe;</D:displayname></D:prop></D:propfind>"#;
        assert!(matches!(
            parse_propfind(xxe),
            Err(XmlError::SecurityViolation(_))
        ));

        // Billion laughs / entity expansion
        let billion_laughs = br#"<?xml version="1.0"?>
<!DOCTYPE lolz [
  <!ENTITY lol "lol">
  <!ENTITY lol2 "&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;&lol;">
]>
<D:propfind xmlns:D="DAV:"><D:allprop/></D:propfind>"#;
        assert!(matches!(
            parse_propfind(billion_laughs),
            Err(XmlError::SecurityViolation(_))
        ));

        // Case-insensitive DOCTYPE / ENTITY on REPORT and ACL
        let upper_entity = br#"<!entity x "y"><D:acl xmlns:D="DAV:"/>"#;
        assert!(matches!(
            parse_acl(upper_entity),
            Err(XmlError::SecurityViolation(_))
        ));

        // Nesting depth > MAX_XML_DEPTH
        let mut deep = String::from(r#"<D:propfind xmlns:D="DAV:">"#);
        for _ in 0..=MAX_XML_DEPTH {
            deep.push_str("<D:a>");
        }
        deep.push_str("<D:b/>");
        for _ in 0..=MAX_XML_DEPTH {
            deep.push_str("</D:a>");
        }
        deep.push_str("</D:propfind>");
        assert!(matches!(
            parse_propfind(deep.as_bytes()),
            Err(XmlError::SecurityViolation(_))
        ));

        // Oversized XML body > MAX_XML_BODY_BYTES
        let huge = vec![b' '; MAX_XML_BODY_BYTES + 1];
        assert!(matches!(
            parse_report(&huge),
            Err(XmlError::SecurityViolation(_))
        ));

        // Adversarial malformed corpus: must never panic
        let corpus: &[&[u8]] = &[
            b"",
            b"   \r\n\t ",
            b"<",
            b"<<<>>>",
            b"<D:propfind xmlns:D=\"DAV:\"><D:prop>",
            b"\xff\xfe\xfd\x00\x01\x02",
            b"<?xml version=\"1.0\"?><unknown/>",
            b"<D:report xmlns:D=\"DAV:\"><unclosed",
            b"<C:calendar-query xmlns:C=\"urn:ietf:params:xml:ns:caldav\"><C:filter><C:comp-filter/></C:filter></C:calendar-query>",
        ];
        for sample in corpus {
            let _ = parse_propfind(sample);
            let _ = parse_proppatch(sample);
            let _ = parse_report(sample);
            let _ = parse_mkcalendar(sample);
            let _ = parse_mkcol(sample);
            let _ = parse_lockinfo(sample);
            let _ = parse_acl(sample);
        }
    }
}
