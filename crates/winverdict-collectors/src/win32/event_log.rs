//! Read-only Windows Event Log queries and helpers for the rendered event XML.

use super::{OwnedEvtHandle, to_wide};
use chrono::{DateTime, Utc};
use windows::Win32::System::EventLog::{
    EVT_HANDLE, EvtNext, EvtQuery, EvtQueryChannelPath, EvtQueryReverseDirection, EvtRender,
    EvtRenderEventXml,
};
use windows::core::PCWSTR;

/// Queries up to `max_events` recent XML event payloads from a Windows Event Log channel.
pub fn query_event_log_xmls(
    channel: &str,
    xpath: &str,
    max_events: usize,
) -> Result<Vec<String>, u32> {
    let ch_wide = to_wide(channel);
    let q_wide = to_wide(xpath);

    let handle = unsafe {
        EvtQuery(
            None,
            PCWSTR(ch_wide.as_ptr()),
            PCWSTR(q_wide.as_ptr()),
            EvtQueryChannelPath.0 | EvtQueryReverseDirection.0,
        )
    }
    .map_err(|e| e.code().0 as u32)?;
    let _guard = OwnedEvtHandle(handle);

    let mut xmls = Vec::new();
    let batch_size = max_events.clamp(1, 32);
    let mut raw_events = vec![0isize; batch_size];

    while xmls.len() < max_events {
        let mut returned = 0u32;
        let remain = (max_events - xmls.len()).min(batch_size);
        let ok = unsafe { EvtNext(handle, &mut raw_events[..remain], 2000, 0, &mut returned) };
        if ok.is_err() || returned == 0 {
            break;
        }
        for &raw in &raw_events[..returned as usize] {
            let ev = OwnedEvtHandle(EVT_HANDLE(raw));
            if let Some(xml) = render_event_xml(ev.0) {
                xmls.push(xml);
            }
        }
    }

    Ok(xmls)
}

pub fn render_event_xml(event: EVT_HANDLE) -> Option<String> {
    let mut used = 0u32;
    let mut prop_count = 0u32;
    let _ = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            0,
            None,
            &mut used,
            &mut prop_count,
        )
    };
    if used == 0 {
        return None;
    }
    let mut buf = vec![0u16; (used as usize).div_ceil(2)];
    let ok = unsafe {
        EvtRender(
            None,
            event,
            EvtRenderEventXml.0,
            (buf.len() * 2) as u32,
            Some(buf.as_mut_ptr() as *mut _),
            &mut used,
            &mut prop_count,
        )
    };
    if ok.is_ok() {
        let len = buf.iter().position(|&c| c == 0).unwrap_or(buf.len());
        Some(String::from_utf16_lossy(&buf[..len]))
    } else {
        None
    }
}

/// Replaces the five predefined XML entities and numeric character references.
fn unescape_xml(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    let mut rest = text;
    while let Some(start) = rest.find('&') {
        out.push_str(&rest[..start]);
        let tail = &rest[start + 1..];
        let decoded = tail.find(';').and_then(|end| {
            let ch = match &tail[..end] {
                "amp" => '&',
                "lt" => '<',
                "gt" => '>',
                "quot" => '"',
                "apos" => '\'',
                other => {
                    let number = other.strip_prefix('#')?;
                    let code = match number.strip_prefix(['x', 'X']) {
                        Some(hex) => u32::from_str_radix(hex, 16).ok()?,
                        None => number.parse().ok()?,
                    };
                    char::from_u32(code)?
                }
            };
            Some((ch, end))
        });
        match decoded {
            Some((ch, end)) => {
                out.push(ch);
                rest = &tail[end + 1..];
            }
            None => {
                out.push('&');
                rest = tail;
            }
        }
    }
    out.push_str(rest);
    out
}

fn non_empty(text: &str) -> Option<String> {
    let text = text.trim();
    (!text.is_empty()).then(|| unescape_xml(text))
}

/// Value of the first attribute called `attr_name`, regardless of its element.
pub fn extract_xml_attr(xml: &str, attr_name: &str) -> Option<String> {
    for quote in ['\'', '"'] {
        let needle = format!(" {attr_name}={quote}");
        if let Some(start) = xml.find(&needle) {
            let rest = &xml[start + needle.len()..];
            return non_empty(&rest[..rest.find(quote)?]);
        }
    }
    None
}

/// Iterates over `(attributes, text)` of every `<tag ...>text</tag>` element.
fn elements<'a>(xml: &'a str, tag: &str) -> impl Iterator<Item = (&'a str, &'a str)> {
    let open = format!("<{tag}");
    let close = format!("</{tag}>");
    let mut rest = xml;
    std::iter::from_fn(move || {
        loop {
            let after = &rest[rest.find(&open)? + open.len()..];
            // Reject longer names such as `EventIDFoo`.
            if !after.starts_with([' ', '>', '/', '\t', '\r', '\n']) {
                rest = after;
                continue;
            }
            let tag_end = after.find('>')?;
            let attributes = &after[..tag_end];
            let body = &after[tag_end + 1..];
            if let Some(attributes) = attributes.strip_suffix('/') {
                rest = body;
                return Some((attributes, ""));
            }
            let end = body.find(&close)?;
            rest = &body[end + close.len()..];
            return Some((attributes, &body[..end]));
        }
    })
}

/// Text of the first `<tag>` element, with or without attributes.
pub fn extract_xml_tag_text(xml: &str, tag: &str) -> Option<String> {
    elements(xml, tag).next().and_then(|(_, t)| non_empty(t))
}

/// Text of `<Data Name='name'>`.
pub fn extract_xml_data_by_name(xml: &str, name: &str) -> Option<String> {
    elements(xml, "Data")
        .find(|(attrs, _)| extract_xml_attr(attrs, "Name").as_deref() == Some(name))
        .and_then(|(_, text)| non_empty(text))
}

pub fn extract_xml_data_u64(xml: &str, name: &str) -> Option<u64> {
    extract_xml_data_by_name(xml, name)?.parse().ok()
}

/// All `<Data>` values in document order, whether or not they carry a `Name` attribute.
pub fn extract_xml_positional_data(xml: &str) -> Vec<String> {
    elements(xml, "Data")
        .map(|(_, text)| unescape_xml(text.trim()))
        .collect()
}

pub fn extract_xml_event_id(xml: &str) -> Option<u32> {
    extract_xml_tag_text(xml, "EventID")?.parse().ok()
}

pub fn extract_xml_time_created(xml: &str) -> Option<DateTime<Utc>> {
    let ts = extract_xml_attr(xml, "SystemTime")?;
    DateTime::parse_from_rfc3339(&ts)
        .ok()
        .map(|dt| dt.with_timezone(&Utc))
}

#[cfg(test)]
mod tests {
    use super::*;

    const NAMED: &str = "<Event><System><Provider Name='Application Error' Guid='{a}'/><EventID>1000</EventID><TimeCreated SystemTime='2026-12-25T06:26:32.6269911Z'/></System><EventData><Data Name='AppName'>R&amp;D &#x41;pp.exe</Data><Data Name='AppVersion'>1.0</Data><Data Name='Empty'/></EventData></Event>";
    const LEGACY: &str = "<Event><System><Provider Name=\".NET Runtime\"/><EventID Qualifiers=\"0\">1026</EventID></System><EventData><Data>first.exe</Data><Data></Data></EventData></Event>";

    #[test]
    fn parses_named_and_positional_event_data() {
        assert_eq!(extract_xml_event_id(NAMED), Some(1000));
        assert_eq!(extract_xml_event_id(LEGACY), Some(1026));
        assert_eq!(
            extract_xml_data_by_name(NAMED, "AppName").as_deref(),
            Some("R&D App.exe")
        );
        assert_eq!(extract_xml_data_by_name(NAMED, "Empty"), None);
        assert_eq!(
            extract_xml_positional_data(NAMED),
            ["R&D App.exe", "1.0", ""]
        );
        assert_eq!(extract_xml_positional_data(LEGACY), ["first.exe", ""]);
        assert_eq!(
            extract_xml_attr(LEGACY, "Name").as_deref(),
            Some(".NET Runtime")
        );
        assert!(extract_xml_time_created(NAMED).is_some());
    }

    #[test]
    fn malformed_xml_never_panics() {
        for xml in [
            "",
            "<Data",
            "<Data>",
            "<EventID>5",
            "&#xZZ;",
            "<Data Name='x",
        ] {
            assert_eq!(extract_xml_data_by_name(xml, "x"), None);
            assert!(extract_xml_positional_data(xml).is_empty());
        }
        assert_eq!(unescape_xml("a & b &bogus; &lt;"), "a & b &bogus; <");
    }
}
