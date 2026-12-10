use crate::{invalid, Engine, Result, SourceContext};
use etherscope_core::packet::{decode, Field, Packet};
use serde::{Deserialize, Serialize};
use std::{collections::HashMap, sync::Arc};

const BATCH_SIZE: usize = 32;
const RESULT_LIMIT: usize = 10_000;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase")]
pub enum Content {
    Summary,
    Fields,
    Text,
    Hex,
}

#[derive(Deserialize)]
pub struct Query {
    content: Content,
    text: String,
}

#[derive(Serialize)]
#[serde(rename_all = "camelCase")]
pub struct Hit {
    id: String,
    preview: String,
    field_id: Option<String>,
    offset: Option<usize>,
    length: Option<usize>,
}

impl Engine {
    pub fn search_packet_ids(
        &self,
        context: SourceContext,
        selected: Option<u64>,
    ) -> Result<Vec<u64>> {
        self.check_search_source(context)?;
        let source = self.source(context)?;
        match selected {
            Some(id) => {
                source.packet(id)?;
                Ok(vec![id])
            }
            None => Ok(source.visible.clone()),
        }
    }

    pub fn search_packets(&self, context: SourceContext, ids: &[u64]) -> Result<Vec<Arc<Packet>>> {
        self.check_search_source(context)?;
        if ids.len() > BATCH_SIZE {
            return Err(invalid("Search batch exceeds limit"));
        }
        let source = self.source(context)?;
        Ok(ids
            .iter()
            .filter_map(|id| source.packet(*id).ok().cloned())
            .collect())
    }

    pub fn search_position(&self, context: SourceContext, id: u64) -> Result<usize> {
        self.check_search_source(context)?;
        let source = self.source(context)?;
        source.packet(id)?;
        source
            .visible
            .iter()
            .position(|value| *value == id)
            .ok_or_else(|| invalid("Packet is hidden by the display filter"))
    }

    fn check_search_source(&self, context: SourceContext) -> Result<()> {
        if self.current != context.source_id as usize {
            return Err(invalid("Source differs; switch back to the bound source"));
        }
        Ok(())
    }
}

pub fn scan(query: Query, packets: &[Arc<Packet>]) -> Result<Vec<Hit>> {
    if query.text.trim().is_empty() || query.text.len() > 4096 {
        return Err(invalid("Enter 1–4096 bytes of search text"));
    }
    let binary = match query.content {
        Content::Hex => parse_hex(&query.text)?,
        Content::Text => query.text.as_bytes().to_vec(),
        _ => Vec::new(),
    };
    let finder = memchr::memmem::Finder::new(&binary);
    let needle = query.text.trim().to_lowercase();
    let mut hits = Vec::new();
    for packet in packets {
        if hits.len() >= RESULT_LIMIT {
            break;
        }
        let summary = &packet.summary;
        let id = summary.id.to_string();
        match query.content {
            Content::Summary => {
                let preview = format!(
                    "{}  {}  →  {}  {}",
                    summary.protocol, summary.source, summary.destination, summary.summary
                );
                if id == needle || preview.to_lowercase().contains(&needle) {
                    hits.push(Hit {
                        id,
                        preview,
                        field_id: None,
                        offset: None,
                        length: None,
                    });
                }
            }
            Content::Fields => scan_fields(
                &decode(packet.raw.clone(), summary.id).fields,
                "",
                &id,
                &needle,
                &mut hits,
            ),
            Content::Text | Content::Hex => {
                let mut start = 0;
                while hits.len() < RESULT_LIMIT {
                    let Some(found) = finder.find(&packet.raw.bytes[start..]) else {
                        break;
                    };
                    let offset = start + found;
                    hits.push(Hit {
                        id: id.clone(),
                        preview: format!("0x{offset:06X}"),
                        field_id: None,
                        offset: Some(offset),
                        length: Some(binary.len()),
                    });
                    start = offset + 1;
                }
            }
        }
    }
    Ok(hits)
}

fn scan_fields(fields: &[Field], parent: &str, id: &str, needle: &str, hits: &mut Vec<Hit>) {
    let mut occurrences = HashMap::new();
    for field in fields {
        if hits.len() >= RESULT_LIMIT {
            break;
        }
        let name = if field.key.is_empty() {
            &field.name
        } else {
            &field.key
        };
        let ordinal = occurrences.entry((name, field.offset)).or_insert(0);
        let field_id = format!("{parent}/{name}:{}:{ordinal}", field.offset);
        *ordinal += 1;
        let preview = format!("{}  {}", field.name, field.value);
        if preview.to_lowercase().contains(needle) || field.key.to_lowercase().contains(needle) {
            hits.push(Hit {
                id: id.into(),
                preview,
                field_id: Some(field_id.clone()),
                offset: Some(field.offset),
                length: Some(field.length),
            });
        }
        scan_fields(&field.children, &field_id, id, needle, hits);
    }
}

fn parse_hex(text: &str) -> Result<Vec<u8>> {
    let digits: Vec<_> = text.bytes().filter(|b| !b.is_ascii_whitespace()).collect();
    if digits.is_empty() || digits.len() % 2 != 0 || !digits.iter().all(u8::is_ascii_hexdigit) {
        return Err(invalid("Enter complete hexadecimal bytes"));
    }
    Ok(digits
        .chunks_exact(2)
        .map(|pair| {
            let a = (pair[0] as char).to_digit(16).unwrap() as u8;
            let b = (pair[1] as char).to_digit(16).unwrap() as u8;
            (a << 4) | b
        })
        .collect())
}

#[cfg(test)]
mod tests {
    use super::*;
    use etherscope_core::file::RawPacket;

    #[test]
    fn byte_search_preserves_cross_page_range_and_display_order() {
        let data = [vec![0; 4095], vec![0xef, 0xbb, 0xbf]].concat();
        let packet = |id| {
            Arc::new(decode(
                RawPacket {
                    bytes: data.clone().into(),
                    link_type: 1,
                    timestamp_ns: 0,
                    timestamp_valid: true,
                    original_length: data.len() as u32,
                    interface_id: 0,
                    interface_info: None,
                },
                id,
            ))
        };
        let hits = scan(
            Query {
                content: Content::Hex,
                text: "EF bBbf".into(),
            },
            &[packet(9), packet(2)],
        )
        .unwrap();
        assert_eq!(
            hits.iter().map(|h| h.id.as_str()).collect::<Vec<_>>(),
            ["9", "2"]
        );
        assert_eq!((hits[0].offset, hits[0].length), (Some(4095), Some(3)));
        assert!(parse_hex("a 12").is_err());
    }

    #[test]
    fn field_search_uses_sibling_ordinal() {
        let fields = vec![
            Field::new("ip.src", "Source", "first", 12, 4),
            Field::new("ip.src", "Source", "second", 12, 4),
        ];
        let mut hits = Vec::new();
        scan_fields(&fields, "", "1", "second", &mut hits);
        assert_eq!(hits[0].field_id.as_deref(), Some("/ip.src:12:1"));
    }
}
