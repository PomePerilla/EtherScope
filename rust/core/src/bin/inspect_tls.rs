use etherscope_core::{
    application::{
        self,
        tls::{self, KeyLog},
    },
    file::CaptureReader,
    packet,
    tcp::{self, Conversations},
};
use std::{
    fs::File,
    io::BufReader,
    sync::{atomic::AtomicBool, Arc},
};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut reader = CaptureReader::new(BufReader::new(File::open(
        args.first().ok_or("capture required")?,
    )?))?;
    let mut packets = Vec::new();
    let mut conversations = Conversations::default();
    while let Some(raw) = reader.next_packet()? {
        let mut p = packet::decode(raw, packets.len() as u64 + 1);
        conversations.observe(&mut p);
        packets.push(Arc::new(p));
    }
    let mut keys = KeyLog::default();
    if args.len() > 1 {
        keys.append(&std::fs::read_to_string(&args[1])?)
            .map_err(std::io::Error::other)?;
    }
    let cancel = AtomicBool::new(false);
    for c in conversations.items() {
        let members: Vec<_> = packets
            .iter()
            .filter(|p| p.meta.tcp_conversation_id == c.id)
            .cloned()
            .collect();
        let stream = tcp::reassemble(c, &members, &cancel);
        let inputs = application::stream_inputs(&stream);
        let result = if args.iter().any(|a| a == "--incremental") {
            let mut decoder = tls::Stream::default();
            let mut result = decoder.update(
                &[application::Input::default(), application::Input::default()],
                &keys,
                &cancel,
            );
            for end in 1..=members.len() {
                let partial = tcp::reassemble(c, &members[..end], &cancel);
                result = decoder.update(&application::stream_inputs(&partial), &keys, &cancel);
            }
            result
        } else {
            tls::decode(&inputs, &keys, &cancel)
        };
        println!(
            "status\t{}\t{}",
            result.analysis.status as usize, result.analysis.error
        );
        for m in &result.analysis.messages {
            for f in &m.fields {
                println!(
                    "{}\t{}\t{}",
                    m.protocol,
                    f.key,
                    if let Some(s) = f.value.as_str() {
                        s.to_string()
                    } else {
                        f.value.to_string()
                    }
                );
            }
            if args.iter().any(|a| a == "--plaintext") && m.summary == "Application data" {
                println!(
                    "plaintext\t{}\t{}",
                    m.direction,
                    m.bytes[m.offset..m.offset + m.length]
                        .iter()
                        .map(|b| format!("{b:02x}"))
                        .collect::<String>()
                );
            }
        }
    }
    Ok(())
}
