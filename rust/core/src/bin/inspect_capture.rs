use etherscope_core::file::{CaptureFormat, CaptureReader, CaptureWriter};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<_> = std::env::args_os().collect();
    let mut reader = CaptureReader::open(std::path::Path::new(
        args.get(1).ok_or("Pass a capture file")?,
    ))?;
    let mut packets = vec![];
    while let Some(p) = reader.next_packet()? {
        if packets.len() >= 10000 {
            return Err("Test record limit".into());
        }
        print!(
            "{}\t{}\t{}\t{}\t",
            p.interface_id,
            p.link_type,
            u8::from(p.timestamp_valid),
            p.timestamp_ns
        );
        for b in p.bytes.iter() {
            print!("{b:02x}")
        }
        println!();
        packets.push(p);
    }
    if let Some(path) = args.get(2) {
        let out = std::fs::File::create(path)?;
        let refs: Vec<_> = packets.iter().collect();
        let mut writer = CaptureWriter::new(out, CaptureFormat::Pcapng, &refs)?;
        for p in &packets {
            writer.write(p)?;
        }
        writer.finish()?;
    }
    Ok(())
}
