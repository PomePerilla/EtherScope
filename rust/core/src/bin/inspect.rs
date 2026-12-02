use etherscope_core::{file::CaptureReader, packet};
fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = std::env::args_os().nth(1).ok_or("Pass a PCAP path")?;
    let mut reader = CaptureReader::open(std::path::Path::new(&path))?;
    let mut id = 0;
    while let Some(raw) = reader.next_packet()? {
        id += 1;
        let p = packet::decode(raw, id);
        let mut value = serde_json::to_value(&p.summary)?;
        value["fields"] = serde_json::to_value(&p.fields)?;
        println!("{}", serde_json::to_string(&value)?);
    }
    Ok(())
}
