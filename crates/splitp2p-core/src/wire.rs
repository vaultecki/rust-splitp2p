//! CBOR helpers. `minicbor` stops after the first value and ignores the rest
//! of the input, so the end is checked here for every format.

use minicbor::{Decode, Decoder, Encode, data::Type, decode};

/// Decodes one value and rejects trailing bytes.
pub(crate) fn decode_exact<'b, T: Decode<'b, ()>>(bytes: &'b [u8]) -> Result<T, decode::Error> {
    let mut decoder = Decoder::new(bytes);
    let value = decoder.decode()?;
    if decoder.position() == bytes.len() {
        Ok(value)
    } else {
        Err(decode::Error::message("trailing bytes"))
    }
}

/// Counts the entries of the map at the start of `bytes`.
pub(crate) fn map_entries(bytes: &[u8]) -> Result<u64, decode::Error> {
    let mut decoder = Decoder::new(bytes);
    if let Some(entries) = decoder.map()? {
        return Ok(entries);
    }
    let mut entries = 0;
    while decoder.datatype()? != Type::Break {
        decoder.skip()?;
        decoder.skip()?;
        entries += 1;
    }
    Ok(entries)
}

#[expect(clippy::expect_used, reason = "writing to a Vec cannot fail")]
pub(crate) fn encode<T: Encode<()>>(value: &T) -> Vec<u8> {
    minicbor::to_vec(value).expect("encoding to memory")
}
