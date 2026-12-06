use crate::error::IpcError;
use postcard::to_stdvec_cobs;
use std::io::{Read, Write};

/// Maximum frame size (16 MiB).
pub const MAX_FRAME_SIZE: usize = 16 * 1024 * 1024;
/// Frame header size (4 bytes little-endian length prefix).
pub const FRAME_HEADER_SIZE: usize = 4;

/// Read a length-prefixed frame from a synchronous stream.
pub fn read_frame<R: Read>(reader: &mut R) -> Result<Vec<u8>, IpcError> {
    let mut header = [0u8; FRAME_HEADER_SIZE];
    reader.read_exact(&mut header)?;
    let len = u32::from_le_bytes(header) as usize;

    if len > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge(len));
    }

    let mut buf = vec![0u8; len];
    reader.read_exact(&mut buf)?;
    Ok(buf)
}

/// Write a length-prefixed frame to a synchronous stream.
pub fn write_frame<W: Write>(writer: &mut W, data: &[u8]) -> Result<(), IpcError> {
    if data.len() > MAX_FRAME_SIZE {
        return Err(IpcError::FrameTooLarge(data.len()));
    }

    let len = data.len() as u32;
    writer.write_all(&len.to_le_bytes())?;
    writer.write_all(data)?;
    writer.flush()?;
    Ok(())
}

/// Encode a message using COBS + postcard.
pub fn encode_message<T: serde::Serialize>(msg: &T) -> Result<Vec<u8>, IpcError> {
    Ok(to_stdvec_cobs(msg)?)
}

/// Decode a COBS + postcard message.
pub fn decode_message<T: serde::de::DeserializeOwned>(data: &[u8]) -> Result<T, IpcError> {
    let mut buf = data.to_vec();
    Ok(postcard::from_bytes_cobs(&mut buf)?)
}
