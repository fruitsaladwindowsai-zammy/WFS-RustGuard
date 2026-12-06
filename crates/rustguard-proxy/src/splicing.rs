use crate::error::ProxyResult;
use tokio::io::{AsyncRead, AsyncWrite, AsyncWriteExt};

/// Zero-copy bidirectional TCP splice between client and origin streams.
pub async fn splice_bidirectional<C, U>(client: &mut C, upstream: &mut U) -> ProxyResult<(u64, u64)>
where
    C: AsyncRead + AsyncWrite + Unpin,
    U: AsyncRead + AsyncWrite + Unpin,
{
    let (to_up, to_client) = tokio::io::copy_bidirectional(client, upstream).await?;
    Ok((to_up, to_client))
}

/// Write an initial TLS `ClientHello` fragmented across small TCP writes (DPI anti-censorship).
pub async fn write_split_client_hello<W: AsyncWrite + Unpin>(
    stream: &mut W,
    client_hello: &[u8],
    split_chunk_bytes: usize,
) -> ProxyResult<()> {
    let chunk_size = split_chunk_bytes.max(1);
    for chunk in client_hello.chunks(chunk_size) {
        stream.write_all(chunk).await?;
        stream.flush().await?;
    }
    Ok(())
}
