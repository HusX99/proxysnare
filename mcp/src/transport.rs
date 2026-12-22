//! OOM-proof NDJSON stdio framing and transport seam (parity with `vs-mcp`).

#![forbid(unsafe_code)]

use std::io::{self, BufRead, Write};

use crate::protocol::{IncomingFrame, JsonRpcResponse, RequestMeta};

pub const MAX_FRAME_BYTES: usize = 1024 * 1024;
pub const MAX_CONSECUTIVE_FRAME_ERRORS: usize = 8;

#[derive(Debug)]
pub enum ReadFrame {
    Frame(IncomingFrame),
    Oversized { limit: usize },
    InvalidUtf8,
    Eof,
}

pub trait TransportRx {
    fn recv_frame(&mut self) -> io::Result<ReadFrame>;
}

pub trait TransportTx {
    fn send_response(&mut self, resp: &JsonRpcResponse) -> io::Result<()>;
}

pub struct BoundedLineReader<R> {
    inner: R,
    buf: Vec<u8>,
    max_bytes: usize,
}

impl<R: BufRead> BoundedLineReader<R> {
    pub fn new(inner: R) -> Self {
        Self::with_limit(inner, MAX_FRAME_BYTES)
    }

    pub fn with_limit(inner: R, max_bytes: usize) -> Self {
        Self {
            inner,
            buf: Vec::with_capacity(max_bytes.min(8192)),
            max_bytes: max_bytes.max(64),
        }
    }
}

impl<R: BufRead> TransportRx for BoundedLineReader<R> {
    fn recv_frame(&mut self) -> io::Result<ReadFrame> {
        loop {
            self.buf.clear();
            let mut oversized = false;
            let mut saw_any = false;

            loop {
                let avail = match self.inner.fill_buf() {
                    Ok(slice) => slice,
                    Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                    Err(e) => return Err(e),
                };
                if avail.is_empty() {
                    if !saw_any {
                        return Ok(ReadFrame::Eof);
                    }
                    break;
                }
                saw_any = true;

                if let Some(nl_pos) = avail.iter().position(|&b| b == b'\n') {
                    if !oversized {
                        if self.buf.len().saturating_add(nl_pos) > self.max_bytes {
                            oversized = true;
                            self.buf.clear();
                        } else {
                            self.buf.extend_from_slice(&avail[..nl_pos]);
                        }
                    }
                    self.inner.consume(nl_pos + 1);
                    break;
                }

                let len = avail.len();
                if !oversized {
                    if self.buf.len().saturating_add(len) > self.max_bytes {
                        oversized = true;
                        self.buf.clear();
                    } else {
                        self.buf.extend_from_slice(avail);
                    }
                }
                self.inner.consume(len);
            }

            if oversized {
                return Ok(ReadFrame::Oversized {
                    limit: self.max_bytes,
                });
            }
            if self.buf.last() == Some(&b'\r') {
                self.buf.pop();
            }
            if self.buf.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            match std::str::from_utf8(&self.buf) {
                Ok(text) => {
                    return Ok(ReadFrame::Frame(IncomingFrame {
                        raw: text.to_owned(),
                        meta: RequestMeta::default(),
                    }));
                }
                Err(_) => return Ok(ReadFrame::InvalidUtf8),
            }
        }
    }
}

pub struct NdjsonWriter<W> {
    inner: W,
    scratch: Vec<u8>,
}

impl<W: Write> NdjsonWriter<W> {
    pub fn new(inner: W) -> Self {
        Self {
            inner,
            scratch: Vec::with_capacity(4096),
        }
    }
}

impl<W: Write> TransportTx for NdjsonWriter<W> {
    fn send_response(&mut self, resp: &JsonRpcResponse) -> io::Result<()> {
        self.scratch.clear();
        serde_json::to_writer(&mut self.scratch, resp)
            .map_err(|e| io::Error::new(io::ErrorKind::InvalidData, e))?;
        if self.scratch.iter().any(|&b| b == b'\n' || b == b'\r') {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "serialized JSON-RPC frame contains raw newline",
            ));
        }
        self.scratch.push(b'\n');
        self.inner.write_all(&self.scratch)?;
        self.inner.flush()
    }
}
