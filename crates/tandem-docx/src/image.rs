use std::collections::HashMap;
use std::sync::Arc;

use crate::RenderError;

/// An image that can be placed with `{{%key}}`.
#[derive(Clone, Debug)]
pub struct Image {
    pub(crate) bytes: Arc<[u8]>,
    pub(crate) format: ImageFormat,
    pub(crate) width_px: u32,
    pub(crate) height_px: u32,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ImageFormat {
    Png,
    Jpeg,
}

impl ImageFormat {
    pub(crate) fn extension(self) -> &'static str {
        match self {
            Self::Png => "png",
            Self::Jpeg => "jpeg",
        }
    }

    pub(crate) fn content_type(self) -> &'static str {
        match self {
            Self::Png => "image/png",
            Self::Jpeg => "image/jpeg",
        }
    }
}

impl Image {
    /// Accepts PNG and JPEG; the pixel size is read from the file header.
    pub fn from_bytes(bytes: impl Into<Vec<u8>>) -> Result<Self, RenderError> {
        let bytes: Vec<u8> = bytes.into();
        let (format, (w, h)) = if bytes.starts_with(b"\x89PNG\r\n\x1a\n") {
            (ImageFormat::Png, png_size(&bytes)?)
        } else if bytes.starts_with(&[0xFF, 0xD8]) {
            (ImageFormat::Jpeg, jpeg_size(&bytes)?)
        } else {
            return Err(RenderError::Image("only PNG and JPEG are supported".into()));
        };
        if w == 0 || h == 0 {
            return Err(RenderError::Image("image has zero size".into()));
        }
        Ok(Self {
            bytes: bytes.into(),
            format,
            width_px: w,
            height_px: h,
        })
    }

    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    pub fn content_type(&self) -> &'static str {
        self.format.content_type()
    }
}

fn png_size(b: &[u8]) -> Result<(u32, u32), RenderError> {
    if b.len() < 24 || &b[12..16] != b"IHDR" {
        return Err(RenderError::Image("truncated PNG header".into()));
    }
    let w = u32::from_be_bytes([b[16], b[17], b[18], b[19]]);
    let h = u32::from_be_bytes([b[20], b[21], b[22], b[23]]);
    Ok((w, h))
}

fn jpeg_size(b: &[u8]) -> Result<(u32, u32), RenderError> {
    let mut i = 2;
    while i + 4 <= b.len() {
        if b[i] != 0xFF {
            return Err(RenderError::Image("malformed JPEG marker".into()));
        }
        let marker = b[i + 1];
        if marker == 0xFF {
            i += 1;
            continue;
        }
        let len = usize::from(u16::from_be_bytes([b[i + 2], b[i + 3]]));
        // SOF0..SOF15 except DHT (C4), JPG (C8) and DAC (CC) carry the frame size.
        if matches!(marker, 0xC0..=0xCF) && !matches!(marker, 0xC4 | 0xC8 | 0xCC) {
            if i + 9 > b.len() {
                break;
            }
            let h = u16::from_be_bytes([b[i + 5], b[i + 6]]);
            let w = u16::from_be_bytes([b[i + 7], b[i + 8]]);
            return Ok((u32::from(w), u32::from(h)));
        }
        i += 2 + len;
    }
    Err(RenderError::Image("JPEG size not found".into()))
}

/// Images available to a template, addressed by the key the data refers to.
#[derive(Clone, Debug, Default)]
pub struct Images(pub(crate) HashMap<String, Image>);

impl Images {
    pub fn insert(&mut self, key: impl Into<String>, image: Image) {
        self.0.insert(key.into(), image);
    }

    pub fn get(&self, key: &str) -> Option<&Image> {
        self.0.get(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_jpeg_size_from_sof0() {
        let mut b = vec![0xFF, 0xD8, 0xFF, 0xE0, 0x00, 0x04, 0, 0];
        b.extend_from_slice(&[0xFF, 0xC0, 0x00, 0x11, 8, 0x01, 0x2C, 0x02, 0x58]);
        let img = Image::from_bytes(b).unwrap();
        assert_eq!((img.width_px, img.height_px), (600, 300));
    }

    #[test]
    fn rejects_unknown_format() {
        assert!(Image::from_bytes(b"GIF89a".to_vec()).is_err());
    }
}
