//! Renders a template from the command line, for manual checks in Word.
//!
//! Usage: render <template.docx> <data.json> <out.docx> [key=image.png ...]

use std::process::ExitCode;

use tandem_docx::{Image, Images, render};

fn main() -> ExitCode {
    match run() {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

fn run() -> Result<(), Box<dyn std::error::Error>> {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let [template, data, out, image_args @ ..] = args.as_slice() else {
        return Err("usage: render <template.docx> <data.json> <out.docx> [key=image ...]".into());
    };
    let data: serde_json::Value = serde_json::from_slice(&std::fs::read(data)?)?;
    let mut images = Images::default();
    for arg in image_args {
        let (key, path) = arg
            .split_once('=')
            .ok_or_else(|| format!("expected key=path, got {arg}"))?;
        images.insert(key, Image::from_bytes(std::fs::read(path)?)?);
    }
    let bytes = render(&std::fs::read(template)?, &data, &images)?;
    std::fs::write(out, bytes)?;
    Ok(())
}
