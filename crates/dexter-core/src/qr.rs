//! a qr code of a file, so that a screen can hand a key to a device that has no
//! other way to be given one
//!
//! the error correction level is the low one and the version is the smallest
//! that fits, which is what `qrencode` does by default, so the two are about the
//! same size for the same file. they pack the bytes differently -- this splits
//! the payload into one run of bytes, `qrencode` into several runs of whatever
//! mode suits each -- so the codes are not identical, and a scanner reads
//! either. a pem key is about 1.7k bytes, which is a version 32 code: 145
//! modules to a side, which a phone reads off a screen at arm's length and a
//! printed copy reads from further away

use qrcode::{Color, EcLevel, QrCode};

/// the spec's quiet zone, in modules, so a scanner is not fooled by what is
/// around the code
const QUIET: usize = 4;

/// the modules of a qr code of `bytes`, dark ones true, top row first
pub fn matrix(bytes: &[u8]) -> Result<Vec<Vec<bool>>, String> {
    let code = QrCode::with_error_correction_level(bytes, EcLevel::L).map_err(|why| {
        format!(
            "{why}: {} bytes is more than one qr code holds",
            bytes.len()
        )
    })?;
    let wide = code.width();
    Ok(code
        .to_colors()
        .chunks(wide)
        .map(|row| row.iter().map(|each| *each == Color::Dark).collect())
        .collect())
}

/// the same code as an svg, one path element holding every dark module run, so
/// that a page can put it in the document and a browser draws it at any size
pub fn svg(bytes: &[u8]) -> Result<String, String> {
    let made = matrix(bytes)?;
    let wide = made.len();
    let side = wide + QUIET * 2;
    let mut runs = String::new();
    for (y, row) in made.iter().enumerate() {
        let mut x = 0;
        while x < wide {
            if row[x] {
                let start = x;
                while x < wide && row[x] {
                    x += 1;
                }
                runs += &format!(
                    "M{} {}h{}v1h-{}z",
                    start + QUIET,
                    y + QUIET,
                    x - start,
                    x - start
                );
            } else {
                x += 1;
            }
        }
    }
    Ok(format!(
        r##"<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {side} {side}" shape-rendering="crispEdges"><rect width="{side}" height="{side}" fill="#fff"/><path d="{runs}" fill="#000"/></svg>"##
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use image::{ImageBuffer, Luma};
    use rqrr::PreparedImage;

    /// a pem of the size a phone certificate's key is, which is what a code is
    /// most often asked to carry
    const KEY: &str = "-----BEGIN PRIVATE KEY-----\n";

    /// the drawing's own account of which modules are dark, read back out of
    /// the path it describes, so that a wrong quiet zone or a run drawn a
    /// module short is caught here rather than by a scanner failing
    fn drawn(code: &str) -> Vec<Vec<bool>> {
        let side = code
            .split(r#"viewBox="0 0 "#)
            .nth(1)
            .unwrap()
            .split(' ')
            .next()
            .unwrap();
        let side = side.parse::<usize>().unwrap();
        let mut made = vec![vec![false; side]; side];
        let body = code
            .split(r#"d=""#)
            .nth(1)
            .unwrap()
            .split('"')
            .next()
            .unwrap();
        for run in body.split('z') {
            if run.is_empty() {
                continue;
            }
            let (place, rest) = run.trim_start_matches('M').split_once('h').unwrap();
            let (x, y) = place.split_once(' ').unwrap();
            let (length, _) = rest.split_once('v').unwrap();
            let (x, y, length) = (
                x.parse::<usize>().unwrap(),
                y.parse::<usize>().unwrap(),
                length.parse::<usize>().unwrap(),
            );
            made[y][x..x + length].fill(true);
        }
        made
    }

    /// the modules as an image a scanner could point at: four pixels to a
    /// module, with a white margin around the code's own quiet zone
    fn raster(made: &[Vec<bool>]) -> ImageBuffer<Luma<u8>, Vec<u8>> {
        let scale = 4;
        let margin = 12;
        let side = (made.len() + 2 * margin) * scale;
        let mut image = ImageBuffer::from_pixel(side as u32, side as u32, Luma([255]));
        for (y, row) in made.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                if *dark {
                    for pen in 0..scale {
                        for column in 0..scale {
                            image.put_pixel(
                                (x * scale + column + margin * scale) as u32,
                                (y * scale + pen + margin * scale) as u32,
                                Luma([0]),
                            );
                        }
                    }
                }
            }
        }
        image
    }

    /// what a scanner makes of it: the one code in the image, read back
    fn scanned(made: &[Vec<bool>]) -> String {
        let mut prepared = PreparedImage::prepare(raster(made));
        let codes = prepared.detect_grids();
        assert_eq!(codes.len(), 1, "one code in a page of white");
        let (_meta, text) = codes[0].decode().expect("the code decodes");
        text
    }

    #[test]
    fn a_short_word_is_a_small_code() {
        let made = matrix(b"behead").unwrap();
        assert_eq!(made.len(), 21, "version 1 is 21 modules to a side");
        assert!(made.iter().all(|row| row.len() == made.len()));
        // the finder patterns a scanner looks for first: a dark ring, a light
        // ring inside it, and a dark centre
        for (x, y) in [(0, 0), (made.len() - 7, 0), (0, made.len() - 7)] {
            assert!(
                made[y][x..x + 7].iter().all(|each| *each),
                "top edge at {x},{y}"
            );
            assert!(
                !made[y + 1][x + 1] && !made[y + 1][x + 5],
                "light ring at {x},{y}"
            );
            assert!(
                made[y + 2][x + 2] && made[y + 3][x + 3],
                "centre at {x},{y}"
            );
        }
    }

    #[test]
    fn a_drawing_draws_the_code_it_meant() {
        let made = matrix(b"behead").unwrap();
        let drawn = drawn(&svg(b"behead").unwrap());
        assert_eq!(drawn.len(), made.len() + QUIET * 2);
        for (y, row) in made.iter().enumerate() {
            for (x, dark) in row.iter().enumerate() {
                assert_eq!(drawn[y + QUIET][x + QUIET], *dark, "module {x},{y}");
            }
        }
        // the quiet zone is left alone, so a scanner is not fooled by the page
        assert!(
            drawn[..QUIET]
                .iter()
                .all(|row| row.iter().all(|each| !each))
        );
    }

    #[test]
    fn a_scanner_reads_what_a_code_carries() {
        let long = format!("{KEY}{}", "MIIBVwIBADANBgkq".repeat(120));
        for text in ["behead", "https://example.org/base.apk", &long] {
            assert_eq!(
                scanned(&matrix(text.as_bytes()).unwrap()),
                *text,
                "{} bytes",
                text.len()
            );
        }
    }

    /// the code the `qrencode` command makes of the same bytes holds the same
    /// bytes, which is the property that matters: the two encoders split a
    /// payload differently, so their codes differ, but a scanner that reads one
    /// reads the other
    #[cfg(unix)]
    #[test]
    fn a_code_made_here_holds_what_qrencode_makes_of_the_same_bytes() {
        use image::ImageReader;
        if std::process::Command::new("qrencode")
            .arg("--version")
            .output()
            .is_err()
        {
            return; // no qrencode to compare against
        }
        let text = format!("{KEY}{}\n", "MIIBVwIBADANBgkq".repeat(60));
        let path = std::env::temp_dir().join("dexter-qr-compare.png");
        let mut asked = std::process::Command::new("qrencode")
            .args(["-t", "PNG", "-s", "4", "-m", "4", "-l", "L", "-o"])
            .arg(&path)
            .stdin(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        // the bytes go in on stdin, since a pem starts with characters every
        // command reads as an option
        use std::io::Write;
        asked
            .stdin
            .take()
            .unwrap()
            .write_all(text.as_bytes())
            .unwrap();
        let made = asked.wait_with_output().unwrap();
        assert!(
            made.status.success(),
            "{}",
            String::from_utf8_lossy(&made.stderr)
        );
        let drawn = ImageReader::open(&path)
            .unwrap()
            .decode()
            .unwrap()
            .to_luma8();
        // four pixels to a module and its own quiet zone of four, so the width
        // says how many modules there are
        let theirs = drawn.width() as usize / 4 - 8;
        std::fs::remove_file(&path).ok();
        let mut prepared = PreparedImage::prepare(drawn);
        let grids = prepared.detect_grids();
        assert_eq!(grids.len(), 1);
        let (_meta, read) = grids[0].decode().unwrap();
        assert_eq!(read, text, "what qrencode's code holds");
        // the size is about the same
        let ours = matrix(text.as_bytes()).unwrap().len();
        assert!(
            ours <= theirs + 8,
            "{ours} modules against qrencode's {theirs}, two versions apart"
        );
        assert!(
            ours <= 145,
            "{ours} modules is more than a phone reads comfortably"
        );
    }

    #[test]
    fn more_than_a_qr_code_holds_is_said_so() {
        let bytes = vec![b'k'; 3000];
        let why = svg(&bytes).unwrap_err();
        assert!(why.contains("3000 bytes"), "{why}");
    }
}
