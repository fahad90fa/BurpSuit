//! Encode/decode utilities (the Decoder tab).

use base64::Engine;

/// Apply an encoding/decoding transform, returning the result or an error string.
pub fn transform(input: &str, op: &str) -> Result<String, String> {
    match op {
        "base64encode" => Ok(base64::engine::general_purpose::STANDARD.encode(input.as_bytes())),
        "base64decode" => {
            let bytes = base64::engine::general_purpose::STANDARD
                .decode(input.trim())
                .map_err(|e| format!("invalid base64: {e}"))?;
            Ok(String::from_utf8_lossy(&bytes).into_owned())
        }
        "urlencode" => Ok(urlencoding::encode(input).into_owned()),
        "urldecode" => urlencoding::decode(input)
            .map(|c| c.into_owned())
            .map_err(|e| format!("invalid url encoding: {e}")),
        "htmlencode" => Ok(html_encode(input)),
        "htmldecode" => Ok(html_decode(input)),
        "hexencode" => Ok(input
            .as_bytes()
            .iter()
            .map(|b| format!("{b:02x}"))
            .collect()),
        "hexdecode" => hex_decode(input),
        "urlencodeall" => Ok(input
            .bytes()
            .map(|b| format!("%{b:02X}"))
            .collect()),
        _ => Err(format!("unknown operation: {op}")),
    }
}

fn html_encode(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for c in s.chars() {
        match c {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&#x27;"),
            _ => out.push(c),
        }
    }
    out
}

fn html_decode(s: &str) -> String {
    // Decode &amp; last so an encoded entity like &amp;lt; round-trips correctly.
    s.replace("&lt;", "<")
        .replace("&gt;", ">")
        .replace("&quot;", "\"")
        .replace("&#x27;", "'")
        .replace("&#39;", "'")
        .replace("&amp;", "&")
}

fn hex_decode(s: &str) -> Result<String, String> {
    let cleaned: String = s.chars().filter(|c| !c.is_whitespace()).collect();
    if cleaned.len() % 2 != 0 {
        return Err("hex string has an odd number of digits".into());
    }
    let mut bytes = Vec::with_capacity(cleaned.len() / 2);
    let chars: Vec<char> = cleaned.chars().collect();
    for pair in chars.chunks(2) {
        let hi = pair[0].to_digit(16).ok_or("invalid hex digit")?;
        let lo = pair[1].to_digit(16).ok_or("invalid hex digit")?;
        bytes.push((hi * 16 + lo) as u8);
    }
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}
