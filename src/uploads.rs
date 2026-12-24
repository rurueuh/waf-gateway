use bytes::Bytes;
use http::header::CONTENT_TYPE;
use http::HeaderMap;
use memchr::memmem;
use std::ops::Range;

const MAX_PART_HEADERS: usize = 8 * 1024;
const BINARY_TYPES: [&str; 11] = [
    "application/octet-stream",
    "application/pdf",
    "application/zip",
    "application/gzip",
    "application/x-gzip",
    "application/x-tar",
    "application/x-7z-compressed",
    "application/x-bzip2",
    "application/zstd",
    "application/vnd.rar",
    "application/wasm",
];

pub(crate) fn without_binary_uploads(headers: &HeaderMap, body: Bytes) -> Bytes {
    let mut types = headers.get_all(CONTENT_TYPE).iter();
    let (Some(content_type), None) = (types.next(), types.next()) else {
        return body;
    };
    let Ok(content_type) = content_type.to_str() else {
        return body;
    };
    let (kind, parameters) = content_type.split_once(';').unwrap_or((content_type, ""));
    let kind = kind.trim().to_ascii_lowercase();
    if kind != "multipart/form-data" {
        return if binary_type(&kind) && is_binary(&body) {
            Bytes::new()
        } else {
            body
        };
    }
    let files = boundary(parameters).and_then(|b| binary_files(&body, b));
    match files {
        Some(files) if !files.is_empty() => {
            let mut kept =
                Vec::with_capacity(body.len() - files.iter().map(Range::len).sum::<usize>());
            let mut at = 0;
            for file in files {
                kept.extend_from_slice(&body[at..file.start]);
                at = file.end;
            }
            kept.extend_from_slice(&body[at..]);
            kept.into()
        }
        _ => body,
    }
}

fn binary_type(kind: &str) -> bool {
    BINARY_TYPES.contains(&kind)
        || (kind.starts_with("image/") && !kind.ends_with("+xml"))
        || kind.starts_with("audio/")
        || kind.starts_with("video/")
        || kind.starts_with("font/")
}

fn is_binary(content: &[u8]) -> bool {
    std::str::from_utf8(content).is_err()
}

fn boundary(parameters: &str) -> Option<&str> {
    let value = parameters.trim();
    let (name, value) = value.split_once('=')?;
    if !name.eq_ignore_ascii_case("boundary") {
        return None;
    }
    let value = match value.strip_prefix('"') {
        Some(rest) => rest.strip_suffix('"')?,
        None => value,
    };
    let plain = value
        .bytes()
        .all(|b| b.is_ascii_alphanumeric() || b"'+_-./:=?".contains(&b));
    (plain && (1..=70).contains(&value.len())).then_some(value)
}

fn binary_files(body: &[u8], boundary: &str) -> Option<Vec<Range<usize>>> {
    let delimiter = format!("--{boundary}");
    let find_delimiter = memmem::Finder::new(delimiter.as_bytes());
    let mut files = Vec::new();
    if !body.starts_with(delimiter.as_bytes()) {
        return None;
    }
    let mut at = delimiter.len();
    loop {
        match &body[at..] {
            b"--" | b"--\r\n" => return Some(files),
            rest if rest.starts_with(b"\r\n") => at += 2,
            _ => return None,
        }
        let limit = body.len().min(at + MAX_PART_HEADERS);
        let headers = at..at + memmem::find(&body[at..limit], b"\r\n\r\n")?;
        let start = headers.end + 4;
        let next = start + find_delimiter.find(&body[start..])?;
        let end = next.checked_sub(2).filter(|&end| end >= start)?;
        if &body[end..next] != b"\r\n" {
            return None;
        }
        let headers = std::str::from_utf8(&body[headers]).ok()?;
        if is_file(headers)? && is_binary(&body[start..end]) {
            files.push(start..end);
        }
        at = next + delimiter.len();
    }
}

fn is_file(headers: &str) -> Option<bool> {
    let mut disposition = None;
    for line in headers.split("\r\n") {
        let (name, value) = line.split_once(':')?;
        if name.is_empty() || !name.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'-') {
            return None;
        }
        if value.bytes().any(|b| b.is_ascii_control()) {
            return None;
        }
        if name.eq_ignore_ascii_case("content-disposition")
            && disposition.replace(value.trim()).is_some()
        {
            return None;
        }
    }
    let rest = disposition?.strip_prefix("form-data; name=\"")?;
    let (_, rest) = plain_quoted(rest)?;
    let Some(rest) = rest.strip_prefix("; filename=\"") else {
        return rest.is_empty().then_some(false);
    };
    let (file, rest) = plain_quoted(rest)?;
    if file.is_empty() {
        return rest.is_empty().then_some(false);
    }
    let encoded = rest.strip_prefix("; filename*=").is_some_and(|v| {
        v.len() > 7
            && v.as_bytes()[..7].eq_ignore_ascii_case(b"utf-8''")
            && !v.contains([';', '"', ' '])
    });
    (rest.is_empty() || encoded).then_some(true)
}

fn plain_quoted(text: &str) -> Option<(&str, &str)> {
    let (value, rest) = text.split_once('"')?;
    (!value.contains('\\')).then_some((value, rest))
}

#[cfg(test)]
mod tests {
    use super::*;

    const PNG: &[u8] = b"\x89PNG\r\n\x1a\n\x00\x00 marker \xff\xfe";

    fn filter(content_type: &str, body: &[u8]) -> Vec<u8> {
        let mut headers = HeaderMap::new();
        headers.insert(CONTENT_TYPE, content_type.parse().unwrap());
        without_binary_uploads(&headers, Bytes::copy_from_slice(body)).to_vec()
    }

    fn part(disposition: &str, content: &[u8]) -> Vec<u8> {
        [
            b"--X\r\nContent-Disposition: ",
            disposition.as_bytes(),
            b"\r\n\r\n",
            content,
            b"\r\n",
        ]
        .concat()
    }

    fn form(parts: &[Vec<u8>]) -> Vec<u8> {
        [&parts.concat()[..], b"--X--\r\n"].concat()
    }

    fn has(haystack: &[u8], needle: &[u8]) -> bool {
        memmem::find(haystack, needle).is_some()
    }

    const FORM: &str = "multipart/form-data; boundary=X";
    const FILE: &str = "form-data; name=\"f\"; filename=\"a.png\"";

    #[test]
    fn binary_file_is_left_out_and_the_rest_is_kept() {
        let field = part("form-data; name=\"q\"", b"field \xff value");
        let out = filter(FORM, &form(&[field, part(FILE, PNG)]));
        assert!(!has(&out, b"marker"));
        assert!(has(&out, b"field \xff value") && has(&out, b"filename=\"a.png\""));
        let encoded = "form-data; name=\"f\"; filename=\"a.png\"; filename*=UTF-8''%C3%A9.png";
        assert!(!has(&filter(FORM, &form(&[part(encoded, PNG)])), b"marker"));
    }

    #[test]
    fn text_files_are_kept() {
        let body = form(&[part(FILE, "été marker".as_bytes())]);
        assert_eq!(filter(FORM, &body), body);
    }

    #[test]
    fn unusual_forms_are_kept_whole() {
        for disposition in [
            "form-data; name=\"q\"",
            "form-data; name=\"q\"; filename=\"\"",
            "form-data; name=\"q; filename=\"a\"",
            "form-data; name=\"q\\\"; filename=\"a\"",
            "form-data; filename=\"a\"; name=\"q\"",
            "form-data; name=\"q\"; filename=a",
            "form-data; name=\"q\"; filename=\"a\"; filename=\"\"",
            "form-data; name=\"q\"; filename=\"a\"\r\nContent-Disposition: form-data; name=\"q\"",
            "form-data; name=\"q\";\r\n filename=\"a\"",
            "form-data; name=\"q\"; filename=\"a\"; filename*=utf-8''",
        ] {
            let body = form(&[part(disposition, PNG)]);
            assert_eq!(filter(FORM, &body), body, "{disposition}");
        }
        let good = form(&[part(FILE, PNG)]);
        let inner = form(&[part(FILE, b"\xff\n--X\r\nmarker")]);
        let after = [&good[..], b"marker"].concat();
        let before = [b"marker\r\n", &good[..]].concat();
        for body in [&inner, &after, &before, &good[..good.len() - 6].to_vec()] {
            assert_eq!(&filter(FORM, body), body);
        }
        for content_type in [
            "multipart/form-data",
            "multipart/form-data; boundary=Y",
            "multipart/form-data; boundary=X; boundary=Y",
            "multipart/form-data; boundary=\"X",
            "multipart/mixed; boundary=X",
        ] {
            assert_eq!(filter(content_type, &good), good, "{content_type}");
        }
    }

    #[test]
    fn two_content_types_keep_the_body() {
        let mut headers = HeaderMap::new();
        headers.append(CONTENT_TYPE, "image/png".parse().unwrap());
        headers.append(CONTENT_TYPE, "application/json".parse().unwrap());
        let out = without_binary_uploads(&headers, Bytes::from_static(PNG));
        assert_eq!(&out[..], PNG);
    }

    #[test]
    fn raw_bodies_need_a_binary_type_and_binary_content() {
        assert!(filter("image/png", PNG).is_empty());
        assert!(filter("application/octet-stream", PNG).is_empty());
        assert_eq!(filter("image/png", b"marker"), b"marker");
        assert_eq!(filter("image/svg+xml", PNG), PNG);
        assert_eq!(filter("application/json", PNG), PNG);
        assert_eq!(filter("application/x-www-form-urlencoded", PNG), PNG);
    }
}
