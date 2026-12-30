//! Header and parameter names as servers read them. Many fold names before
//! they look one up, so one name has several spellings: a check for a name
//! has to know them all, and there is one place that does (I6).

/// A header's name as servers commonly read it: lower case, and `-` for all
/// that is no letter or digit. CGI, WSGI and Rack hand headers over in
/// variables that hold neither `-` nor `.`, so `x_api_key` reaches them as
/// the header `x-api-key`.
pub fn header(name: &str) -> String {
    name.chars().map(|c| if c.is_ascii_alphanumeric() { c.to_ascii_lowercase() } else { '-' }).collect()
}

/// A query parameter's name in each way a server may read it; lower case.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Param {
    /// Decoded, and nothing else.
    pub plain: String,
    /// As PHP reads it: without leading spaces, as far as a NUL, with `_`
    /// for `.` and space, and as far as `[`, which begins an array's index.
    pub base: String,
    /// The same with `_` for a `[` that nothing closes.
    pub flat: String,
    /// The first name in it, whatever brackets are around it: Rack passes
    /// over those in front, and Express's `qs` reads `[name]` as `name`.
    pub first: String,
}

impl Param {
    /// Whether any server may read it as `name` (lower case).
    pub fn is(&self, name: &str) -> bool {
        self.any(|n| n == name)
    }

    pub fn any(&self, is: impl Fn(&str) -> bool) -> bool {
        [&self.plain, &self.base, &self.flat, &self.first].into_iter().any(|n| is(n))
    }
}

/// The names of a parameter spelled `raw` in a query.
pub fn param(raw: &str) -> Param {
    let plain = percent_decode(raw).to_ascii_lowercase();
    let name = plain.trim_start_matches(' ');
    let name = name.split('\0').next().unwrap_or("").replace(['.', ' '], "_");
    let base = name.split('[').next().unwrap_or("").to_string();
    let first = name.trim_start_matches(['[', ']']).split(['[', ']']).next().unwrap_or("").to_string();
    Param { flat: name.replace('[', "_"), base, first, plain }
}

/// `%XX` escapes decoded (others kept as they are); `+` is a space.
pub fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        let hex = |c: u8| (c as char).to_digit(16);
        match (b[i], b.get(i + 1).copied().and_then(hex), b.get(i + 2).copied().and_then(hex)) {
            (b'%', Some(h), Some(l)) => {
                out.push((h * 16 + l) as u8);
                i += 3;
            }
            (b'+', ..) => {
                out.push(b' ');
                i += 1;
            }
            (c, ..) => {
                out.push(c);
                i += 1;
            }
        }
    }
    String::from_utf8_lossy(&out).into_owned()
}

#[cfg(test)]
mod tests {
    use super::*;
    use proptest::prelude::*;

    #[test]
    fn a_name_is_read_in_every_way_a_server_may() {
        for h in ["X-HTTP-Method", "x_http_method", "X.Http_Method"] {
            assert_eq!(header(h), "x-http-method", "{h}");
        }
        for (raw, base, flat) in [
            ("api_key", "api_key", "api_key"),
            ("api.key", "api_key", "api_key"),
            ("+api_key", "api_key", "api_key"),
            ("%20%20api%20key", "api_key", "api_key"),
            ("api_key%00x", "api_key", "api_key"),
            ("api_key%00%zz", "api_key", "api_key"),
            ("api%5Bkey", "api", "api_key"),
            ("%2Emethod[]", "_method", "_method_]"),
            ("%zz", "%zz", "%zz"),
        ] {
            let p = param(raw);
            assert_eq!((p.base.as_str(), p.flat.as_str()), (base, flat), "{raw}");
        }
        for raw in ["[api_key]", "%5Bapi_key%5D", "[[api.key]]", "api_key]", "][api_key[]", "[api_key", "api_key[x]"] {
            assert!(param(raw).is("api_key"), "{raw}");
        }
        assert!(!param("x[api_key]").is("api_key"), "that is one of x");
    }

    proptest! {
        #[test]
        fn folding_is_total_and_settles(s in "\\PC{0,40}") {
            prop_assert_eq!(header(&header(&s)), header(&s));
            let p = param(&s);
            prop_assert!(!p.flat.contains(['[', '.', ' ', '\0']) && p.flat.starts_with(p.base.as_str()));
        }

        /// However it is spelled, PHP's name for it is found.
        #[test]
        fn php_spellings_are_found(lead in "(%20|\\+){0,3}", dot in "(_|\\.|%2e|\\+|%20|%5b)", tail in "(%00[a-z]{0,3})?") {
            let p = param(&format!("{lead}Api{dot}Key{tail}"));
            prop_assert_eq!(p.flat, "api_key");
        }
    }
}
