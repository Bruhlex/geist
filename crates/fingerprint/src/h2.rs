//! The HTTP/2 fingerprint in the form Akamai described ("Passive Fingerprinting of HTTP/2
//! Clients", 2017): what a client says about itself before and with its first request.

/// A PRIORITY frame, or the priority part of a HEADERS frame.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct H2Priority {
    pub stream: u32,
    pub exclusive: bool,
    pub depends_on: u32,
    /// 1..=256: the byte on the wire plus one.
    pub weight: u16,
}

/// Akamai form: `S[;]|WU|P[,]|PS[,]`: settings `id:value` joined `;`, window update or `00`,
/// priorities `stream:exclusive:dep:weight` joined `,` or `0`, pseudo-header initials joined `,`.
pub fn akamai(
    settings: &[(u16, u32)],
    window_update: Option<u32>,
    priorities: &[H2Priority],
    pseudo_order: &[&str],
) -> String {
    let settings: Vec<String> = settings.iter().map(|(id, value)| format!("{id}:{value}")).collect();
    let window_update = window_update.map_or_else(|| "00".to_string(), |w| w.to_string());
    let priorities = if priorities.is_empty() {
        "0".to_string()
    } else {
        let each: Vec<String> = priorities
            .iter()
            .map(|p| format!("{}:{}:{}:{}", p.stream, u8::from(p.exclusive), p.depends_on, p.weight))
            .collect();
        each.join(",")
    };
    let initials: Vec<String> = pseudo_order
        .iter()
        .map(|name| name.strip_prefix(':').unwrap_or(name).chars().take(1).collect())
        .collect();
    format!("{}|{}|{}|{}", settings.join(";"), window_update, priorities, initials.join(","))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chrome() {
        let settings = [(1, 65536), (2, 0), (4, 6291456), (6, 262144)];
        let pseudo = [":method", ":authority", ":scheme", ":path"];
        assert_eq!(
            akamai(&settings, Some(15663105), &[], &pseudo),
            "1:65536;2:0;4:6291456;6:262144|15663105|0|m,a,s,p"
        );
    }

    #[test]
    fn firefox_like_with_priorities_and_no_window_update() {
        let priorities = [
            H2Priority { stream: 3, exclusive: false, depends_on: 0, weight: 201 },
            H2Priority { stream: 5, exclusive: true, depends_on: 3, weight: 256 },
        ];
        let pseudo = [":method", ":path", ":authority", ":scheme"];
        assert_eq!(
            akamai(&[(1, 65536), (4, 131072), (5, 16384)], None, &priorities, &pseudo),
            "1:65536;4:131072;5:16384|00|3:0:0:201,5:1:3:256|m,p,a,s"
        );
    }

    #[test]
    fn nothing_at_all() {
        assert_eq!(akamai(&[], None, &[], &[]), "|00|0|");
        // A pseudo-header nobody defined, and names that are none: no panic, first letter.
        assert_eq!(akamai(&[], Some(1), &[], &[":protocol", ":", "", "x"]), "|1|0|p,,,x");
    }
}
