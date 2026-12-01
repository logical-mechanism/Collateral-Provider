//! The places this service isn't offered in: the countries and regions US
//! sanctions cover comprehensively (Cuba, Iran, North Korea, and Ukraine's
//! Crimea, Sevastopol, Donetsk and Luhansk). A request from an address in one
//! of them is answered 451 by `middleware::geo` before the body is read, the
//! throttle counts it, or the ban list sees it; `/healthz`, `/livez` and
//! `/metrics` still answer.
//!
//! The ranges are built in (`geo-blocked.txt`, the same file as the Python
//! service's `api/data/geo-blocked.txt`, made from DB-IP's free databases by
//! `scripts/geo-blocked.py` and refreshed monthly), so a lookup is a binary
//! search in memory: no request leaves the server, and nothing about the
//! address is kept. The list is the Seedelf data layer's, so the services
//! refuse exactly the same ranges; this module is that service's `geo.rs`.
//!
//! Only a count of refusals per place, for the UTC day, is kept, and written
//! as one log line after the day ends ([`Refusals`]). A VPN or Tor exit is
//! placed where it is, not where its user is.

use std::collections::BTreeMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::{Mutex, OnceLock, PoisonError};

use time::Date;

/// The built-in list, parsed once.
const BUNDLED: &str = include_str!("geo-blocked.txt");

/// The data layer's exact wording and wait, so the Seedelf Wallet reads both
/// services' refusals the same way. Lowercase, unlike the Title Case error
/// strings elsewhere, because it is that shared string.
pub const REFUSAL_DETAIL: &str = "not available in your region";
pub const RETRY_AFTER_SECONDS: u64 = 3600;

/// Every place the list must cover. The tests check each has a range.
pub const PLACES: [&str; 7] = ["CU", "IR", "KP", "UA-43", "UA-40", "UA-14", "UA-09"];

pub struct Places {
    v4: Vec<(u32, u32, &'static str)>,
    v6: Vec<(u128, u128, &'static str)>,
    /// The month of DB-IP's databases the list was made from (`YYYY-MM`).
    version: &'static str,
}

impl Places {
    /// The list the service is built with. It's checked by the tests, so a
    /// bad one never builds into a release.
    pub fn bundled() -> &'static Places {
        static PLACES: OnceLock<Places> = OnceLock::new();
        PLACES.get_or_init(|| Places::parse(BUNDLED).expect("src/geo-blocked.txt parses"))
    }

    /// A list in `geo-blocked.txt`'s form: `# version YYYY-MM`, then one
    /// `<start> <end> <code>` a line, sorted, IPv4 then IPv6, no two
    /// overlapping. Other `#` lines are comments.
    pub fn parse(text: &'static str) -> Result<Places, String> {
        let mut v4 = Vec::new();
        let mut v6 = Vec::new();
        let mut version = "";
        for (n, line) in text.lines().enumerate() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("# version ") {
                version = rest.trim();
                continue;
            }
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bad = || format!("line {}: {line:?}", n + 1);
            let mut fields = line.split_whitespace();
            let (Some(start), Some(end), Some(code), None) =
                (fields.next(), fields.next(), fields.next(), fields.next())
            else {
                return Err(bad());
            };
            match (start.parse::<IpAddr>(), end.parse::<IpAddr>()) {
                (Ok(IpAddr::V4(start)), Ok(IpAddr::V4(end))) if start <= end => {
                    v4.push((u32::from(start), u32::from(end), code));
                }
                (Ok(IpAddr::V6(start)), Ok(IpAddr::V6(end))) if start <= end => {
                    v6.push((u128::from(start), u128::from(end), code));
                }
                _ => return Err(bad()),
            }
        }
        if version.is_empty() {
            return Err("no `# version` line".to_string());
        }
        ordered(&v4)?;
        ordered(&v6)?;
        Ok(Places { v4, v6, version })
    }

    /// The code of the place `ip` is in (`IR`, `UA-43`, …), if it's one the
    /// service isn't offered in. An IPv4 address written as IPv6 is read as
    /// IPv4.
    pub fn place(&self, ip: IpAddr) -> Option<&'static str> {
        match ip.to_canonical() {
            IpAddr::V4(ip) => find(&self.v4, u32::from(ip)),
            IpAddr::V6(ip) => find(&self.v6, u128::from(ip)),
        }
    }

    pub fn version(&self) -> &'static str {
        self.version
    }

    /// How many ranges: for the log line at start.
    pub fn len(&self) -> usize {
        self.v4.len() + self.v6.len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    /// An address in the first range of `code`: for tests.
    pub fn first_of(&self, code: &str) -> Option<IpAddr> {
        self.v4
            .iter()
            .find(|(_, _, c)| *c == code)
            .map(|(start, _, _)| IpAddr::V4(Ipv4Addr::from(*start)))
            .or_else(|| {
                self.v6
                    .iter()
                    .find(|(_, _, c)| *c == code)
                    .map(|(start, _, _)| IpAddr::V6(Ipv6Addr::from(*start)))
            })
    }
}

fn ordered<T: Ord + Copy>(ranges: &[(T, T, &str)]) -> Result<(), String> {
    for pair in ranges.windows(2) {
        if pair[1].0 <= pair[0].1 {
            return Err("ranges out of order or overlapping".to_string());
        }
    }
    Ok(())
}

fn find<T: Ord + Copy>(ranges: &[(T, T, &'static str)], ip: T) -> Option<&'static str> {
    // The first range starting after `ip`; the one before it is the only one
    // that can hold it.
    let after = ranges.partition_point(|(start, _, _)| *start <= ip);
    let (_, end, code) = ranges.get(after.checked_sub(1)?)?;
    (ip <= *end).then_some(*code)
}

/// The refused place `client_ip` (as `routes::client_ip_of` returns it) is
/// in, or `None`. An address that doesn't parse is never refused.
pub fn place_of(client_ip: Option<&str>) -> Option<&'static str> {
    let ip = crate::net::parse_ip(client_ip?)?;
    Places::bundled().place(ip)
}

/// Each place's refusals for one UTC day: a count, never an address or a
/// time. The Python service keeps the same count in a locked file, because
/// gunicorn's workers must share it; this is one process.
#[derive(Default)]
pub struct Refusals {
    day: Mutex<Day>,
}

#[derive(Default)]
struct Day {
    date: Option<Date>,
    by_place: BTreeMap<&'static str, u64>,
}

impl Refusals {
    pub fn new() -> Self {
        Self::default()
    }

    /// Make the count `today`'s. If it held an earlier day's refusals,
    /// return that day's one line for the caller to log. Called on every
    /// request, refused or not, so the line goes out with the first request
    /// after midnight (a health probe, in production) rather than giving away
    /// when a refusal arrived.
    pub fn roll(&self, today: Date) -> Option<String> {
        let mut day = self.day.lock().unwrap_or_else(PoisonError::into_inner);
        roll(&mut day, today)
    }

    /// Count one refusal of `place` today, returning an earlier day's line
    /// if the count rolled over first.
    pub fn record(&self, place: &'static str, today: Date) -> Option<String> {
        let mut day = self.day.lock().unwrap_or_else(PoisonError::into_inner);
        let line = roll(&mut day, today);
        *day.by_place.entry(place).or_default() += 1;
        line
    }
}

fn roll(day: &mut Day, today: Date) -> Option<String> {
    if day.date == Some(today) {
        return None;
    }
    let previous = day.date.replace(today);
    let counts = std::mem::take(&mut day.by_place);
    let previous = previous?;
    if counts.is_empty() {
        return None;
    }
    let tally: Vec<String> = counts
        .iter()
        .map(|(place, n)| format!("{place} {n}"))
        .collect();
    Some(format!(
        "Requests refused by place on {previous}: {}",
        tally.join(", ")
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use time::macros::date;

    const LIST: &str = "# a comment\n# version 2026-12\n\
        10.0.0.0 10.0.0.255 IR\n\
        10.0.2.0 10.0.2.9 UA-43\n\
        2001:db8:: 2001:db8::ffff KP\n";

    const ORDINARY: [&str; 8] = [
        "8.8.8.8",
        "1.1.1.1",
        "127.0.0.1",
        "10.0.0.1",
        "192.168.1.1",
        "198.51.100.42",
        "::1",
        "2606:4700:4700::1111",
    ];

    #[test]
    fn an_address_is_placed_only_inside_a_range() {
        let places = Places::parse(LIST).unwrap();
        let at = |s: &str| places.place(s.parse().unwrap());
        assert_eq!(at("10.0.0.0"), Some("IR"));
        assert_eq!(at("10.0.0.255"), Some("IR"));
        assert_eq!(at("10.0.1.0"), None);
        assert_eq!(at("10.0.2.9"), Some("UA-43"));
        assert_eq!(at("10.0.2.10"), None);
        assert_eq!(at("9.255.255.255"), None);
        assert_eq!(at("2001:db8::1"), Some("KP"));
        assert_eq!(at("2001:db8::1:0"), None);
        // An IPv4 address in IPv6's mapped form is the IPv4 address.
        assert_eq!(at("::ffff:10.0.0.7"), Some("IR"));
        assert_eq!(places.version(), "2026-12");
        assert_eq!(places.len(), 3);
    }

    #[test]
    fn a_bad_list_is_refused() {
        for (name, text) in [
            ("no version", "10.0.0.0 10.0.0.255 IR\n"),
            ("start after end", "# version 1\n10.0.0.9 10.0.0.1 IR\n"),
            ("mixed families", "# version 1\n10.0.0.0 2001:db8:: IR\n"),
            ("no code", "# version 1\n10.0.0.0 10.0.0.9\n"),
            ("extra field", "# version 1\n10.0.0.0 10.0.0.9 IR x\n"),
            ("not an address", "# version 1\n10.0.0.0 10.0.0.x IR\n"),
            ("zone", "# version 1\nfe80::1%eth0 fe80::2%eth0 IR\n"),
            (
                "overlapping",
                "# version 1\n10.0.0.0 10.0.0.9 IR\n10.0.0.5 10.0.0.20 CU\n",
            ),
            (
                "out of order",
                "# version 1\n10.0.1.0 10.0.1.9 IR\n10.0.0.0 10.0.0.9 CU\n",
            ),
        ] {
            assert!(Places::parse(text).is_err(), "{name}");
        }
    }

    #[test]
    fn the_bundled_list_covers_each_place_and_nothing_else_seen_here() {
        let places = Places::bundled();
        assert!(places.version().len() == 7, "a YYYY-MM version");
        for code in PLACES {
            let ip = places
                .first_of(code)
                .unwrap_or_else(|| panic!("no range for {code}"));
            assert_eq!(places.place(ip), Some(code));
            assert_eq!(place_of(Some(&ip.to_string())), Some(code));
        }
        let mut codes: Vec<&str> = places
            .v4
            .iter()
            .map(|(_, _, c)| *c)
            .chain(places.v6.iter().map(|(_, _, c)| *c))
            .collect();
        codes.sort_unstable();
        codes.dedup();
        let mut expected = PLACES.to_vec();
        expected.sort_unstable();
        assert_eq!(codes, expected, "the list names exactly the places");
        for ip in ORDINARY {
            assert_eq!(places.place(ip.parse().unwrap()), None, "{ip}");
        }
    }

    #[test]
    fn place_of_never_refuses_what_it_cannot_read() {
        assert_eq!(place_of(None), None);
        assert_eq!(place_of(Some("")), None);
        assert_eq!(place_of(Some("not-an-ip")), None);
    }

    #[test]
    fn the_python_service_ships_the_same_list() {
        let python = concat!(
            env!("CARGO_MANIFEST_DIR"),
            "/../collateral_provider/api/data/geo-blocked.txt"
        );
        // Absent outside a full checkout (the container build context is rs/).
        let Ok(text) = std::fs::read_to_string(python) else {
            return;
        };
        assert!(
            text == BUNDLED,
            "refresh rs/src/geo-blocked.txt with the Python list (docs/DEPLOY.md)"
        );
    }

    #[test]
    fn a_day_is_written_once_as_one_line_after_it_ends() {
        let refusals = Refusals::new();
        assert_eq!(refusals.roll(date!(2026 - 12 - 01)), None);
        assert_eq!(refusals.record("IR", date!(2026 - 12 - 01)), None);
        assert_eq!(refusals.record("IR", date!(2026 - 12 - 01)), None);
        assert_eq!(refusals.record("CU", date!(2026 - 12 - 01)), None);
        assert_eq!(refusals.roll(date!(2026 - 12 - 01)), None);
        assert_eq!(
            refusals.roll(date!(2026 - 12 - 02)).as_deref(),
            Some("Requests refused by place on 2026-12-01: CU 1, IR 2")
        );
        assert_eq!(refusals.roll(date!(2026 - 12 - 02)), None);
        assert_eq!(
            refusals.roll(date!(2026 - 12 - 03)),
            None,
            "a day with none"
        );
    }

    #[test]
    fn a_refusal_on_a_later_day_writes_the_earlier_one_first() {
        let refusals = Refusals::new();
        refusals.record("KP", date!(2026 - 12 - 01));
        assert_eq!(
            refusals.record("UA-43", date!(2026 - 12 - 03)).as_deref(),
            Some("Requests refused by place on 2026-12-01: KP 1")
        );
        assert_eq!(
            refusals.roll(date!(2026 - 12 - 04)).as_deref(),
            Some("Requests refused by place on 2026-12-03: UA-43 1")
        );
    }
}
