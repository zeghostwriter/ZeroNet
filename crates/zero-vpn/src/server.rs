//! Servers and the catalog that ranks them.
//!
//! A [`Server`] is a place a user can pick: a name, a country and city, a
//! protocol, a load, and the latency last measured for it. Nothing here
//! invents a number: `latency_ms` is `None` until something measured it, and
//! the UI must draw that as unknown, not as zero.
//!
//! Search matches every word of the query against the name, country, city and
//! code, so "nl ams" finds Amsterdam and "ams" alone does too. Ranking puts
//! favourites first, then measured latency (unmeasured last), then load.

use serde::{Deserialize, Serialize};

/// A server's stable identity. The display name may change; this does not.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord, Serialize, Deserialize)]
pub struct ServerId(pub String);

impl std::fmt::Display for ServerId {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(&self.0)
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Server {
    pub id: ServerId,
    pub name: String,
    /// ISO 3166 alpha-2, uppercase. Empty when the provider does not say.
    pub country_code: String,
    pub country: String,
    pub city: String,
    /// What the link speaks, e.g. `vless`, `wireguard`.
    pub protocol: String,
    /// 0..=100, as the provider reports it. 0 is not "no data", it is idle.
    pub load: u8,
    /// The last measured round trip, or `None` if nothing measured it yet.
    pub latency_ms: Option<u32>,
}

impl Server {
    /// One line for a list row: "Amsterdam, NL · vless · 42 ms".
    pub fn summary(&self) -> String {
        let place = match (self.city.is_empty(), self.country.is_empty()) {
            (false, false) => format!("{}, {}", self.city, self.country),
            (false, true) => self.city.clone(),
            (true, false) => self.country.clone(),
            (true, true) => self.name.clone(),
        };
        let latency = self
            .latency_ms
            .map(|ms| format!("{ms} ms"))
            .unwrap_or_else(|| "not measured".to_string());
        format!("{place} · {} · {latency}", self.protocol)
    }

    fn haystack(&self) -> String {
        format!(
            "{} {} {} {} {} {}",
            self.name, self.country, self.city, self.country_code, self.protocol, self.id.0
        )
        .to_lowercase()
    }
}

/// A user's saved choices plus the servers a provider offers.
#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct ServerCatalog {
    pub servers: Vec<Server>,
    pub favorites: Vec<ServerId>,
    /// Most recent first, capped by [`ServerCatalog::RECENT_CAP`].
    pub recent: Vec<ServerId>,
}

impl ServerCatalog {
    pub const RECENT_CAP: usize = 8;

    pub fn new(servers: Vec<Server>) -> Self {
        Self {
            servers,
            ..Self::default()
        }
    }

    pub fn get(&self, id: &ServerId) -> Option<&Server> {
        self.servers.iter().find(|server| &server.id == id)
    }

    pub fn is_favorite(&self, id: &ServerId) -> bool {
        self.favorites.contains(id)
    }

    /// Toggle a favourite and return its new state.
    pub fn toggle_favorite(&mut self, id: &ServerId) -> bool {
        if let Some(index) = self.favorites.iter().position(|f| f == id) {
            self.favorites.remove(index);
            false
        } else {
            self.favorites.push(id.clone());
            true
        }
    }

    /// Record a use. Re-using a server moves it to the front instead of
    /// duplicating it.
    pub fn mark_used(&mut self, id: &ServerId) {
        self.recent.retain(|r| r != id);
        self.recent.insert(0, id.clone());
        self.recent.truncate(Self::RECENT_CAP);
    }

    /// Search and rank. An empty query returns everything, ranked.
    pub fn search(&self, query: &str) -> Vec<&Server> {
        let words: Vec<String> = query
            .to_lowercase()
            .split_whitespace()
            .map(str::to_string)
            .collect();
        let mut hits: Vec<&Server> = self
            .servers
            .iter()
            .filter(|server| {
                let hay = server.haystack();
                words.iter().all(|word| hay.contains(word.as_str()))
            })
            .collect();
        hits.sort_by(|a, b| {
            let fav_a = self.is_favorite(&a.id);
            let fav_b = self.is_favorite(&b.id);
            fav_b
                .cmp(&fav_a)
                .then_with(|| match (a.latency_ms, b.latency_ms) {
                    (Some(x), Some(y)) => x.cmp(&y),
                    (Some(_), None) => std::cmp::Ordering::Less,
                    (None, Some(_)) => std::cmp::Ordering::Greater,
                    (None, None) => std::cmp::Ordering::Equal,
                })
                .then_with(|| a.load.cmp(&b.load))
                .then_with(|| a.name.cmp(&b.name))
        });
        hits
    }

    /// Group a ranked list by country code, keeping the ranking inside each
    /// group and ordering groups by their best-ranked server.
    pub fn by_country<'a>(&self, ranked: &[&'a Server]) -> Vec<(String, Vec<&'a Server>)> {
        let mut groups: Vec<(String, Vec<&Server>)> = Vec::new();
        for server in ranked {
            let key = if server.country_code.is_empty() {
                "??".to_string()
            } else {
                server.country_code.clone()
            };
            match groups.iter_mut().find(|(code, _)| *code == key) {
                Some((_, list)) => list.push(server),
                None => groups.push((key, vec![*server])),
            }
        }
        groups
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn server(
        id: &str,
        name: &str,
        city: &str,
        country: &str,
        code: &str,
        latency: Option<u32>,
        load: u8,
    ) -> Server {
        Server {
            id: ServerId(id.into()),
            name: name.into(),
            country_code: code.into(),
            country: country.into(),
            city: city.into(),
            protocol: "vless".into(),
            load,
            latency_ms: latency,
        }
    }

    fn catalog() -> ServerCatalog {
        ServerCatalog::new(vec![
            server(
                "nl-1",
                "Amsterdam Edge",
                "Amsterdam",
                "Netherlands",
                "NL",
                Some(42),
                10,
            ),
            server(
                "de-1",
                "Frankfurt Edge",
                "Frankfurt",
                "Germany",
                "DE",
                Some(30),
                40,
            ),
            server("de-2", "Berlin Edge", "Berlin", "Germany", "DE", None, 5),
            server(
                "us-1",
                "Ashburn Edge",
                "Ashburn",
                "United States",
                "US",
                Some(120),
                70,
            ),
        ])
    }

    #[test]
    fn search_matches_every_word_across_fields() {
        let catalog = catalog();
        assert_eq!(catalog.search("nl ams").len(), 1);
        assert_eq!(catalog.search("ams")[0].id.0, "nl-1");
        assert_eq!(catalog.search("germany").len(), 2);
        assert_eq!(catalog.search("  DE   berlin ")[0].id.0, "de-2");
        assert!(catalog.search("japan").is_empty());
        assert_eq!(catalog.search("").len(), 4);
    }

    #[test]
    fn ranking_is_favorites_then_latency_then_load() {
        let mut catalog = catalog();
        let ranked: Vec<String> = catalog.search("").iter().map(|s| s.id.0.clone()).collect();
        assert_eq!(
            ranked,
            ["de-1", "nl-1", "us-1", "de-2"],
            "measured latency first, unmeasured after"
        );

        catalog.toggle_favorite(&ServerId("us-1".into()));
        let ranked: Vec<String> = catalog.search("").iter().map(|s| s.id.0.clone()).collect();
        assert_eq!(ranked[0], "us-1", "a favourite outranks a lower latency");
    }

    #[test]
    fn recent_is_a_moving_window_without_duplicates() {
        let mut catalog = catalog();
        for id in ["nl-1", "de-1", "nl-1", "us-1"] {
            catalog.mark_used(&ServerId(id.into()));
        }
        let recent: Vec<&str> = catalog.recent.iter().map(|r| r.0.as_str()).collect();
        assert_eq!(recent, ["us-1", "nl-1", "de-1"]);
        for n in 0..20 {
            catalog.mark_used(&ServerId(format!("s-{n}")));
        }
        assert_eq!(catalog.recent.len(), ServerCatalog::RECENT_CAP);
    }

    #[test]
    fn groups_follow_the_ranking() {
        let catalog = catalog();
        let ranked = catalog.search("");
        let groups = catalog.by_country(&ranked);
        let codes: Vec<&str> = groups.iter().map(|(code, _)| code.as_str()).collect();
        assert_eq!(codes, ["DE", "NL", "US"]);
        assert_eq!(groups[0].1.len(), 2);
    }

    #[test]
    fn an_unmeasured_latency_is_not_zero() {
        let catalog = catalog();
        let berlin = catalog.get(&ServerId("de-2".into())).unwrap();
        assert_eq!(berlin.latency_ms, None);
        assert!(berlin.summary().contains("not measured"));
    }
}
