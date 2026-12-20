// NodesCatch Rattle core experiment.
// This is an intentionally small, dependency-free subset, not a port of the full app.

use std::collections::HashSet;

#[derive(Debug, Clone, PartialEq, Eq)]
struct NodeKey {
    protocol: String,
    server: String,
    port: u16,
    network: String,
    sni: String,
    credential: String,
}

fn normalize_ascii(value: &str) -> String {
    value.trim().to_ascii_lowercase()
}

fn normalize_server(value: &str) -> String {
    let value = value.trim();
    let value = value.strip_prefix('[').unwrap_or(value);
    let value = value.strip_suffix(']').unwrap_or(value);
    if value.is_ascii() {
        value.to_ascii_lowercase()
    } else {
        value.to_string()
    }
}

fn valid_port(port: u32) -> bool {
    port >= 1 && port <= 65535
}

impl NodeKey {
    fn new(
        protocol: &str,
        server: &str,
        port: u32,
        network: &str,
        sni: &str,
        credential: &str,
    ) -> Option<Self> {
        if !valid_port(port) {
            return None;
        }
        let protocol = normalize_ascii(protocol);
        let server = normalize_server(server);
        if protocol.is_empty() || server.is_empty() {
            return None;
        }
        Some(Self {
            protocol,
            server,
            port: port as u16,
            network: normalize_ascii(network),
            sni: normalize_server(sni),
            credential: credential.trim().to_string(),
        })
    }

    fn fingerprint(&self) -> String {
        format!(
            "{}|{}|{}|{}|{}|{}",
            self.protocol, self.server, self.port, self.network, self.sni, self.credential
        )
    }
}

// 保留首次出现的节点顺序；仅对本实验定义的字段指纹去重。
fn deduplicate(nodes: Vec<NodeKey>) -> Vec<NodeKey> {
    let mut seen: HashSet<String> = HashSet::new();
    let mut unique = Vec::new();
    for node in nodes {
        if seen.insert(node.fingerprint()) {
            unique.push(node);
        }
    }
    unique
}

fn main() {
    let sample = vec![
        NodeKey::new(" VLESS ", "EXAMPLE.COM", 443, " WS ", "SNI.EXAMPLE.COM", "uuid-1"),
        NodeKey::new("vless", "example.com", 443, "ws", "sni.example.com", "uuid-1"),
        NodeKey::new("trojan", "example.com", 443, "ws", "sni.example.com", "password-1"),
    ];
    let nodes: Vec<NodeKey> = sample.into_iter().flatten().collect();
    let unique = deduplicate(nodes);
    println!("NodesCatch Rattle core experiment: {} unique nodes", unique.len());
    for node in unique {
        println!("{}", node.fingerprint());
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn normalizes_protocol_server_and_network() {
        let node = NodeKey::new(" VLESS ", "EXAMPLE.COM", 443, " WS ", "SNI.EXAMPLE.COM", "id").unwrap();
        assert_eq!(node.protocol, "vless");
        assert_eq!(node.server, "example.com");
        assert_eq!(node.network, "ws");
        assert_eq!(node.sni, "sni.example.com");
    }

    #[test]
    fn rejects_invalid_port_and_empty_required_fields() {
        assert!(NodeKey::new("vless", "example.com", 0, "ws", "", "id").is_none());
        assert!(NodeKey::new("vless", "example.com", 65536, "ws", "", "id").is_none());
        assert!(NodeKey::new("  ", "example.com", 443, "ws", "", "id").is_none());
        assert!(NodeKey::new("vless", "  ", 443, "ws", "", "id").is_none());
    }

    #[test]
    fn deduplicates_equivalent_nodes_and_keeps_first_order() {
        let a = NodeKey::new("VLESS", "EXAMPLE.COM", 443, "WS", "SNI.EXAMPLE.COM", "id-1").unwrap();
        let duplicate = NodeKey::new("vless", "example.com", 443, "ws", "sni.example.com", "id-1").unwrap();
        let b = NodeKey::new("trojan", "example.net", 443, "tcp", "", "secret").unwrap();
        let unique = deduplicate(vec![a.clone(), b.clone(), duplicate]);
        assert_eq!(unique, vec![a, b]);
    }

    #[test]
    fn credential_and_transport_are_part_of_identity() {
        let a = NodeKey::new("vless", "example.com", 443, "ws", "", "id-1").unwrap();
        let b = NodeKey::new("vless", "example.com", 443, "grpc", "", "id-1").unwrap();
        let c = NodeKey::new("vless", "example.com", 443, "ws", "", "id-2").unwrap();
        assert_eq!(deduplicate(vec![a, b, c]).len(), 3);
    }
}
