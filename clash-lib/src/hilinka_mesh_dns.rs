//! Local device names are answered before caches, fake IP, or public upstreams.
use hickory_proto::{op, rr};
use std::{
    collections::BTreeMap,
    net::IpAddr,
    sync::{LazyLock, RwLock},
    time::{SystemTime, UNIX_EPOCH},
};

static RECORDS: LazyLock<RwLock<BTreeMap<String, (IpAddr, i64)>>> =
    LazyLock::new(Default::default);

pub fn is_mesh_name(host: &str) -> bool {
    let host = host.trim_end_matches('.');
    host.eq_ignore_ascii_case("mesh.hilinka")
        || host.to_ascii_lowercase().ends_with(".mesh.hilinka")
}

pub fn replace(records: impl IntoIterator<Item = (String, IpAddr, i64)>) {
    let mut next = BTreeMap::new();
    for (name, address, expires) in records.into_iter().take(512) {
        if is_mesh_name(&name) {
            next.insert(
                name.trim_end_matches('.').to_ascii_lowercase(),
                (address, expires),
            );
        }
    }
    *RECORDS.write().unwrap_or_else(|poison| poison.into_inner()) = next;
}

/// The outer option indicates namespace ownership; the inner option indicates a live record.
pub fn lookup(host: &str) -> Option<Option<IpAddr>> {
    if !is_mesh_name(host) {
        return None;
    }
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(i64::MAX, |time| time.as_secs() as i64);
    Some(
        RECORDS
            .read()
            .unwrap_or_else(|poison| poison.into_inner())
            .get(&host.trim_end_matches('.').to_ascii_lowercase())
            .filter(|(_, expires)| *expires > now)
            .map(|(address, _)| *address),
    )
}

pub fn response(request: &op::Message) -> Option<op::Message> {
    let query = request.queries.first()?;
    let address = lookup(&query.name().to_ascii())?;
    let mut response =
        op::Message::response(request.metadata.id, request.metadata.op_code);
    response.metadata.authoritative = true;
    response.metadata.recursion_desired = request.metadata.recursion_desired;
    response.add_queries(request.queries.iter().cloned());
    if request.queries.len() != 1 {
        response.metadata.response_code = op::ResponseCode::FormErr;
        return Some(response);
    }
    let Some(address) = address else {
        response.metadata.response_code = op::ResponseCode::NXDomain;
        return Some(response);
    };
    let data = match (query.query_type(), address) {
        (rr::RecordType::A, IpAddr::V4(ip)) => Some(rr::RData::A(rr::rdata::A(ip))),
        (rr::RecordType::AAAA, IpAddr::V6(ip)) => {
            Some(rr::RData::AAAA(rr::rdata::AAAA(ip)))
        }
        _ => None,
    };
    if let Some(data) = data {
        response.add_answer(rr::Record::from_rdata(query.name().clone(), 0, data));
    }
    Some(response)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[tokio::test]
    async fn names_do_not_escape_to_upstreams_and_expired_leases_are_not_cached() {
        let now = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs() as i64;
        replace([(
            "server.mesh.hilinka".into(),
            "10.0.0.1".parse().unwrap(),
            now + 30,
        )]);
        let request = |name: &str, ty| {
            let mut q =
                op::Message::new(7, op::MessageType::Query, op::OpCode::Query);
            q.add_query(op::Query::query(rr::Name::from_ascii(name).unwrap(), ty));
            q
        };
        let reply =
            response(&request("SERVER.mesh.hilinka.", rr::RecordType::A)).unwrap();
        assert_eq!(reply.answers.len(), 1);
        assert_eq!(reply.answers[0].ttl, 0);
        let resolver = crate::app::dns::EnhancedResolver::new_default().await;
        assert_eq!(
            crate::app::dns::ClashResolver::resolve_v4(
                &resolver,
                "server.mesh.hilinka",
                true
            )
            .await
            .unwrap(),
            Some("10.0.0.1".parse().unwrap())
        );
        assert!(!crate::app::dns::ClashResolver::hilinka_fake_ip_for(
            &resolver,
            "server.mesh.hilinka"
        ));
        let reply = crate::app::dns::ClashResolver::exchange(
            &resolver,
            &request("server.mesh.hilinka", rr::RecordType::A),
        )
        .await
        .unwrap();
        assert_eq!(reply.answers.len(), 1);
        for ty in [
            rr::RecordType::AAAA,
            rr::RecordType::HTTPS,
            rr::RecordType::SVCB,
        ] {
            assert!(
                response(&request("server.mesh.hilinka", ty))
                    .unwrap()
                    .answers
                    .is_empty()
            );
        }
        assert!(response(&request("example.com", rr::RecordType::A)).is_none());
        replace([(
            "server.mesh.hilinka".into(),
            "10.0.0.1".parse().unwrap(),
            now - 1,
        )]);
        assert_eq!(
            response(&request("server.mesh.hilinka", rr::RecordType::A))
                .unwrap()
                .metadata
                .response_code,
            op::ResponseCode::NXDomain
        );
        assert_eq!(
            crate::app::dns::ClashResolver::resolve_v4(
                &resolver,
                "server.mesh.hilinka",
                true
            )
            .await
            .unwrap(),
            None
        );
        replace([]);
    }
}
