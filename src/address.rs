use std::{
    collections::HashSet,
    net::{IpAddr, Ipv6Addr},
};

use rtnetlink::packet_route::{
    AddressFamily,
    address::{AddressAttribute, AddressMessage, AddressScope},
};

// Values from linux/if_addr.h. Using the bits directly keeps the pure filtering
// code independent from Netlink packet types and includes flags supplied through
// either the legacy header field or the full-width IFA_FLAGS attribute.
const IFA_F_TEMPORARY: u32 = 0x01;
const IFA_F_DADFAILED: u32 = 0x08;
const IFA_F_DEPRECATED: u32 = 0x20;
const IFA_F_TENTATIVE: u32 = 0x40;

#[derive(Clone, Copy, Debug, Eq, Hash, PartialEq)]
pub struct AddressKey {
    pub address: Ipv6Addr,
    pub prefix_len: u8,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub struct AddressRecord {
    pub interface_index: u32,
    pub key: AddressKey,
    pub global_scope: bool,
    pub flags: u32,
    pub created_at: u32,
    pub preferred_lifetime: Option<u32>,
}

impl AddressRecord {
    fn is_usable_on(self, interface_index: u32, include_temporary: bool) -> bool {
        self.interface_index == interface_index
            && self.global_scope
            && is_global_unicast(self.key.address)
            && self.preferred_lifetime != Some(0)
            && self.flags & (IFA_F_TENTATIVE | IFA_F_DADFAILED | IFA_F_DEPRECATED) == 0
            && (include_temporary || self.flags & IFA_F_TEMPORARY == 0)
    }
}

/// Converts an IPv6 address notification into the small, testable record used by
/// the watcher. Malformed messages and non-IPv6 messages are ignored.
pub fn record_from_message(message: &AddressMessage) -> Option<AddressRecord> {
    if message.header.family != AddressFamily::Inet6 {
        return None;
    }

    let mut address = None;
    let mut local = None;
    let mut extended_flags = None;
    let mut created_at = 0;
    let mut preferred_lifetime = None;

    for attribute in &message.attributes {
        match attribute {
            AddressAttribute::Address(IpAddr::V6(value)) => address = Some(*value),
            AddressAttribute::Local(IpAddr::V6(value)) => local = Some(*value),
            AddressAttribute::Flags(value) => extended_flags = Some(value.bits()),
            AddressAttribute::CacheInfo(cache) => {
                created_at = cache.cstamp;
                preferred_lifetime = Some(cache.ifa_preferred);
            }
            _ => {}
        }
    }

    let address = local.or(address)?;
    let flags = extended_flags.unwrap_or(u32::from(message.header.flags.bits()));

    Some(AddressRecord {
        interface_index: message.header.index,
        key: AddressKey {
            address,
            prefix_len: message.header.prefix_len,
        },
        global_scope: message.header.scope == AddressScope::Universe,
        flags,
        created_at,
        preferred_lifetime,
    })
}

fn is_global_unicast(address: Ipv6Addr) -> bool {
    !address.is_loopback()
        && !address.is_unspecified()
        && !address.is_multicast()
        && !is_link_local(address)
}

fn is_link_local(address: Ipv6Addr) -> bool {
    address.segments()[0] & 0xffc0 == 0xfe80
}

pub fn is_routable(address: Ipv6Addr) -> bool {
    address.segments()[0] & 0xe000 == 0x2000
}

#[derive(Debug)]
pub struct AddressTracker {
    interface_index: u32,
    include_temporary: bool,
    printed: HashSet<AddressKey>,
}

pub struct Snapshot {
    pub preferred: Option<AddressKey>,
    pub new_addresses: Vec<AddressKey>,
}

impl AddressTracker {
    pub fn new(interface_index: u32, include_temporary: bool) -> Self {
        Self {
            interface_index,
            include_temporary,
            printed: HashSet::new(),
        }
    }

    /// Returns the address only when this is the first usable NEW notification
    /// for its current lifetime.
    fn new_address(&mut self, record: AddressRecord) -> Option<AddressKey> {
        if !record.is_usable_on(self.interface_index, self.include_temporary) {
            return None;
        }

        self.printed.insert(record.key).then_some(record.key)
    }

    pub fn refresh(&mut self, records: Vec<AddressRecord>) -> Snapshot {
        let mut eligible = records
            .into_iter()
            .filter(|record| record.is_usable_on(self.interface_index, self.include_temporary))
            .collect::<Vec<_>>();
        eligible.sort_by_key(|record| {
            (
                is_routable(record.key.address),
                record.flags & IFA_F_TEMPORARY == 0,
                record.created_at,
                record.key.address,
                record.key.prefix_len,
            )
        });
        let preferred = eligible.last().map(|record| record.key);
        let present = eligible
            .iter()
            .map(|record| record.key)
            .collect::<HashSet<_>>();
        self.printed.retain(|key| present.contains(key));
        let new_addresses = eligible
            .into_iter()
            .filter_map(|record| self.new_address(record))
            .collect();
        Snapshot {
            preferred,
            new_addresses,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const INTERFACE: u32 = 7;
    const OTHER_INTERFACE: u32 = 8;

    fn global(address: &str) -> AddressRecord {
        AddressRecord {
            interface_index: INTERFACE,
            key: AddressKey {
                address: address.parse().unwrap(),
                prefix_len: 64,
            },
            global_scope: true,
            flags: 0,
            created_at: 0,
            preferred_lifetime: None,
        }
    }

    #[test]
    fn accepts_preferred_global_ipv6() {
        let record = global("2001:db8:1::42");
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), Some(record.key));
    }

    #[test]
    fn rejects_link_local_ipv6_even_with_global_scope() {
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(global("fe80::42")), None);
    }

    #[test]
    fn rejects_non_global_scope() {
        let mut record = global("2001:db8:1::42");
        record.global_scope = false;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), None);
    }

    #[test]
    fn rejects_tentative_address_until_it_becomes_preferred() {
        let preferred = global("2001:db8:1::42");
        let mut tentative = preferred;
        tentative.flags = IFA_F_TENTATIVE;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(tentative), None);
        assert_eq!(tracker.new_address(preferred), Some(preferred.key));
    }

    #[test]
    fn rejects_dad_failed_address() {
        let mut record = global("2001:db8:1::42");
        record.flags = IFA_F_DADFAILED;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), None);
    }

    #[test]
    fn rejects_deprecated_address() {
        let mut record = global("2001:db8:1::42");
        record.flags = IFA_F_DEPRECATED;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), None);
    }

    #[test]
    fn rejects_temporary_address_by_default() {
        let mut record = global("2001:db8:1::42");
        record.flags = IFA_F_TEMPORARY;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), None);
    }

    #[test]
    fn accepts_temporary_address_when_requested() {
        let mut record = global("2001:db8:1::42");
        record.flags = IFA_F_TEMPORARY;
        let mut tracker = AddressTracker::new(INTERFACE, true);

        assert_eq!(tracker.new_address(record), Some(record.key));
    }

    #[test]
    fn rejects_unrelated_interface() {
        let mut record = global("2001:db8:1::42");
        record.interface_index = OTHER_INTERFACE;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), None);
    }

    #[test]
    fn suppresses_duplicate_notification() {
        let record = global("2001:db8:1::42");
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), Some(record.key));
        assert_eq!(tracker.new_address(record), None);
    }

    #[test]
    fn deletion_allows_a_genuine_re_addition() {
        let record = global("2001:db8:1::42");
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(record), Some(record.key));
        tracker.refresh(Vec::new());
        assert_eq!(tracker.new_address(record), Some(record.key));
    }

    #[test]
    fn refresh_ignores_addresses_on_another_interface() {
        let record = global("2001:db8:1::42");
        let mut unrelated = record;
        unrelated.interface_index = OTHER_INTERFACE;
        let mut tracker = AddressTracker::new(INTERFACE, false);

        let snapshot = tracker.refresh(vec![unrelated, record]);
        assert_eq!(snapshot.new_addresses, vec![record.key]);
        assert_eq!(snapshot.preferred, Some(record.key));
        assert!(tracker.refresh(vec![record]).new_addresses.is_empty());
    }

    #[test]
    fn rejects_special_ipv6_addresses() {
        let mut tracker = AddressTracker::new(INTERFACE, false);

        assert_eq!(tracker.new_address(global("::")), None);
        assert_eq!(tracker.new_address(global("::1")), None);
        assert_eq!(tracker.new_address(global("ff02::1")), None);
    }

    #[test]
    fn selects_a_newer_stable_address_during_prefix_overlap() {
        let old = global("2001:db8:1::42");
        let mut new = global("2001:db8:2::42");
        new.created_at = 10;
        let mut temporary = global("2001:db8:2::43");
        temporary.flags = IFA_F_TEMPORARY;
        temporary.created_at = 20;
        let mut tracker = AddressTracker::new(INTERFACE, true);
        assert_eq!(
            tracker.refresh(vec![new, temporary, old]).preferred,
            Some(new.key)
        );
        assert_eq!(
            tracker.refresh(vec![old, new, temporary]).new_addresses,
            Vec::new()
        );
    }
}
