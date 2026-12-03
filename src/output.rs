use std::io::{self, Write};

use chrono::{DateTime, FixedOffset, Local, SecondsFormat};

use crate::address::AddressKey;

pub fn write_new(interface: &str, address: AddressKey) -> io::Result<()> {
    write_event("NEW", interface, Some(address))
}

pub fn write_current(interface: &str, address: Option<AddressKey>) -> io::Result<()> {
    write_event("CURRENT", interface, address)
}

fn write_event(event: &str, interface: &str, address: Option<AddressKey>) -> io::Result<()> {
    let timestamp = Local::now().fixed_offset();
    let stdout = io::stdout();
    let mut output = stdout.lock();

    write_event_at(&mut output, timestamp, event, interface, address)?;
    output.flush()
}

fn write_event_at(
    output: &mut impl Write,
    timestamp: DateTime<FixedOffset>,
    event: &str,
    interface: &str,
    address: Option<AddressKey>,
) -> io::Result<()> {
    let timestamp = timestamp.to_rfc3339_opts(SecondsFormat::Secs, false);
    match address {
        Some(address) => writeln!(
            output,
            "{timestamp} {event} {interface} {}/{} preferred",
            address.address, address.prefix_len
        ),
        None => writeln!(output, "{timestamp} {event} {interface} none"),
    }
}

#[cfg(test)]
mod tests {
    use chrono::TimeZone;

    use super::*;

    #[test]
    fn formats_the_expected_line_with_an_explicit_offset() {
        let timestamp = FixedOffset::east_opt(3 * 60 * 60)
            .unwrap()
            .with_ymd_and_hms(2026, 8, 20, 14, 52, 3)
            .unwrap();
        let address = AddressKey {
            address: "2001:db8:1::42".parse().unwrap(),
            prefix_len: 64,
        };
        let mut output = Vec::new();

        write_event_at(&mut output, timestamp, "NEW", "enp1s0", Some(address)).unwrap();

        assert_eq!(
            String::from_utf8(output).unwrap(),
            "2026-08-20T14:52:03+03:00 NEW enp1s0 2001:db8:1::42/64 preferred\n"
        );
    }
}
